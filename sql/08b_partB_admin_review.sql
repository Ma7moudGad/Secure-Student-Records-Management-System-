/* ============================================================================
   File:        sql/08b_partB_admin_review.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Mahmoud Gad (Team Leader)
   Model:       Part B.2 — Admin Review of Role Upgrade Requests (10 Marks)
   Depends On:  01_ddl_schema.sql, 02_seed_data.sql, 03_encryption_auth.sql,
                04_rbac_roles.sql (sp_CheckRole + 5 SQL Roles),
                08a_partB_submit_request.sql (RoleRequests constraints)
   Contents:
     1. dbo.sp_Admin_ListPendingRequests
     2. dbo.sp_Admin_ApproveRequest  (atomic Role + ClearanceLevel update)
     3. dbo.sp_Admin_DenyRequest     (marks Denied; leaves USERS untouched)
     4. GRANT EXECUTE for [Admin]
   Error Codes: 50001 RBAC | 50005 Part B Validation
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. dbo.sp_Admin_ListPendingRequests  (SP_Contract Section 7)
      Returns: RequestID, Username, CurrentRole, RequestedRole, Reason,
               Comments, SubmittedAt, Status
      Allowed: Admin only (Clearance 4)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Admin_ListPendingRequests
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    -- First statement: verify caller is Admin via shared RBAC guard
    EXEC dbo.sp_CheckRole
        @CallerUsername = @CallerUsername,
        @AllowedRoles   = N'Admin',
        @MinClearance   = 4,
        @OutUserID      = @CallerID OUTPUT,
        @OutRole        = @CallerRole OUTPUT,
        @OutClearance   = @CallerClearance OUTPUT;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            r.RequestID,
            CONVERT(NVARCHAR(50), DecryptByKey(u.Username_Enc)) AS Username,
            r.CurrentRole,
            r.RequestedRole,
            r.Reason,
            r.Comments,
            r.SubmittedAt,
            r.Status
        FROM dbo.RoleRequests AS r
        INNER JOIN dbo.USERS  AS u ON u.UserID = r.UserID
        WHERE r.Status = N'Pending'
        ORDER BY r.SubmittedAt ASC, r.RequestID ASC;

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH;
END
GO

/* ============================================================================
   2. dbo.sp_Admin_ApproveRequest  (SP_Contract Section 7)
      Atomically updates USERS.Role AND USERS.ClearanceLevel, then marks the
      request Approved with ReviewedBy & ReviewedAt.
      Note: @Comments is optional so both admin_view.py (2 params) and
            09_security_tests.sql (3 params) work seamlessly.
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Admin_ApproveRequest
    @CallerUsername NVARCHAR(50),
    @RequestID      INT,
    @Comments       NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    -- First statement: verify caller is Admin via shared RBAC guard
    EXEC dbo.sp_CheckRole
        @CallerUsername = @CallerUsername,
        @AllowedRoles   = N'Admin',
        @MinClearance   = 4,
        @OutUserID      = @CallerID OUTPUT,
        @OutRole        = @CallerRole OUTPUT,
        @OutClearance   = @CallerClearance OUTPUT;

    DECLARE @RequestUserID INT;
    DECLARE @RequestedRole NVARCHAR(20);
    DECLARE @CurrentStatus NVARCHAR(20);

    SELECT
        @RequestUserID = UserID,
        @RequestedRole = RequestedRole,
        @CurrentStatus = Status
    FROM dbo.RoleRequests
    WHERE RequestID = @RequestID;

    -- Validate request exists and is still Pending
    IF @RequestUserID IS NULL
        THROW 50005, N'Role Request Error: Request not found.', 1;

    IF @CurrentStatus <> N'Pending'
        THROW 50005, N'Role Request Error: Only Pending requests can be approved.', 1;

    -- Block self-approval (separation of duties)
    IF @RequestUserID = @CallerID
        THROW 50005, N'Role Request Violation: Admin cannot approve their own request.', 1;

    -- Map requested role to its canonical default ClearanceLevel (SP_Contract 1.1)
    DECLARE @NewClearance INT = CASE @RequestedRole
        WHEN N'Guest'      THEN 1
        WHEN N'Student'    THEN 2
        WHEN N'TA'         THEN 2
        WHEN N'Instructor' THEN 3
        WHEN N'Admin'      THEN 4
        ELSE NULL
    END;

    IF @NewClearance IS NULL
        THROW 50005, N'Role Request Error: Invalid RequestedRole value.', 1;

    BEGIN TRY
        BEGIN TRANSACTION;

            -- 1. Upgrade user's Role AND ClearanceLevel in dbo.USERS
            UPDATE dbo.USERS
            SET Role           = @RequestedRole,
                ClearanceLevel = @NewClearance
            WHERE UserID = @RequestUserID;

            -- 2. Mark request Approved with audit metadata
            UPDATE dbo.RoleRequests
            SET Status     = N'Approved',
                ReviewedBy = @CallerID,
                ReviewedAt = GETDATE(),
                Comments   = COALESCE(NULLIF(LTRIM(RTRIM(@Comments)), N''), Comments)
            WHERE RequestID = @RequestID;

        COMMIT TRANSACTION;
    END TRY
    BEGIN CATCH
        IF @@TRANCOUNT > 0
            ROLLBACK TRANSACTION;
        THROW;
    END CATCH;

    SELECT CONCAT(
        N'Request #', @RequestID,
        N' approved: user upgraded to ', @RequestedRole,
        N' (Clearance Level ', @NewClearance, N').'
    ) AS StatusMessage;
END
GO

/* ============================================================================
   3. dbo.sp_Admin_DenyRequest  (SP_Contract Section 7)
      Marks the request Denied with ReviewedBy & ReviewedAt.
      Leaves dbo.USERS completely unchanged.
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Admin_DenyRequest
    @CallerUsername NVARCHAR(50),
    @RequestID      INT,
    @Comments       NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    -- First statement: verify caller is Admin via shared RBAC guard
    EXEC dbo.sp_CheckRole
        @CallerUsername = @CallerUsername,
        @AllowedRoles   = N'Admin',
        @MinClearance   = 4,
        @OutUserID      = @CallerID OUTPUT,
        @OutRole        = @CallerRole OUTPUT,
        @OutClearance   = @CallerClearance OUTPUT;

    DECLARE @RequestUserID INT;
    DECLARE @CurrentStatus NVARCHAR(20);

    SELECT
        @RequestUserID = UserID,
        @CurrentStatus = Status
    FROM dbo.RoleRequests
    WHERE RequestID = @RequestID;

    -- Validate request exists and is still Pending
    IF @RequestUserID IS NULL
        THROW 50005, N'Role Request Error: Request not found.', 1;

    IF @CurrentStatus <> N'Pending'
        THROW 50005, N'Role Request Error: Only Pending requests can be denied.', 1;

    -- Block self-review
    IF @RequestUserID = @CallerID
        THROW 50005, N'Role Request Violation: Admin cannot review their own request.', 1;

    UPDATE dbo.RoleRequests
    SET Status     = N'Denied',
        ReviewedBy = @CallerID,
        ReviewedAt = GETDATE(),
        Comments   = COALESCE(NULLIF(LTRIM(RTRIM(@Comments)), N''), Comments)
    WHERE RequestID = @RequestID;

    SELECT CONCAT(
        N'Request #', @RequestID,
        N' denied. User role and clearance remain unchanged.'
    ) AS StatusMessage;
END
GO

/* ============================================================================
   4. GRANT EXECUTE (Owned by 08b_partB_admin_review.sql)
   ============================================================================ */
GRANT EXECUTE ON dbo.sp_Admin_ListPendingRequests TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_ApproveRequest      TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_DenyRequest         TO [Admin];
GO

PRINT N'08b_partB_admin_review.sql completed successfully — Part B.2 Admin review SPs active.';
GO