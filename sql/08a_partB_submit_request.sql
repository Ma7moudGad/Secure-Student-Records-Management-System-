-- =============================================================================
-- SRMS — Phase 2 Database Security Term Project
-- File:    sql/08a_partB_submit_request.sql
-- Owner:   Ahmed Wael (SQL Security Lead — RBAC, Part B.1 SQL & QA Test Suite)
-- Model:   Part B.1 — Role Upgrade Request Submission & Constraints
--
-- Prerequisites:
--   1. sql/01_ddl_schema.sql
--   2. sql/02_seed_data.sql
--   3. sql/03_encryption_auth.sql
--   4. sql/04_rbac_roles.sql (defines dbo.sp_CheckRole and the 5 SQL roles)
--
-- Locked Rules Enforced:
--   - No SESSION_CONTEXT. Caller identity is always @CallerUsername (first param)
--     re-verified inside every SP via dbo.sp_CheckRole against dbo.USERS.
--   - Zero self-upgrade: Status ALWAYS defaults to 'Pending'; submitter cannot
--     pass or set Status, ReviewedBy, ReviewedAt, CurrentRole, or UserID.
--   - Blocks duplicate Pending requests for the same user (Error 50005).
--   - Blocks requests where RequestedRole equals CurrentRole (Error 50005).
--   - sp_GetMyRoleRequests enforces strict own-data scoping (UserID = caller).
--   - Idempotent: safe to re-run against an existing SRMS database.
-- =============================================================================

USE SRMS;
GO

SET NOCOUNT ON;
GO

-- =============================================================================
-- 1. RoleRequests Integrity Constraints (DEFAULT & CHECK)
-- =============================================================================
-- Ensure Status defaults to 'Pending'
IF NOT EXISTS (
    SELECT 1
    FROM sys.default_constraints dc
    JOIN sys.columns c
        ON dc.parent_object_id = c.object_id
       AND dc.parent_column_id = c.column_id
    WHERE dc.parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
      AND c.name = N'Status'
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT DF_RoleRequests_Status DEFAULT (N'Pending') FOR Status;
END
GO

-- Ensure SubmittedAt defaults to current timestamp
IF NOT EXISTS (
    SELECT 1
    FROM sys.default_constraints dc
    JOIN sys.columns c
        ON dc.parent_object_id = c.object_id
       AND dc.parent_column_id = c.column_id
    WHERE dc.parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
      AND c.name = N'SubmittedAt'
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT DF_RoleRequests_SubmittedAt DEFAULT (GETDATE()) FOR SubmittedAt;
END
GO

-- Restrict Status to valid workflow states only
IF NOT EXISTS (
    SELECT 1
    FROM sys.check_constraints
    WHERE name = N'CK_RoleRequests_Status'
      AND parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT CK_RoleRequests_Status
        CHECK (Status IN (N'Pending', N'Approved', N'Denied'));
END
GO

-- Restrict CurrentRole to the 5 canonical roles
IF NOT EXISTS (
    SELECT 1
    FROM sys.check_constraints
    WHERE name = N'CK_RoleRequests_CurrentRole'
      AND parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT CK_RoleRequests_CurrentRole
        CHECK (CurrentRole IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest'));
END
GO

-- Restrict RequestedRole to the 5 canonical roles
IF NOT EXISTS (
    SELECT 1
    FROM sys.check_constraints
    WHERE name = N'CK_RoleRequests_RequestedRole'
      AND parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT CK_RoleRequests_RequestedRole
        CHECK (RequestedRole IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest'));
END
GO

-- Block requesting the same role as the user's current role even on direct DML
IF NOT EXISTS (
    SELECT 1
    FROM sys.check_constraints
    WHERE name = N'CK_RoleRequests_DifferentRole'
      AND parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT CK_RoleRequests_DifferentRole
        CHECK (RequestedRole <> CurrentRole);
END
GO

-- Prevent Approved/Denied rows without an admin reviewer and review timestamp
IF NOT EXISTS (
    SELECT 1
    FROM sys.check_constraints
    WHERE name = N'CK_RoleRequests_ReviewMetadata'
      AND parent_object_id = OBJECT_ID(N'dbo.RoleRequests')
)
BEGIN
    ALTER TABLE dbo.RoleRequests
        ADD CONSTRAINT CK_RoleRequests_ReviewMetadata
        CHECK (
            Status = N'Pending'
            OR (ReviewedBy IS NOT NULL AND ReviewedAt IS NOT NULL)
        );
END
GO

-- =============================================================================
-- 2. dbo.sp_SubmitRoleRequest
--    Allows any authenticated user to submit a role-upgrade request.
--    Always forces Status = 'Pending' and derives UserID/CurrentRole from USERS.
-- =============================================================================
CREATE OR ALTER PROCEDURE dbo.sp_SubmitRoleRequest
    @CallerUsername NVARCHAR(50),
    @RequestedRole  NVARCHAR(30),
    @Reason         NVARCHAR(500) = NULL,
    @Comments       NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @CallerUserID    INT;
    DECLARE @CallerRole      NVARCHAR(30);
    DECLARE @CallerClearance INT;
    DECLARE @CleanRequested  NVARCHAR(30) = LTRIM(RTRIM(@RequestedRole));

    -- First statement: verify caller identity and fetch real role/clearance from USERS
    EXEC dbo.sp_CheckRole
        @CallerUsername = @CallerUsername,
        @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
        @MinClearance   = 1,
        @OutUserID      = @CallerUserID OUTPUT,
        @OutRole        = @CallerRole OUTPUT,
        @OutClearance   = @CallerClearance OUTPUT;

    -- Validate target role name against the 5 canonical roles
    IF @CleanRequested IS NULL
       OR @CleanRequested NOT IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest')
    BEGIN
        THROW 50005, N'Invalid RequestedRole. Must be one of: Admin, Instructor, TA, Student, Guest.', 1;
    END

    -- Block Admin self-request / redundant request
    IF @CallerRole = N'Admin'
    BEGIN
        THROW 50005, N'Admin users already hold the highest privilege level and cannot submit a role upgrade request.', 1;
    END

    -- Block requesting the exact same role the user already holds
    IF @CleanRequested = @CallerRole
    BEGIN
        THROW 50005, N'RequestedRole cannot be the same as your CurrentRole.', 1;
    END

    -- Validate that a non-empty Reason is provided (Reason is NOT NULL in RoleRequests)
    IF @Reason IS NULL OR LTRIM(RTRIM(@Reason)) = N''
    BEGIN
        THROW 50005, N'Reason is required to submit a role upgrade request.', 1;
    END

    -- Block submitting a second request while one is already Pending
    IF EXISTS (
        SELECT 1
        FROM dbo.RoleRequests
        WHERE UserID = @CallerUserID
          AND Status = N'Pending'
    )
    BEGIN
        THROW 50005, N'You already have a Pending role upgrade request. Wait for Admin review before submitting another.', 1;
    END

    INSERT INTO dbo.RoleRequests (
        UserID,
        CurrentRole,
        RequestedRole,
        Reason,
        Comments,
        Status,
        SubmittedAt,
        ReviewedBy,
        ReviewedAt
    )
    VALUES (
        @CallerUserID,
        @CallerRole,
        @CleanRequested,
        LTRIM(RTRIM(@Reason)),
        NULLIF(LTRIM(RTRIM(@Comments)), N''),
        N'Pending',       -- Forced: zero self-upgrade allowed
        GETDATE(),
        NULL,
        NULL
    );

    DECLARE @NewRequestID INT = CAST(SCOPE_IDENTITY() AS INT);

    SELECT
        r.RequestID,
        r.UserID,
        r.CurrentRole,
        r.RequestedRole,
        r.Reason,
        r.Comments,
        r.Status,
        r.SubmittedAt,
        N'Role upgrade request submitted successfully (Status: Pending).' AS StatusMessage
    FROM dbo.RoleRequests r
    WHERE r.RequestID = @NewRequestID;
END
GO

-- =============================================================================
-- 3. dbo.sp_GetMyRoleRequests
--    Returns ONLY the caller's own RoleRequests rows (own-data scoping).
-- =============================================================================
CREATE OR ALTER PROCEDURE dbo.sp_GetMyRoleRequests
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerUserID    INT;
    DECLARE @CallerRole      NVARCHAR(30);
    DECLARE @CallerClearance INT;

    -- First statement: verify caller identity and fetch real UserID from USERS
    EXEC dbo.sp_CheckRole
        @CallerUsername = @CallerUsername,
        @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
        @MinClearance   = 1,
        @OutUserID      = @CallerUserID OUTPUT,
        @OutRole        = @CallerRole OUTPUT,
        @OutClearance   = @CallerClearance OUTPUT;

    SELECT
        r.RequestID,
        r.UserID,
        r.CurrentRole,
        r.RequestedRole,
        r.Reason,
        r.Comments,
        r.Status,
        r.SubmittedAt,
        r.ReviewedBy,
        r.ReviewedAt
    FROM dbo.RoleRequests r
    WHERE r.UserID = @CallerUserID
    ORDER BY r.SubmittedAt DESC, r.RequestID DESC;
END
GO

-- =============================================================================
-- 4. GRANT EXECUTE Permissions (per Locked Rule: each member grants own SPs)
-- =============================================================================
GRANT EXECUTE ON dbo.sp_SubmitRoleRequest TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.sp_GetMyRoleRequests TO [Admin], [Instructor], [TA], [Student], [Guest];
GO

PRINT N'08a_partB_submit_request.sql completed successfully.';
GO
