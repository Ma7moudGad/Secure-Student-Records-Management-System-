/* ============================================================================
   File:        sql/04_rbac_roles.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Ahmed Wael (SQL Security Lead)
   Gate:        H2b (Priority 1 - Unblocks all protected SPs)
   Description:
     1. Creates the 5 canonical SQL Server database roles (Admin, Instructor,
        TA, Student, Guest) idempotently.
     2. Applies table-level GRANT, REVOKE, and DENY permissions across all 10
        tables per the Security Matrix (defense in depth).
     3. Creates dbo.sp_CheckRole, the shared RBAC/Clearance guard called first
        by every protected stored procedure in the system.
     4. Grants EXECUTE on dbo.sp_CheckRole to all 5 roles.
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. CREATE THE 5 CANONICAL SQL SERVER ROLES (Idempotent)
   ============================================================================ */
IF DATABASE_PRINCIPAL_ID(N'Admin')      IS NULL CREATE ROLE [Admin];
IF DATABASE_PRINCIPAL_ID(N'Instructor') IS NULL CREATE ROLE [Instructor];
IF DATABASE_PRINCIPAL_ID(N'TA')         IS NULL CREATE ROLE [TA];
IF DATABASE_PRINCIPAL_ID(N'Student')    IS NULL CREATE ROLE [Student];
IF DATABASE_PRINCIPAL_ID(N'Guest')      IS NULL CREATE ROLE [Guest];
GO

/* ============================================================================
   2. TABLE-LEVEL GRANT / REVOKE / DENY (Security Matrix Enforcement)
      Note: Explicit DENY blocks direct ad-hoc queries against sensitive tables
      while ownership chaining (dbo) still allows controlled dbo.sp_* procedures
      to enforce row-level/column-level rules.
   ============================================================================ */

-- 2.1 Clear any prior table permissions before applying canonical rules
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT             FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR          FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.COURSE              FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES              FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE          FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.Enrollments         FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.TA_Courses          FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        FROM [Admin], [Instructor], [TA], [Student], [Guest];
REVOKE SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords FROM [Admin], [Instructor], [TA], [Student], [Guest];
GO

-- 2.2 Guest (Clearance 1 - Unclassified): Public COURSE view ONLY
GRANT SELECT ON dbo.COURSE TO [Guest];
DENY  INSERT, UPDATE, DELETE ON dbo.COURSE TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT             TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR          TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES              TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE          TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.Enrollments         TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.TA_Courses          TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        TO [Guest];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords TO [Guest];
GO

-- 2.3 Student (Clearance 2 - Confidential): Own profile/grades/attendance/requests via SPs only
GRANT SELECT ON dbo.COURSE      TO [Student];
GRANT SELECT ON dbo.Enrollments TO [Student];
DENY  INSERT, UPDATE, DELETE ON dbo.COURSE      TO [Student];
DENY  INSERT, UPDATE, DELETE ON dbo.Enrollments TO [Student];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT             TO [Student]; -- Scoped to own row via SP
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR          TO [Student];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES              TO [Student]; -- Secret (Level 3); published own rows via SP
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE          TO [Student]; -- Secret (Level 3); own rows via SP (TA Note 3)
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               TO [Student];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.TA_Courses          TO [Student];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        TO [Student]; -- Must use sp_SubmitRoleRequest
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords TO [Student]; -- Top Secret (Level 4)
GO

-- 2.4 TA (Clearance 2 - Confidential): Assigned courses, roster & attendance via SPs; zero grades
GRANT SELECT ON dbo.COURSE      TO [TA];
GRANT SELECT ON dbo.Enrollments TO [TA];
GRANT SELECT ON dbo.TA_Courses  TO [TA];
DENY  INSERT, UPDATE, DELETE ON dbo.COURSE      TO [TA];
DENY  INSERT, UPDATE, DELETE ON dbo.Enrollments TO [TA];
DENY  INSERT, UPDATE, DELETE ON dbo.TA_Courses  TO [TA];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT             TO [TA]; -- Scoped to TA_Courses via SP
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR          TO [TA];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES              TO [TA]; -- Strictly blocked from Grades
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE          TO [TA]; -- Secret (Level 3); assigned courses via SP
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               TO [TA];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        TO [TA]; -- Must use sp_SubmitRoleRequest
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords TO [TA]; -- Top Secret (Level 4)
GO

-- 2.5 Instructor (Clearance 3 - Secret): Course roster, enter/publish grades, view attendance
GRANT SELECT ON dbo.STUDENT     TO [Instructor];
GRANT SELECT ON dbo.INSTRUCTOR  TO [Instructor];
GRANT SELECT ON dbo.COURSE      TO [Instructor];
GRANT SELECT ON dbo.Enrollments TO [Instructor];
GRANT SELECT ON dbo.TA_Courses  TO [Instructor];
GRANT SELECT, INSERT, UPDATE ON dbo.GRADES     TO [Instructor];
GRANT SELECT, INSERT, UPDATE ON dbo.ATTENDANCE TO [Instructor];
DENY  DELETE ON dbo.GRADES     TO [Instructor];
DENY  DELETE ON dbo.ATTENDANCE TO [Instructor];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               TO [Instructor];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        TO [Instructor];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords TO [Instructor]; -- Top Secret (Level 4)
GO

-- 2.6 Admin (Clearance 4 - Top Secret): Full CRUD on domain & Top Secret objects; USERS via SPs
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.STUDENT             TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.INSTRUCTOR          TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.COURSE              TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.GRADES              TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.ATTENDANCE          TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.Enrollments         TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.TA_Courses          TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.RoleRequests        TO [Admin];
GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.DisciplinaryRecords TO [Admin];
DENY  SELECT, INSERT, UPDATE, DELETE ON dbo.USERS               TO [Admin]; -- Enforces sp_Admin_* encryption/hashing
GO

/* ============================================================================
   3. SHARED RBAC & CLEARANCE GUARD: dbo.sp_CheckRole
      Contract:
        - Resolves @CallerUsername deterministically via SHA-256 UsernameHash.
        - Never trusts role/clearance passed from Python GUI.
        - Validates caller exists, Role is in comma-separated @AllowedRoles,
          and ClearanceLevel >= @MinClearance.
        - Throws standardized error 50001 on any violation.
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_CheckRole
    @CallerUsername NVARCHAR(50),
    @AllowedRoles   NVARCHAR(200),
    @MinClearance   INT = 1,
    @OutUserID      INT = NULL OUTPUT,
    @OutRole        NVARCHAR(20) = NULL OUTPUT,
    @OutClearance   INT = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    SET @OutUserID    = NULL;
    SET @OutRole      = NULL;
    SET @OutClearance = NULL;

    -- 1. Reject missing or blank caller username
    IF @CallerUsername IS NULL OR LTRIM(RTRIM(@CallerUsername)) = N''
        THROW 50001, 'RBAC Violation: Caller username is required.', 1;

    IF @AllowedRoles IS NULL OR LTRIM(RTRIM(@AllowedRoles)) = N''
        THROW 50001, 'RBAC Violation: Allowed roles configuration is missing.', 1;

    -- 2. Look up real Role and ClearanceLevel from dbo.USERS via UsernameHash
    DECLARE @LookupHash VARBINARY(32) =
        HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));

    SELECT
        @OutUserID    = UserID,
        @OutRole      = Role,
        @OutClearance = ClearanceLevel
    FROM dbo.USERS
    WHERE UsernameHash = @LookupHash;

    -- 3. Block unknown users
    IF @OutUserID IS NULL
        THROW 50001, 'RBAC Violation: Caller account does not exist.', 1;

    -- 4. Verify caller's Role is in comma-separated @AllowedRoles
    IF NOT EXISTS (
        SELECT 1
        FROM STRING_SPLIT(@AllowedRoles, N',')
        WHERE LTRIM(RTRIM(value)) = @OutRole
    )
        THROW 50001, 'RBAC Violation: Caller role is not authorized for this action.', 1;

    -- 5. Verify caller's ClearanceLevel meets minimum required threshold
    IF @OutClearance < @MinClearance
        THROW 50001, 'RBAC Violation: Insufficient clearance level for this action.', 1;
END
GO

/* ============================================================================
   4. GRANT EXECUTE (04_rbac_roles.sql + Auth/Admin SPs from 03_encryption_auth.sql)
   ============================================================================ */
GRANT EXECUTE ON dbo.sp_CheckRole           TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.sp_Login               TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.sp_Admin_ListUsers     TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_CreateUser    TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_UpdateUser    TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_DeleteUser    TO [Admin];
GRANT EXECUTE ON dbo.sp_Admin_AssignTACourse TO [Admin];
GRANT EXECUTE ON dbo.sp_EditOwnProfile      TO [Admin], [Instructor], [TA];
GO

PRINT N'04_rbac_roles.sql completed successfully — 5 SQL roles, table permissions, and sp_CheckRole active.';
GO

PRINT N'04_rbac_roles.sql completed successfully — 5 SQL roles, table permissions, and sp_CheckRole active.';
GO
