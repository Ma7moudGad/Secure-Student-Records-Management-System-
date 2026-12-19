/* ============================================================================
   File:        sql/07_flow_control_db.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Abdelrahman Ahmed (Flow Control Security)
   Depends on:  01, 02, 03 (SRMS_Key / SRMS_Cert), 04 (sp_CheckRole)
   Contents:
     1. dbo.FlowSandbox          - demo destination table for flow tests
     2. Trigger on FlowSandbox   - blocks Source > Target classification
     3. Trigger on COURSE        - blocks Top Secret text leaking into Unclassified
     4. dbo.sp_Flow_CheckAndCopy - guarded copy (SP_Contract section 6)
     5. dbo.sp_Student_ViewProfile / ViewAttendance / ViewGrades
     6. GRANT EXECUTE for the above (end of file, per team rule)
   Error codes (SP_Contract 1.5): 50001 RBAC | 50003 MLS | 50004 Flow Control
   Notes:
     - No audit-log table on purpose: db.py rolls back the whole connection on
       any error, so a log row written before THROW would never persist.
     - Triggers use THROW only (no ROLLBACK): inside a trigger the statement
       and its transaction are aborted automatically.
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. FlowSandbox - safe destination for demonstrating copy / down-flow
   ============================================================================ */
IF OBJECT_ID(N'dbo.FlowSandbox', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.FlowSandbox (
        FlowID               INT IDENTITY(1,1) NOT NULL,
        SourceClassification INT               NOT NULL,
        TargetClassification INT               NOT NULL,
        Payload              NVARCHAR(MAX)     NOT NULL,
        CopiedBy             INT               NOT NULL,
        CopiedAt             DATETIME          NOT NULL
            CONSTRAINT DF_FlowSandbox_CopiedAt DEFAULT (GETDATE()),

        CONSTRAINT PK_FlowSandbox PRIMARY KEY CLUSTERED (FlowID),
        CONSTRAINT FK_FlowSandbox_USERS FOREIGN KEY (CopiedBy) REFERENCES dbo.USERS (UserID),
        CONSTRAINT CK_FlowSandbox_Src CHECK (SourceClassification BETWEEN 1 AND 4),
        CONSTRAINT CK_FlowSandbox_Tgt CHECK (TargetClassification BETWEEN 1 AND 4)
    );
END
GO

-- Direct table access only for Admin (via SP in practice); everyone else denied
DENY SELECT, INSERT, UPDATE, DELETE ON dbo.FlowSandbox TO [Guest], [Student], [TA], [Instructor];
GO

/* ============================================================================
   2. TRIGGER: down-flow backstop on FlowSandbox (catches direct INSERT/UPDATE)
   ============================================================================ */
CREATE OR ALTER TRIGGER dbo.trg_Flow_Sandbox_NoDownFlow
ON dbo.FlowSandbox
AFTER INSERT, UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (SELECT 1 FROM inserted WHERE SourceClassification > TargetClassification)
        THROW 50004, N'Flow Control Violation: Downward data flow is blocked (trigger).', 1;
END
GO

/* ============================================================================
   3. TRIGGER: Top Secret (DisciplinaryRecords) text must never be written
      into the Unclassified COURSE table (Description / PublicInfo).
      Detects verbatim copies of an IncidentSummary (min 10 chars).
   ============================================================================ */
CREATE OR ALTER TRIGGER dbo.trg_Flow_Course_NoTopSecretLeak
ON dbo.COURSE
AFTER INSERT, UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    IF EXISTS (
        SELECT 1
        FROM inserted i
        JOIN dbo.DisciplinaryRecords d
          ON LEN(d.IncidentSummary) >= 10
         AND ( CHARINDEX(d.IncidentSummary, ISNULL(i.PublicInfo,  N'')) > 0
            OR CHARINDEX(d.IncidentSummary, ISNULL(i.Description, N'')) > 0 )
    )
        THROW 50004, N'Flow Control Violation: Top Secret content cannot flow into an Unclassified table (trigger).', 1;
END
GO

/* ============================================================================
   4. dbo.sp_Flow_CheckAndCopy   (SP_Contract section 6 - exact signature)
      Order of checks:  RBAC -> input sanity -> No Read Up -> No Down Flow -> copy
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Flow_CheckAndCopy
    @CallerUsername       NVARCHAR(50),
    @SourceClassification INT,
    @TargetClassification INT,
    @Payload              NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor',
         @MinClearance   = 3,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    IF @SourceClassification IS NULL OR @TargetClassification IS NULL
       OR @SourceClassification NOT BETWEEN 1 AND 4
       OR @TargetClassification NOT BETWEEN 1 AND 4
        THROW 50004, N'Flow Control: Classification levels must be between 1 and 4.', 1;

    IF @Payload IS NULL OR LEN(@Payload) = 0
        THROW 50004, N'Flow Control: Payload is required.', 1;

    -- Bell-LaPadula No Read Up: caller cannot move data they may not read
    IF @Clr < @SourceClassification
        THROW 50003, N'MLS Violation (No Read Up): Your clearance is below the source classification.', 1;

    -- Flow Control: block any downward movement (4->3/2/1, 3->2/1, 2->1)
    IF @SourceClassification > @TargetClassification
        THROW 50004, N'Flow Control Violation: Downward data flow is blocked.', 1;

    INSERT dbo.FlowSandbox (SourceClassification, TargetClassification, Payload, CopiedBy)
    VALUES (@SourceClassification, @TargetClassification, @Payload, @UserID);

    SELECT CONCAT(N'Flow permitted: payload copied from level ',
                  @SourceClassification, N' to level ', @TargetClassification, N'.') AS StatusMessage;
END
GO

/* ============================================================================
   5. STUDENT OWN-DATA SPs
      Rule: no parameter ever says WHICH student. StudentKey is derived from
      the caller's USERS row (resolved by sp_CheckRole -> UserID).
      Decryption mirrors 03_encryption_auth.sql exactly:
        StudentID / Phone / GradeValue were encrypted as NVARCHAR text.
   ============================================================================ */

-- 5.1 Profile (Student own row; Admin allowed by contract if linked to a student row)
CREATE OR ALTER PROCEDURE dbo.sp_Student_ViewProfile
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT, @StudentKey INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Student,Admin',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    SELECT @StudentKey = StudentKey FROM dbo.USERS WHERE UserID = @UserID;

    IF @StudentKey IS NULL
        THROW 50001, N'RBAC Violation: No student profile is linked to this account.', 1;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT s.StudentKey,
               CONVERT(NVARCHAR(20), DecryptByKey(s.StudentID_Enc)) AS StudentID,
               s.FullName,
               s.Email,
               CONVERT(NVARCHAR(20), DecryptByKey(s.Phone_Enc))     AS Phone,
               s.DOB,
               s.Department,
               s.ClearanceLevel
        FROM dbo.STUDENT s
        WHERE s.StudentKey = @StudentKey;

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH
END
GO

-- 5.2 Attendance (Student own rows only - controlled exception, TA Note 3)
CREATE OR ALTER PROCEDURE dbo.sp_Student_ViewAttendance
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT, @StudentKey INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Student',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    SELECT @StudentKey = StudentKey FROM dbo.USERS WHERE UserID = @UserID;

    IF @StudentKey IS NULL
        THROW 50001, N'RBAC Violation: No student profile is linked to this account.', 1;

    SELECT a.AttendanceID,
           a.CourseID,
           c.CourseName,
           CASE a.Status WHEN 1 THEN N'Present' ELSE N'Absent' END AS Status,
           a.DateRecorded
    FROM dbo.ATTENDANCE a
    JOIN dbo.COURSE c ON c.CourseID = a.CourseID
    WHERE a.StudentKey = @StudentKey
    ORDER BY a.DateRecorded DESC;
END
GO

-- 5.3 Grades (Student own PUBLISHED rows only - TA Note 1 / TA Note 3)
CREATE OR ALTER PROCEDURE dbo.sp_Student_ViewGrades
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT, @StudentKey INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Student',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    SELECT @StudentKey = StudentKey FROM dbo.USERS WHERE UserID = @UserID;

    IF @StudentKey IS NULL
        THROW 50001, N'RBAC Violation: No student profile is linked to this account.', 1;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT g.GradeID,
               g.CourseID,
               c.CourseName,
               CONVERT(DECIMAL(5,2),
                       CONVERT(NVARCHAR(20), DecryptByKey(g.GradeValue_Enc))) AS GradeValue,
               g.DateEntered
        FROM dbo.GRADES g
        JOIN dbo.COURSE c ON c.CourseID = g.CourseID
        WHERE g.StudentKey  = @StudentKey
          AND g.IsPublished = 1
        ORDER BY g.DateEntered DESC;

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH
END
GO

/* ============================================================================
   6. GRANT EXECUTE (each member appends their own, per SP_Contract 1.4)
   ============================================================================ */
GRANT EXECUTE ON dbo.sp_Flow_CheckAndCopy      TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.sp_Student_ViewProfile    TO [Student], [Admin];
GRANT EXECUTE ON dbo.sp_Student_ViewAttendance TO [Student];
GRANT EXECUTE ON dbo.sp_Student_ViewGrades     TO [Student];
GO

PRINT N'07_flow_control_db.sql completed successfully - flow triggers, sp_Flow_CheckAndCopy and Student own-data SPs active.';
GO
