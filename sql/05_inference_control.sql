/* ============================================================================
   File:        sql/05_inference_control.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Mohamed Hany (GUI Lead & Inference Control Engineer)
   Model:       Security Model 2 — Inference Control (Query Set Size >= 3)
   Depends On:  01_ddl_schema.sql, 02_seed_data.sql, 03_encryption_auth.sql,
                04_rbac_roles.sql (sp_CheckRole + 5 SQL Roles)
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. RESTRICTED SCOPE VIEWS (Pre-filter caller scope BEFORE aggregation)
   ============================================================================ */

-- TA Grade Scope: restricts access to courses assigned in TA_Courses only
CREATE OR ALTER VIEW dbo.vw_Inference_TA_Grades
AS
SELECT
    tc.UserID           AS CallerUserID,
    g.CourseID,
    c.CourseName,
    g.StudentKey,
    g.GradeValue_Enc
FROM dbo.TA_Courses tc
INNER JOIN dbo.GRADES g ON g.CourseID = tc.CourseID
INNER JOIN dbo.COURSE c ON c.CourseID = g.CourseID;
GO

-- Student Grade Scope: restricts access to enrolled courses & published grades only
CREATE OR ALTER VIEW dbo.vw_Inference_Student_Grades
AS
SELECT
    u.UserID            AS CallerUserID,
    g.CourseID,
    c.CourseName,
    g.StudentKey,
    g.GradeValue_Enc
FROM dbo.USERS u
INNER JOIN dbo.Enrollments e ON e.StudentKey = u.StudentKey
INNER JOIN dbo.GRADES g      ON g.CourseID   = e.CourseID
INNER JOIN dbo.COURSE c      ON c.CourseID   = g.CourseID
WHERE g.IsPublished = 1;
GO

-- TA Attendance Scope: restricts attendance rows to courses assigned in TA_Courses
CREATE OR ALTER VIEW dbo.vw_Inference_TA_Attendance
AS
SELECT
    tc.UserID           AS CallerUserID,
    s.Department,
    a.StudentKey,
    a.Status
FROM dbo.TA_Courses tc
INNER JOIN dbo.ATTENDANCE a ON a.CourseID   = tc.CourseID
INNER JOIN dbo.STUDENT s    ON s.StudentKey = a.StudentKey;
GO

-- Student Attendance Scope: restricts attendance rows to enrolled courses only
CREATE OR ALTER VIEW dbo.vw_Inference_Student_Attendance
AS
SELECT
    u.UserID            AS CallerUserID,
    s.Department,
    a.StudentKey,
    a.Status
FROM dbo.USERS u
INNER JOIN dbo.Enrollments e ON e.StudentKey = u.StudentKey
INNER JOIN dbo.ATTENDANCE a  ON a.CourseID   = e.CourseID
INNER JOIN dbo.STUDENT s     ON s.StudentKey = a.StudentKey;
GO

/* ============================================================================
   2. sp_GradeStats — Aggregate Grade Statistics (Strict >= 3 Rule)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_GradeStats
    @CallerUsername NVARCHAR(50),
    @CourseID       INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerUserID    INT;
    DECLARE @CallerRole      NVARCHAR(20);
    DECLARE @CallerClearance INT;

    -- 1) RBAC Guard (Guest is blocked; minimum ClearanceLevel = 2)
    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin,Instructor,TA,Student',
            @MinClearance   = 2,
            @OutUserID      = @CallerUserID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT
            @CallerUserID    = UserID,
            @CallerRole      = Role,
            @CallerClearance = ClearanceLevel
        FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));

        IF @CallerRole IS NULL
           OR @CallerRole NOT IN (N'Admin', N'Instructor', N'TA', N'Student')
           OR @CallerClearance < 2
            THROW 50001, N'RBAC Violation: Unauthorized role for grade statistics.', 1;
    END

    -- 2) Pre-filter caller's permitted scope BEFORE any aggregation
    CREATE TABLE #ScopedGrades (
        CourseID       INT,
        CourseName     NVARCHAR(100),
        StudentKey     INT,
        GradeValue_Enc VARBINARY(256)
    );

    IF @CallerRole IN (N'Admin', N'Instructor')
    BEGIN
        INSERT INTO #ScopedGrades (CourseID, CourseName, StudentKey, GradeValue_Enc)
        SELECT g.CourseID, c.CourseName, g.StudentKey, g.GradeValue_Enc
        FROM dbo.GRADES g
        INNER JOIN dbo.COURSE c ON c.CourseID = g.CourseID
        WHERE g.CourseID = @CourseID;
    END
    ELSE IF @CallerRole = N'TA'
    BEGIN
        INSERT INTO #ScopedGrades (CourseID, CourseName, StudentKey, GradeValue_Enc)
        SELECT CourseID, CourseName, StudentKey, GradeValue_Enc
        FROM dbo.vw_Inference_TA_Grades
        WHERE CallerUserID = @CallerUserID
          AND CourseID     = @CourseID;
    END
    ELSE IF @CallerRole = N'Student'
    BEGIN
        INSERT INTO #ScopedGrades (CourseID, CourseName, StudentKey, GradeValue_Enc)
        SELECT CourseID, CourseName, StudentKey, GradeValue_Enc
        FROM dbo.vw_Inference_Student_Grades
        WHERE CallerUserID = @CallerUserID
          AND CourseID     = @CourseID;
    END

    -- 3) Inference Control Check: query set size must be strictly >= 3
    DECLARE @StudentCount INT;
    SELECT @StudentCount = COUNT(DISTINCT StudentKey) FROM #ScopedGrades;

    IF @StudentCount < 3
    BEGIN
        DROP TABLE #ScopedGrades;
        THROW 50002, N'Inference Control Violation: Minimum group size (3) not met.', 1;
    END

    -- 4) Open symmetric key, decrypt grades, compute aggregates, and close key
    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            CourseID,
            MAX(CourseName) AS CourseName,
            COUNT(DISTINCT StudentKey) AS StudentCount,
            CAST(AVG(TRY_CAST(CONVERT(NVARCHAR(20), DecryptByKey(GradeValue_Enc)) AS DECIMAL(5,2))) AS DECIMAL(5,2)) AS AvgGrade,
            MIN(TRY_CAST(CONVERT(NVARCHAR(20), DecryptByKey(GradeValue_Enc)) AS DECIMAL(5,2))) AS MinGrade,
            MAX(TRY_CAST(CONVERT(NVARCHAR(20), DecryptByKey(GradeValue_Enc)) AS DECIMAL(5,2))) AS MaxGrade
        FROM #ScopedGrades
        GROUP BY CourseID;

        CLOSE SYMMETRIC KEY SRMS_Key;
        DROP TABLE #ScopedGrades;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key')
            CLOSE SYMMETRIC KEY SRMS_Key;
        IF OBJECT_ID('tempdb..#ScopedGrades') IS NOT NULL
            DROP TABLE #ScopedGrades;
        THROW;
    END CATCH
END;
GO

/* ============================================================================
   3. sp_DepartmentAttendanceStats — Aggregate Attendance (Strict >= 3 Rule)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_DepartmentAttendanceStats
    @CallerUsername NVARCHAR(50),
    @Department     NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerUserID    INT;
    DECLARE @CallerRole      NVARCHAR(20);
    DECLARE @CallerClearance INT;

    -- 1) RBAC Guard (Guest is blocked; minimum ClearanceLevel = 2)
    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin,Instructor,TA,Student',
            @MinClearance   = 2,
            @OutUserID      = @CallerUserID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT
            @CallerUserID    = UserID,
            @CallerRole      = Role,
            @CallerClearance = ClearanceLevel
        FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));

        IF @CallerRole IS NULL
           OR @CallerRole NOT IN (N'Admin', N'Instructor', N'TA', N'Student')
           OR @CallerClearance < 2
            THROW 50001, N'RBAC Violation: Unauthorized role for attendance statistics.', 1;
    END

    -- 2) Pre-filter caller's permitted scope BEFORE any aggregation
    CREATE TABLE #ScopedAttendance (
        Department NVARCHAR(50),
        StudentKey INT,
        Status     BIT
    );

    IF @CallerRole IN (N'Admin', N'Instructor')
    BEGIN
        INSERT INTO #ScopedAttendance (Department, StudentKey, Status)
        SELECT s.Department, a.StudentKey, a.Status
        FROM dbo.ATTENDANCE a
        INNER JOIN dbo.STUDENT s ON s.StudentKey = a.StudentKey
        WHERE s.Department = @Department;
    END
    ELSE IF @CallerRole = N'TA'
    BEGIN
        INSERT INTO #ScopedAttendance (Department, StudentKey, Status)
        SELECT Department, StudentKey, Status
        FROM dbo.vw_Inference_TA_Attendance
        WHERE CallerUserID = @CallerUserID
          AND Department   = @Department;
    END
    ELSE IF @CallerRole = N'Student'
    BEGIN
        INSERT INTO #ScopedAttendance (Department, StudentKey, Status)
        SELECT Department, StudentKey, Status
        FROM dbo.vw_Inference_Student_Attendance
        WHERE CallerUserID = @CallerUserID
          AND Department   = @Department;
    END

    -- 3) Inference Control Check: query set size must be strictly >= 3
    DECLARE @StudentCount INT;
    SELECT @StudentCount = COUNT(DISTINCT StudentKey) FROM #ScopedAttendance;

    IF @StudentCount < 3
    BEGIN
        DROP TABLE #ScopedAttendance;
        THROW 50002, N'Inference Control Violation: Minimum group size (3) not met.', 1;
    END

    -- 4) Return aggregate attendance percentage
    SELECT
        @Department AS Department,
        COUNT(DISTINCT StudentKey) AS StudentCount,
        CAST(AVG(CAST(Status AS DECIMAL(5,2))) * 100 AS DECIMAL(5,2)) AS AttendancePercent
    FROM #ScopedAttendance;

    DROP TABLE #ScopedAttendance;
END;
GO

/* ============================================================================
   4. GRANT EXECUTE (Per Security Matrix & SP_Contract.md)
   ============================================================================ */
IF DATABASE_PRINCIPAL_ID(N'Admin') IS NOT NULL
BEGIN
    GRANT EXECUTE ON dbo.sp_GradeStats                TO [Admin], [Instructor], [TA], [Student];
    GRANT EXECUTE ON dbo.sp_DepartmentAttendanceStats TO [Admin], [Instructor], [TA], [Student];
END
GO

PRINT N'05_inference_control.sql completed successfully — Inference Control views and SPs ready.';
GO