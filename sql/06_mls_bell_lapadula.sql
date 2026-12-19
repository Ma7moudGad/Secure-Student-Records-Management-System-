/* ============================================================================
   File:        sql/06_mls_bell_lapadula.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Marwan Alaa (MLS Security & Academic Staff GUI Engineer)
   Model:       Security Model 4 — Multi-Level Security (Bell-LaPadula)
                  • Mandatory No Read Up (NRU) — Simple Security Property
                  • Bonus (+1) No Write Down (NWD) — *-Property
                  • Academic Staff SPs (Instructor, TA, Guest)
   Contract:    Matches docs/SP_Contract.md v1.0 (Section 5) 100%
   Depends on:  01_ddl_schema.sql, 02_seed_data.sql, 03_encryption_auth.sql,
                04_rbac_roles.sql (5 roles + dbo.sp_CheckRole)
   Error Codes: 50001 RBAC | 50003 MLS (NRU / NWD)
   ============================================================================ */

USE SRMS;
GO

SET ANSI_NULLS ON;
GO
SET QUOTED_IDENTIFIER ON;
GO
SET NOCOUNT ON;
GO

/* ============================================================================
   1. UNCLASSIFIED VIEW — PUBLIC COURSE CATALOG (NRU BASELINE)
   Classification: 1 (Unclassified)
   ============================================================================ */
CREATE OR ALTER VIEW dbo.vw_MLS_PublicCourses
AS
    SELECT
        c.CourseID,
        c.CourseName,
        c.Description,
        c.PublicInfo
    FROM dbo.COURSE AS c
    WHERE c.ClearanceLevel = 1;
GO

/* ============================================================================
   2. dbo.sp_Instructor_ViewGrades  (SP_Contract Section 5)
      Returns: GradeID, StudentKey, StudentID, StudentName, CourseID,
               CourseName, GradeValue, DateEntered, IsPublished
      Allowed: Admin, Instructor (Clearance >= 3)
      NRU:     Blocks TA / Student / Guest with error 50003
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Instructor_ViewGrades
    @CallerUsername NVARCHAR(50),
    @CourseID       INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    -- 1. Verify caller exists via shared RBAC guard (throws 50001 if invalid)
    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
         @MinClearance   = 1,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    -- 2. Bell-LaPadula No Read Up (NRU): GRADES is Secret (Level 3)
    IF @Clr < 3 OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50003, N'MLS Violation (No Read Up): Insufficient clearance to read Secret grades (Level 3 required).', 1;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            g.GradeID,
            g.StudentKey,
            CONVERT(NVARCHAR(20), DecryptByKey(g.StudentID_Enc)) AS StudentID,
            s.FullName                                           AS StudentName,
            g.CourseID,
            c.CourseName,
            CONVERT(DECIMAL(5,2),
                    CONVERT(NVARCHAR(20), DecryptByKey(g.GradeValue_Enc))) AS GradeValue,
            g.DateEntered,
            g.IsPublished
        FROM dbo.GRADES AS g
        INNER JOIN dbo.STUDENT AS s ON s.StudentKey = g.StudentKey
        INNER JOIN dbo.COURSE  AS c ON c.CourseID   = g.CourseID
        WHERE (@CourseID IS NULL OR g.CourseID = @CourseID)
        ORDER BY g.CourseID, g.StudentKey;

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH
END;
GO

/* ============================================================================
   3. dbo.sp_Instructor_SaveGrade  (SP_Contract Section 5)
      Returns: GradeID, StatusMessage
      Allowed: Admin, Instructor (Clearance >= 3)
      Encrypts both StudentID_Enc and GradeValue_Enc as NVARCHAR(20) using
      AES_256 SRMS_Key (matching 03_encryption_auth.sql & 07_flow_control_db.sql)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Instructor_SaveGrade
    @CallerUsername NVARCHAR(50),
    @StudentKey     INT,
    @CourseID       INT,
    @GradeValue     DECIMAL(5,2)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
         @MinClearance   = 1,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    -- Bell-LaPadula: GRADES is Secret (Level 3)
    IF @Clr < 3 OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50003, N'MLS Violation: Only Secret-clearance Instructors or Admins may save grades.', 1;

    IF @GradeValue IS NULL OR @GradeValue < 0 OR @GradeValue > 100
        THROW 50003, N'Validation Error: GradeValue must be between 0.00 and 100.00.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.Enrollments
        WHERE StudentKey = @StudentKey AND CourseID = @CourseID
    )
        THROW 50001, N'Enrollment Error: Student is not enrolled in the selected course.', 1;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        DECLARE @StudentIDText NVARCHAR(20);
        DECLARE @GradeID       INT;

        SELECT @StudentIDText = CONVERT(NVARCHAR(20), DecryptByKey(StudentID_Enc))
        FROM dbo.STUDENT
        WHERE StudentKey = @StudentKey;

        SELECT @GradeID = GradeID
        FROM dbo.GRADES
        WHERE StudentKey = @StudentKey AND CourseID = @CourseID;

        IF @GradeID IS NULL
        BEGIN
            INSERT INTO dbo.GRADES (
                StudentKey,
                StudentID_Enc,
                CourseID,
                GradeValue_Enc,
                DateEntered,
                IsPublished,
                ClearanceLevel
            )
            VALUES (
                @StudentKey,
                EncryptByKey(Key_GUID('SRMS_Key'), @StudentIDText),
                @CourseID,
                EncryptByKey(Key_GUID('SRMS_Key'), CONVERT(NVARCHAR(20), @GradeValue)),
                GETDATE(),
                0,  -- Unpublished by default until Instructor publishes (TA Note 1)
                3
            );
            SET @GradeID = CONVERT(INT, SCOPE_IDENTITY());
        END
        ELSE
        BEGIN
            UPDATE dbo.GRADES
            SET StudentID_Enc  = EncryptByKey(Key_GUID('SRMS_Key'), @StudentIDText),
                GradeValue_Enc = EncryptByKey(Key_GUID('SRMS_Key'), CONVERT(NVARCHAR(20), @GradeValue)),
                DateEntered    = GETDATE()
            WHERE GradeID = @GradeID;
        END

        CLOSE SYMMETRIC KEY SRMS_Key;

        SELECT
            @GradeID AS GradeID,
            N'Grade saved and encrypted at rest (AES-256).' AS StatusMessage;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH
END;
GO

/* ============================================================================
   4. dbo.sp_Instructor_PublishGrade  (SP_Contract Section 5 / TA Note 1)
      Returns: StatusMessage
      Allowed: Admin, Instructor (Clearance >= 3)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Instructor_PublishGrade
    @CallerUsername NVARCHAR(50),
    @GradeID        INT,
    @IsPublished    BIT = 1
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
         @MinClearance   = 1,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    IF @Clr < 3 OR @Role NOT IN (N'Admin', N'Instructor')
        THROW 50003, N'MLS Violation: Only Instructors or Admins may publish grades.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.GRADES WHERE GradeID = @GradeID)
        THROW 50001, N'Grade record not found.', 1;

    UPDATE dbo.GRADES
    SET IsPublished = @IsPublished
    WHERE GradeID = @GradeID;

    SELECT CASE
        WHEN @IsPublished = 1 THEN N'Grade published — now visible to Student.'
        ELSE N'Grade unpublished — hidden from Student.'
    END AS StatusMessage;
END;
GO

/* ============================================================================
   5. dbo.sp_ViewAttendance  (SP_Contract Section 5 / TA Note 3)
      Returns: AttendanceID, StudentKey, StudentName, CourseID, CourseName,
               Status, DateRecorded
      Allowed: Admin, Instructor (all courses), TA (TA_Courses ONLY)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_ViewAttendance
    @CallerUsername NVARCHAR(50),
    @CourseID       INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    -- TA Clarification Note 3: controlled SP exception scoped strictly to TA_Courses
    IF @Role = N'TA'
    BEGIN
        IF @CourseID IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM dbo.TA_Courses
            WHERE UserID = @UserID AND CourseID = @CourseID
        )
            THROW 50003, N'MLS / RBAC Violation: TA is not assigned to this course.', 1;

        SELECT
            a.AttendanceID,
            a.StudentKey,
            s.FullName AS StudentName,
            a.CourseID,
            c.CourseName,
            CASE a.Status WHEN 1 THEN N'Present' ELSE N'Absent' END AS Status,
            a.DateRecorded
        FROM dbo.ATTENDANCE AS a
        INNER JOIN dbo.TA_Courses AS tc ON tc.CourseID  = a.CourseID
                                       AND tc.UserID    = @UserID
        INNER JOIN dbo.STUDENT    AS s  ON s.StudentKey = a.StudentKey
        INNER JOIN dbo.COURSE     AS c  ON c.CourseID   = a.CourseID
        WHERE (@CourseID IS NULL OR a.CourseID = @CourseID)
        ORDER BY a.DateRecorded DESC, a.CourseID, a.StudentKey;
        RETURN;
    END

    -- Admin / Instructor (Secret / Top Secret)
    IF @Clr < 3
        THROW 50003, N'MLS Violation (No Read Up): Insufficient clearance to view all attendance.', 1;

    SELECT
        a.AttendanceID,
        a.StudentKey,
        s.FullName AS StudentName,
        a.CourseID,
        c.CourseName,
        CASE a.Status WHEN 1 THEN N'Present' ELSE N'Absent' END AS Status,
        a.DateRecorded
    FROM dbo.ATTENDANCE AS a
    INNER JOIN dbo.STUDENT AS s ON s.StudentKey = a.StudentKey
    INNER JOIN dbo.COURSE  AS c ON c.CourseID   = a.CourseID
    WHERE (@CourseID IS NULL OR a.CourseID = @CourseID)
    ORDER BY a.DateRecorded DESC, a.CourseID, a.StudentKey;
END;
GO

/* ============================================================================
   6. dbo.sp_TA_ViewStudents  (SP_Contract Section 5)
      Returns: StudentKey, StudentID, FullName, Email, Department,
               CourseID, CourseName
      Allowed: Admin, TA (STRICTLY scoped to TA_Courses; ZERO grade access)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_TA_ViewStudents
    @CallerUsername NVARCHAR(50),
    @CourseID       INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,TA',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    -- Explicit check when TA requests a specific unassigned course
    IF @Role = N'TA' AND @CourseID IS NOT NULL
    BEGIN
        IF NOT EXISTS (
            SELECT 1 FROM dbo.TA_Courses
            WHERE UserID = @UserID AND CourseID = @CourseID
        )
            THROW 50001, N'RBAC Violation: TA is not assigned to the requested course.', 1;
    END

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        -- Strictly NO join to dbo.GRADES (zero grade access end-to-end)
        IF @Role = N'TA'
        BEGIN
            SELECT
                s.StudentKey,
                CONVERT(NVARCHAR(20), DecryptByKey(s.StudentID_Enc)) AS StudentID,
                s.FullName,
                s.Email,
                s.Department,
                e.CourseID,
                c.CourseName
            FROM dbo.Enrollments AS e
            INNER JOIN dbo.TA_Courses AS tc ON tc.CourseID  = e.CourseID
                                           AND tc.UserID    = @UserID
            INNER JOIN dbo.STUDENT    AS s  ON s.StudentKey = e.StudentKey
            INNER JOIN dbo.COURSE     AS c  ON c.CourseID   = e.CourseID
            WHERE (@CourseID IS NULL OR e.CourseID = @CourseID)
            ORDER BY e.CourseID, s.StudentKey;
        END
        ELSE
        BEGIN
            SELECT
                s.StudentKey,
                CONVERT(NVARCHAR(20), DecryptByKey(s.StudentID_Enc)) AS StudentID,
                s.FullName,
                s.Email,
                s.Department,
                e.CourseID,
                c.CourseName
            FROM dbo.Enrollments AS e
            INNER JOIN dbo.STUDENT AS s ON s.StudentKey = e.StudentKey
            INNER JOIN dbo.COURSE  AS c ON c.CourseID   = e.CourseID
            WHERE (@CourseID IS NULL OR e.CourseID = @CourseID)
            ORDER BY e.CourseID, s.StudentKey;
        END

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key' AND database_id = DB_ID())
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH
END;
GO

/* ============================================================================
   7. dbo.sp_TA_SaveAttendance  (SP_Contract Section 5)
      Returns: StatusMessage
      Allowed: Admin, Instructor, TA (TA strictly scoped to TA_Courses)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_TA_SaveAttendance
    @CallerUsername NVARCHAR(50),
    @StudentKey     INT,
    @CourseID       INT,
    @Status         BIT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA',
         @MinClearance   = 2,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    -- TA must be assigned to @CourseID in dbo.TA_Courses
    IF @Role = N'TA' AND NOT EXISTS (
        SELECT 1 FROM dbo.TA_Courses
        WHERE UserID = @UserID AND CourseID = @CourseID
    )
        THROW 50001, N'RBAC Violation: TA is not assigned to this course.', 1;

    IF NOT EXISTS (
        SELECT 1 FROM dbo.Enrollments
        WHERE StudentKey = @StudentKey AND CourseID = @CourseID
    )
        THROW 50001, N'Enrollment Error: Student is not enrolled in this course.', 1;

    -- Insert new attendance row or update today's record for the same student/course
    IF EXISTS (
        SELECT 1 FROM dbo.ATTENDANCE
        WHERE StudentKey = @StudentKey
          AND CourseID   = @CourseID
          AND CAST(DateRecorded AS DATE) = CAST(GETDATE() AS DATE)
    )
    BEGIN
        UPDATE dbo.ATTENDANCE
        SET Status       = @Status,
            DateRecorded = GETDATE()
        WHERE StudentKey = @StudentKey
          AND CourseID   = @CourseID
          AND CAST(DateRecorded AS DATE) = CAST(GETDATE() AS DATE);
    END
    ELSE
    BEGIN
        INSERT INTO dbo.ATTENDANCE (StudentKey, CourseID, Status, DateRecorded, ClearanceLevel)
        VALUES (@StudentKey, @CourseID, @Status, GETDATE(), 3);
    END

    SELECT CONCAT(
        N'Attendance saved: ',
        CASE @Status WHEN 1 THEN N'Present' ELSE N'Absent' END,
        N' (Course ', @CourseID, N', StudentKey ', @StudentKey, N').'
    ) AS StatusMessage;
END;
GO

/* ============================================================================
   8. dbo.sp_Guest_ViewCourses  (SP_Contract Section 5)
      Returns: CourseID, CourseName, Description, PublicInfo
      Allowed: All 5 roles (incl. Guest — Unclassified Level 1 only)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Guest_ViewCourses
    @CallerUsername NVARCHAR(50) = N'guest1'
AS
BEGIN
    SET NOCOUNT ON;

    -- Strictly reads Unclassified (Level 1) public view only.
    -- Zero Confidential, Secret, or Top Secret data reachable.
    SELECT
        CourseID,
        CourseName,
        Description,
        PublicInfo
    FROM dbo.vw_MLS_PublicCourses
    ORDER BY CourseID;
END;
GO

/* ============================================================================
   9. BONUS (+1): dbo.sp_MLS_UpdateCoursePublicInfo  (No Write Down - NWD)
      SP_Contract Section 5:
      Compares caller ClearanceLevel against COURSE.ClearanceLevel (1).
      If ClearanceLevel > 1, throws 50003:
        'MLS Violation (No Write Down): Higher clearance cannot write to lower classification.'
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_MLS_UpdateCoursePublicInfo
    @CallerUsername NVARCHAR(50),
    @CourseID       INT,
    @NewPublicInfo  NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @UserID INT, @Role NVARCHAR(20), @Clr INT, @CourseClr INT;

    EXEC dbo.sp_CheckRole
         @CallerUsername = @CallerUsername,
         @AllowedRoles   = N'Admin,Instructor,TA,Student,Guest',
         @MinClearance   = 1,
         @OutUserID      = @UserID OUTPUT,
         @OutRole        = @Role   OUTPUT,
         @OutClearance   = @Clr    OUTPUT;

    SELECT @CourseClr = ClearanceLevel
    FROM dbo.COURSE
    WHERE CourseID = @CourseID;

    IF @CourseClr IS NULL
        THROW 50001, N'Course not found.', 1;

    -- Bell-LaPadula *-Property (No Write Down): Subject.Clearance <= Object.Classification
    IF @Clr > @CourseClr
        THROW 50003, N'MLS Violation (No Write Down): Higher clearance cannot write to lower classification.', 1;

    UPDATE dbo.COURSE
    SET PublicInfo = @NewPublicInfo
    WHERE CourseID = @CourseID;

    SELECT N'Course public info updated successfully.' AS StatusMessage;
END;
GO

/* ============================================================================
   10. GRANT EXECUTE (Exact SQL Role Names from sql/04_rbac_roles.sql)
   ============================================================================ */
GRANT EXECUTE ON dbo.sp_Instructor_ViewGrades      TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.sp_Instructor_SaveGrade       TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.sp_Instructor_PublishGrade    TO [Admin], [Instructor];
GRANT EXECUTE ON dbo.sp_ViewAttendance             TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.sp_TA_ViewStudents            TO [Admin], [TA];
GRANT EXECUTE ON dbo.sp_TA_SaveAttendance          TO [Admin], [Instructor], [TA];
GRANT EXECUTE ON dbo.sp_Guest_ViewCourses          TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT EXECUTE ON dbo.sp_MLS_UpdateCoursePublicInfo TO [Admin], [Instructor], [TA], [Student], [Guest];
GRANT SELECT  ON dbo.vw_MLS_PublicCourses          TO [Admin], [Instructor], [TA], [Student], [Guest];
GO

PRINT N'06_mls_bell_lapadula.sql completed successfully — NRU, Bonus NWD, and academic SPs active.';
GO
