/* ============================================================================
   07_flow_control_tests.sql  -  Owner: Abdelrahman Ahmed
   Run in SSMS AFTER 01..07. Usernames match 02_seed_data.sql.
   Each test prints PASS / FAIL. Screenshot the Messages tab for the report.
   (Ahmed Wael can copy these blocks into 09_security_tests.sql.)
   ============================================================================ */
USE SRMS;
GO
SET NOCOUNT ON;

DECLARE @Admin      NVARCHAR(50) = N'admin1';       -- seed: Admin, clearance 4
DECLARE @Instructor NVARCHAR(50) = N'inst1';        -- seed: Instructor, clearance 3
DECLARE @StudentA   NVARCHAR(50) = N'student1';     -- seed: Omar (1 published + 1 unpublished grade)
DECLARE @StudentB   NVARCHAR(50) = N'student2';     -- seed: Salma (2 published grades)

DECLARE @r TABLE (StatusMessage NVARCHAR(200));

/* ---------------- FLOW CONTROL ---------------- */
-- F1: Admin 4 -> 4 allowed
BEGIN TRY
    INSERT @r EXEC dbo.sp_Flow_CheckAndCopy @Admin, 4, 4, N'F1 same-level copy';
    PRINT 'F1 PASS: Top Secret -> Top Secret allowed';
END TRY BEGIN CATCH PRINT 'F1 FAIL: ' + ERROR_MESSAGE(); END CATCH

-- F2: Admin 4 -> 2 must be blocked (50004)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy @Admin, 4, 2, N'F2 leak attempt';
    PRINT 'F2 FAIL: down-flow was NOT blocked';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50004, 'F2 PASS: ', 'F2 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- F3: Instructor 3 -> 2 must be blocked (50004)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy @Instructor, 3, 2, N'F3 leak attempt';
    PRINT 'F3 FAIL: down-flow was NOT blocked';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50004, 'F3 PASS: ', 'F3 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- F4: Instructor claims source level 4 -> No Read Up (50003)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy @Instructor, 4, 4, N'F4 read-up attempt';
    PRINT 'F4 FAIL: read-up was NOT blocked';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50003, 'F4 PASS: ', 'F4 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- F5: Student cannot call the flow SP (50001)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy @StudentA, 2, 2, N'F5';
    PRINT 'F5 FAIL: student was allowed';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50001, 'F5 PASS: ', 'F5 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- F6: Direct INSERT bypassing the SP -> trigger blocks (50004)
BEGIN TRY
    INSERT dbo.FlowSandbox (SourceClassification, TargetClassification, Payload, CopiedBy)
    SELECT 4, 2, N'F6 direct insert', MIN(UserID) FROM dbo.USERS;
    PRINT 'F6 FAIL: trigger did not fire';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50004, 'F6 PASS: ', 'F6 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- F7: Top Secret text into COURSE.PublicInfo -> trigger blocks (50004)
DECLARE @secret NVARCHAR(500) = (SELECT TOP 1 IncidentSummary FROM dbo.DisciplinaryRecords WHERE LEN(IncidentSummary) >= 10);
IF @secret IS NULL
    PRINT 'F7 SKIP: no DisciplinaryRecords seeded (need a row with 10+ chars)';
ELSE
BEGIN
    BEGIN TRY
        UPDATE dbo.COURSE SET PublicInfo = @secret WHERE CourseID = (SELECT MIN(CourseID) FROM dbo.COURSE);
        PRINT 'F7 FAIL: leak into COURSE was NOT blocked';
    END TRY
    BEGIN CATCH
        PRINT IIF(ERROR_NUMBER() = 50004, 'F7 PASS: ', 'F7 FAIL: ') + ERROR_MESSAGE();
    END CATCH
END

-- F8: normal COURSE update still works (trigger does not over-block)
BEGIN TRY
    UPDATE dbo.COURSE SET PublicInfo = PublicInfo WHERE CourseID = (SELECT MIN(CourseID) FROM dbo.COURSE);
    PRINT 'F8 PASS: ordinary COURSE update allowed';
END TRY BEGIN CATCH PRINT 'F8 FAIL: ' + ERROR_MESSAGE(); END CATCH

/* ---------------- STUDENT OWN-DATA ---------------- */
-- S1: StudentA grades == exactly StudentA's published rows (compare counts)
DECLARE @expA INT = (
    SELECT COUNT(*) FROM dbo.GRADES g JOIN dbo.USERS u ON u.StudentKey = g.StudentKey
    WHERE g.IsPublished = 1
      AND u.UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@StudentA))) AS NVARCHAR(50))));
DECLARE @g TABLE (GradeID INT, CourseID INT, CourseName NVARCHAR(100), GradeValue DECIMAL(5,2), DateEntered DATETIME);
INSERT @g EXEC dbo.sp_Student_ViewGrades @StudentA;
DECLARE @gotA INT = (SELECT COUNT(*) FROM @g);
PRINT IIF(@gotA = @expA, 'S1 PASS: ', 'S1 FAIL: ')
      + 'grades returned = ' + CAST(@gotA AS VARCHAR(10)) + ', expected = ' + CAST(@expA AS VARCHAR(10));

-- S2: student1's Course-2 grade (74.00) is UNPUBLISHED in the seed -> must not appear
DECLARE @leak INT = (SELECT COUNT(*) FROM @g WHERE CourseID = 2 OR GradeValue = 74.00);
PRINT IIF(@leak = 0, 'S2 PASS: unpublished grade not returned',
                     'S2 FAIL: unpublished grade leaked');

-- S3: profile of A and B differ (each sees only own row)
DECLARE @pa TABLE (StudentKey INT, StudentID NVARCHAR(20), FullName NVARCHAR(100), Email NVARCHAR(100), Phone NVARCHAR(20), DOB DATE, Department NVARCHAR(50), ClearanceLevel INT);
DECLARE @pb TABLE (StudentKey INT, StudentID NVARCHAR(20), FullName NVARCHAR(100), Email NVARCHAR(100), Phone NVARCHAR(20), DOB DATE, Department NVARCHAR(50), ClearanceLevel INT);
INSERT @pa EXEC dbo.sp_Student_ViewProfile @StudentA;
INSERT @pb EXEC dbo.sp_Student_ViewProfile @StudentB;
DECLARE @na INT = (SELECT COUNT(*) FROM @pa);
DECLARE @nb INT = (SELECT COUNT(*) FROM @pb);
DECLARE @ka INT = (SELECT MIN(StudentKey) FROM @pa);
DECLARE @kb INT = (SELECT MIN(StudentKey) FROM @pb);
PRINT IIF(@na = 1 AND @nb = 1 AND @ka <> @kb,
          'S3 PASS: each student gets exactly their own single row',
          'S3 FAIL: profile scoping broken');
-- S5: unknown caller (50001)
BEGIN TRY
    EXEC dbo.sp_Student_ViewAttendance N'no_such_user';
    PRINT 'S5 FAIL: unknown caller allowed';
END TRY BEGIN CATCH
    PRINT IIF(ERROR_NUMBER() = 50001, 'S5 PASS: ', 'S5 FAIL: ') + ERROR_MESSAGE();
END CATCH

-- Cleanup demo rows created by F1
DELETE dbo.FlowSandbox WHERE Payload IN (N'F1 same-level copy');
PRINT 'Done.';
GO
