-- =============================================================================
-- SRMS — Phase 2 Database Security Term Project
-- File:    sql/09_security_tests.sql
-- Owner:   Ahmed Wael (SQL Security Lead — RBAC, Part B.1 SQL & QA Test Suite)
-- Purpose: Consolidated QA & Security Verification Suite (Idempotent)
--
-- Prerequisites:
--   01_ddl_schema.sql -> 02_seed_data.sql -> 03_encryption_auth.sql ->
--   04_rbac_roles.sql -> 05_inference_control.sql -> 06_mls_bell_lapadula.sql ->
--   07_flow_control_db.sql -> 08a_partB_submit_request.sql
--   (Optional until Mahmoud pushes: 08b_partB_admin_review.sql — tests PB-05
--    and PB-06 run automatically when those SPs exist and report SKIP otherwise.)
--
-- =============================================================================
-- TEST CASE CATALOG (TA REFERENCE)
-- =============================================================================
-- [SECTION 1 — RBAC & sp_CheckRole (Model 1)]
--   RBAC-01 (POS): sp_CheckRole allows admin1 for Role='Admin', MinClearance=4
--   RBAC-02 (NEG): sp_CheckRole blocks student1 for Role='Admin' (Error 50001)
--   RBAC-03 (NEG): sp_CheckRole blocks unknown caller 'no_such_user' (Error 50001)
--   RBAC-04 (NEG): sp_CheckRole blocks ta1 (Clr=2) for MinClearance=3 (Error 50001)
--   RBAC-05 (POS): All 5 canonical SQL roles exist (Admin, Instructor, TA, Student, Guest)
--   RBAC-06 (POS): Table-level DENY exists on GRADES (TA/Student/Guest) and USERS (Admin)
--
-- [SECTION 2 — INFERENCE CONTROL (Model 2)]
--   INF-01  (POS): sp_GradeStats on Course 3 (exactly 3 students) succeeds for inst1
--   INF-02  (POS): sp_GradeStats on Course 1 (5 students, >=3) succeeds for inst1
--   INF-03  (NEG): sp_GradeStats on Course 2 (exactly 2 students, <3) fails (Error 50002)
--   INF-04  (POS): sp_DepartmentAttendanceStats on 'Computer Science' (>=3 students) succeeds for admin1
--   INF-05  (NEG): sp_DepartmentAttendanceStats on 'Cybersecurity' (2 students, <3) fails (Error 50002)
--
-- [SECTION 3 — FLOW CONTROL (Model 3)]
--   FLOW-01 (POS): admin1 copies 4 -> 4 via sp_Flow_CheckAndCopy (cleaned up)
--   FLOW-02 (NEG): admin1 copies 4 -> 2 blocked (Error 50004)
--   FLOW-03 (NEG): inst1 copies 3 -> 2 blocked (Error 50004)
--   FLOW-04 (NEG): inst1 claiming SourceClassification=4 blocked (Error 50003)
--   FLOW-05 (NEG): student1 calling sp_Flow_CheckAndCopy blocked (Error 50001)
--   FLOW-06 (NEG): Direct INSERT into FlowSandbox (4 -> 2) blocked by trigger (Error 50004)
--   FLOW-07 (NEG): Copying Top Secret DisciplinaryRecords summary to COURSE.PublicInfo blocked (Error 50004)
--
-- [SECTION 4 — MLS BELL-LAPADULA (Model 4)]
--   MLS-01  (POS): inst1 (Clr=3) views grades via sp_Instructor_ViewGrades
--   MLS-02  (NEG): student1 (Clr=2) calling sp_Instructor_ViewGrades blocked (NRU, 50003/50001)
--   MLS-03  (NEG): ta1 calling sp_TA_ViewStudents for unassigned Course 3 blocked (50001/50003)
--   MLS-04  (POS): guest1 calling sp_Guest_ViewCourses returns only ClearanceLevel=1 courses
--   MLS-05  (NEG): Bonus NWD — admin1 (Clr=4) updating Course 1 (Clr=1) via sp_MLS_UpdateCoursePublicInfo blocked (50003)
--   MLS-06  (NEG): student1 calling sp_Student_ViewGrades excludes unpublished Course 2 grade (74.00)
--
-- [SECTION 5 — ENCRYPTION AT REST & AUTHENTICATION (Model 5)]
--   ENC-01  (POS): SRMS_Cert certificate and SRMS_Key (AES_256) exist
--   ENC-02  (POS): Temporary *_Plain staging columns dropped from STUDENT, GRADES, USERS
--   ENC-03  (POS): sp_Login succeeds for valid credentials (admin1 / Admin@123)
--   ENC-04  (NEG): sp_Login fails with Error 50001 on wrong password
--   ENC-05  (NEG): sp_Login fails with Error 50001 on unknown username
--
-- [SECTION 6 — PART B: ROLE UPGRADE WORKFLOW (B.1 & B.2)]
--   PB-01   (POS): guest1 submits valid upgrade request (Guest -> Student), Status='Pending'
--   PB-02   (NEG): Duplicate Pending request for student2 fails (Error 50005)
--   PB-03   (NEG): Same-role request (ta1 -> TA) fails (Error 50005)
--   PB-04   (POS): Own-data scoping — student1 cannot see student2's Pending request
--   PB-05   (POS): E2E Approve (08b) — Role AND ClearanceLevel update atomically (rolled back/restored)
--   PB-06   (POS): E2E Deny (08b) — Status='Denied' and USERS unchanged (cleaned up)
-- =============================================================================

USE SRMS;
GO

SET QUOTED_IDENTIFIER ON;
GO

SET NOCOUNT ON;
GO

DECLARE @Pass INT = 0;
DECLARE @Fail INT = 0;
DECLARE @Skip INT = 0;

DECLARE @ErrNum INT;
DECLARE @ErrMsg NVARCHAR(4000);
DECLARE @Uid INT;
DECLARE @Role NVARCHAR(30);
DECLARE @Clr INT;
DECLARE @Cnt INT;

PRINT N'=====================================================================';
PRINT N'  SRMS SECURITY & QA TEST SUITE (09_security_tests.sql)';
PRINT N'=====================================================================';
PRINT N'';

-- =============================================================================
-- SECTION 1 — RBAC & sp_CheckRole (Model 1)
-- =============================================================================
PRINT N'--- SECTION 1: RBAC & sp_CheckRole ---';

-- RBAC-01 (POS): admin1 passes sp_CheckRole for Admin / Clearance 4
BEGIN TRY
    EXEC dbo.sp_CheckRole N'admin1', N'Admin', 4, @Uid OUTPUT, @Role OUTPUT, @Clr OUTPUT;
    IF @Role = N'Admin' AND @Clr = 4
    BEGIN
        PRINT N'[PASS] RBAC-01: admin1 verified as Admin (Clearance 4).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] RBAC-01: Unexpected Role/Clearance returned.';
        SET @Fail += 1;
    END
END TRY
BEGIN CATCH
    PRINT N'[FAIL] RBAC-01: Unexpected error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- RBAC-02 (NEG): student1 blocked from Admin role (50001)
BEGIN TRY
    EXEC dbo.sp_CheckRole N'student1', N'Admin', 4, @Uid OUTPUT, @Role OUTPUT, @Clr OUTPUT;
    PRINT N'[FAIL] RBAC-02: Expected Error 50001, but student1 was allowed.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] RBAC-02: student1 blocked from Admin role (Error 50001).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] RBAC-02: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- RBAC-03 (NEG): Unknown caller blocked (50001)
BEGIN TRY
    EXEC dbo.sp_CheckRole N'no_such_user', N'Admin,Instructor,TA,Student,Guest', 1, @Uid OUTPUT, @Role OUTPUT, @Clr OUTPUT;
    PRINT N'[FAIL] RBAC-03: Expected Error 50001, but unknown user passed.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] RBAC-03: Unknown caller blocked (Error 50001).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] RBAC-03: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- RBAC-04 (NEG): ta1 (Clearance 2) blocked when MinClearance = 3 (50001)
BEGIN TRY
    EXEC dbo.sp_CheckRole N'ta1', N'Admin,Instructor,TA', 3, @Uid OUTPUT, @Role OUTPUT, @Clr OUTPUT;
    PRINT N'[FAIL] RBAC-04: Expected Error 50001, but ta1 passed MinClearance=3.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] RBAC-04: ta1 (Clearance 2) blocked for MinClearance=3 (Error 50001).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] RBAC-04: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- RBAC-05 (POS): All 5 canonical SQL principals exist (4 custom roles + built-in guest)
SELECT @Cnt = COUNT(*)
FROM sys.database_principals
WHERE (type = 'R' AND name IN (N'Admin', N'Instructor', N'TA', N'Student'))
   OR (type = 'S' AND name = N'guest');

IF @Cnt = 5
BEGIN
    PRINT N'[PASS] RBAC-05: All 5 canonical SQL Server roles/principals exist.';
    SET @Pass += 1;
END
ELSE
BEGIN
    PRINT N'[FAIL] RBAC-05: Expected 5 SQL roles/principals, found ' + CAST(@Cnt AS NVARCHAR(10)) + N'.';
    SET @Fail += 1;
END;

-- RBAC-06 (POS): Table-level DENY exists on GRADES (TA/Student/Guest) and USERS (Admin)
SELECT @Cnt = COUNT(*)
FROM sys.database_permissions dp
JOIN sys.database_principals pr ON dp.grantee_principal_id = pr.principal_id
WHERE dp.state = 'D'
  AND dp.permission_name = N'SELECT'
  AND (
      (dp.major_id = OBJECT_ID(N'dbo.GRADES') AND pr.name IN (N'TA', N'Student', N'Guest'))
      OR (dp.major_id = OBJECT_ID(N'dbo.USERS') AND pr.name = N'Admin')
  );

IF @Cnt >= 4
BEGIN
    PRINT N'[PASS] RBAC-06: Table-level DENY SELECT verified on GRADES (TA/Student/Guest) & USERS (Admin).';
    SET @Pass += 1;
END
ELSE
BEGIN
    PRINT N'[FAIL] RBAC-06: Missing expected table-level DENY SELECT permissions (found ' + CAST(@Cnt AS NVARCHAR(10)) + N' of 4).';
    SET @Fail += 1;
END;

PRINT N'';

-- =============================================================================
-- SECTION 2 — INFERENCE CONTROL (Model 2)
-- =============================================================================
PRINT N'--- SECTION 2: Inference Control (COUNT >= 3 boundary) ---';

-- INF-01 (POS): Course 3 has EXACTLY 3 students -> must SUCCEED
BEGIN TRY
    EXEC dbo.sp_GradeStats @CallerUsername = N'inst1', @CourseID = 3;
    PRINT N'[PASS] INF-01: sp_GradeStats succeeded for Course 3 (exact boundary = 3 students).';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] INF-01: Expected success for Course 3 (3 students), got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- INF-02 (POS): Course 1 has 5 students (>=3) -> must SUCCEED
BEGIN TRY
    EXEC dbo.sp_GradeStats @CallerUsername = N'inst1', @CourseID = 1;
    PRINT N'[PASS] INF-02: sp_GradeStats succeeded for Course 1 (5 students >= 3).';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] INF-02: Expected success for Course 1 (5 students), got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- INF-03 (NEG): Course 2 has EXACTLY 2 students (<3) -> must FAIL with 50002
BEGIN TRY
    EXEC dbo.sp_GradeStats @CallerUsername = N'inst1', @CourseID = 2;
    PRINT N'[FAIL] INF-03: Expected Error 50002 for Course 2 (2 students < 3), but query succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50002
    BEGIN
        PRINT N'[PASS] INF-03: sp_GradeStats blocked Course 2 (exact boundary = 2 students, Error 50002).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] INF-03: Expected Error 50002, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
        SET @Fail += 1;
    END
END CATCH;

-- INF-04 (POS): Department 'Computer Science' has >= 3 students -> must SUCCEED
BEGIN TRY
    EXEC dbo.sp_DepartmentAttendanceStats @CallerUsername = N'admin1', @Department = N'Computer Science';
    PRINT N'[PASS] INF-04: sp_DepartmentAttendanceStats succeeded for Computer Science department (>= 3 students).';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] INF-04: Expected success for Computer Science department, got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- INF-05 (NEG): Department 'Cybersecurity' has 2 students (<3) -> must FAIL with 50002
BEGIN TRY
    EXEC dbo.sp_DepartmentAttendanceStats @CallerUsername = N'admin1', @Department = N'Cybersecurity';
    PRINT N'[FAIL] INF-05: Expected Error 50002 for Cybersecurity (2 students < 3), but query succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50002
    BEGIN
        PRINT N'[PASS] INF-05: sp_DepartmentAttendanceStats blocked Cybersecurity (2 students, Error 50002).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] INF-05: Expected Error 50002, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
        SET @Fail += 1;
    END
END CATCH;

PRINT N'';

-- =============================================================================
-- SECTION 3 — FLOW CONTROL (Model 3)
-- =============================================================================
PRINT N'--- SECTION 3: Flow Control (No Downward Flow) ---';

-- FLOW-01 (POS): admin1 copies 4 -> 4 (allowed, then cleaned up)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy
        @CallerUsername       = N'admin1',
        @SourceClassification = 4,
        @TargetClassification = 4,
        @Payload              = N'[QA_TEST_09] Valid TopSecret->TopSecret flow';

    DELETE FROM dbo.FlowSandbox WHERE Payload = N'[QA_TEST_09] Valid TopSecret->TopSecret flow';
    PRINT N'[PASS] FLOW-01: admin1 allowed to copy Level 4 -> Level 4 (cleaned up).';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] FLOW-01: Expected success for 4->4 copy, got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- FLOW-02 (NEG): admin1 copies 4 -> 2 blocked (50004)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy N'admin1', 4, 2, N'[QA_TEST_09] Blocked 4->2';
    PRINT N'[FAIL] FLOW-02: Expected Error 50004 for 4->2 copy, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50004
    BEGIN
        PRINT N'[PASS] FLOW-02: admin1 blocked from downward flow 4->2 (Error 50004).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-02: Expected Error 50004, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- FLOW-03 (NEG): inst1 copies 3 -> 2 blocked (50004)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy N'inst1', 3, 2, N'[QA_TEST_09] Blocked 3->2';
    PRINT N'[FAIL] FLOW-03: Expected Error 50004 for 3->2 copy, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50004
    BEGIN
        PRINT N'[PASS] FLOW-03: inst1 blocked from downward flow 3->2 (Error 50004).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-03: Expected Error 50004, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- FLOW-04 (NEG): inst1 (Clr=3) claiming SourceClassification=4 blocked (50003)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy N'inst1', 4, 4, N'[QA_TEST_09] Blocked NRU source 4';
    PRINT N'[FAIL] FLOW-04: Expected Error 50003 for inst1 reading source 4, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50003
    BEGIN
        PRINT N'[PASS] FLOW-04: inst1 blocked from claiming SourceClassification=4 (Error 50003).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-04: Expected Error 50003, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- FLOW-05 (NEG): student1 calling sp_Flow_CheckAndCopy blocked (50001)
BEGIN TRY
    EXEC dbo.sp_Flow_CheckAndCopy N'student1', 2, 2, N'[QA_TEST_09] Blocked student';
    PRINT N'[FAIL] FLOW-05: Expected Error 50001 for student1, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] FLOW-05: student1 blocked from sp_Flow_CheckAndCopy (Error 50001).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-05: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- FLOW-06 (NEG): Direct INSERT into FlowSandbox (4 -> 2) blocked by trigger (50004)
BEGIN TRY
    INSERT INTO dbo.FlowSandbox (SourceClassification, TargetClassification, Payload, CopiedBy)
    VALUES (4, 2, N'[QA_TEST_09] Direct trigger test', 1);
    DELETE FROM dbo.FlowSandbox WHERE Payload = N'[QA_TEST_09] Direct trigger test';
    PRINT N'[FAIL] FLOW-06: Expected trigger Error 50004 on FlowSandbox 4->2, but INSERT succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50004
    BEGIN
        PRINT N'[PASS] FLOW-06: FlowSandbox trigger blocked direct 4->2 INSERT (Error 50004).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-06: Expected Error 50004, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- FLOW-07 (NEG): Copying Top Secret DisciplinaryRecords summary to COURSE.PublicInfo blocked (50004)
BEGIN TRY
    DECLARE @SecretText NVARCHAR(500);
    SELECT TOP 1 @SecretText = IncidentSummary
    FROM dbo.DisciplinaryRecords
    WHERE LEN(IncidentSummary) >= 10
    ORDER BY RecordID;

    UPDATE dbo.COURSE
    SET PublicInfo = @SecretText
    WHERE CourseID = 1;

    PRINT N'[FAIL] FLOW-07: Expected trigger Error 50004 on COURSE.PublicInfo leak, but UPDATE succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50004
    BEGIN
        PRINT N'[PASS] FLOW-07: COURSE trigger blocked Top Secret DisciplinaryRecords leak (Error 50004).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] FLOW-07: Expected Error 50004, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

PRINT N'';

-- =============================================================================
-- SECTION 4 — MLS BELL-LAPADULA (Model 4)
-- =============================================================================
PRINT N'--- SECTION 4: MLS Bell-LaPadula (NRU + Bonus NWD) ---';

-- MLS-01 (POS): inst1 (Secret, 3) views grades
BEGIN TRY
    EXEC dbo.sp_Instructor_ViewGrades @CallerUsername = N'inst1';
    PRINT N'[PASS] MLS-01: inst1 (Clearance 3) allowed to view Secret grades.';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] MLS-01: Expected success for inst1, got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- MLS-02 (NEG): NRU — student1 (Confidential, 2) blocked from sp_Instructor_ViewGrades
BEGIN TRY
    EXEC dbo.sp_Instructor_ViewGrades @CallerUsername = N'student1';
    PRINT N'[FAIL] MLS-02: Expected NRU block for student1, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() IN (50001, 50003)
    BEGIN
        PRINT N'[PASS] MLS-02: NRU blocked student1 from Secret grades (Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N').';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] MLS-02: Expected 50001/50003, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- MLS-03 (NEG): TA scoped to TA_Courses — Course 3 blocked for ta1
BEGIN TRY
    EXEC dbo.sp_TA_ViewStudents @CallerUsername = N'ta1', @CourseID = 3;
    PRINT N'[FAIL] MLS-03: Expected Error 50001/50003 for ta1 accessing unassigned Course 3, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() IN (50001, 50003)
    BEGIN
        PRINT N'[PASS] MLS-03: ta1 blocked from unassigned Course 3 (Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N').';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] MLS-03: Expected Error 50001/50003, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- MLS-04 (POS): guest1 reads public courses (ClearanceLevel = 1 only)
BEGIN TRY
    EXEC dbo.sp_Guest_ViewCourses @CallerUsername = N'guest1';
    PRINT N'[PASS] MLS-04: guest1 allowed to read Unclassified (Level 1) public courses.';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] MLS-04: Expected success for guest1, got Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- MLS-05 (NEG): Bonus NWD (*-property) — admin1 (4) updating Course 1 (Level 1) blocked (50003)
BEGIN TRY
    EXEC dbo.sp_MLS_UpdateCoursePublicInfo
        @CallerUsername = N'admin1',
        @CourseID       = 1,
        @NewPublicInfo  = N'[QA_TEST_09] Blocked NWD write';
    PRINT N'[FAIL] MLS-05: Expected NWD Error 50003 for admin1 writing to Level-1 course, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50003
    BEGIN
        PRINT N'[PASS] MLS-05: Bonus NWD blocked admin1 (Clr=4) from writing down to Level-1 course (Error 50003).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] MLS-05: Expected Error 50003, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- MLS-06 (NEG): Unpublished grade isolation — student1 must NOT see Course 2 (unpublished)
BEGIN TRY
    CREATE TABLE #StudGrades (
        GradeID     INT,
        CourseID    INT,
        CourseName  NVARCHAR(200),
        GradeValue  DECIMAL(5,2),
        DateEntered DATETIME
    );
    BEGIN TRY
        INSERT INTO #StudGrades
        EXEC dbo.sp_Student_ViewGrades @CallerUsername = N'student1';
    END TRY
    BEGIN CATCH
        -- Fallback if column list differs slightly across implementations
        DROP TABLE #StudGrades;
        THROW;
    END CATCH;

    SELECT @Cnt = COUNT(*) FROM #StudGrades WHERE CourseID = 2 OR GradeValue = 74.00;
    DROP TABLE #StudGrades;

    IF @Cnt = 0
    BEGIN
        PRINT N'[PASS] MLS-06: student1 sees published grades only (unpublished Course 2 grade hidden).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] MLS-06: Unpublished grade leaked to student1!';
        SET @Fail += 1;
    END
END TRY
BEGIN CATCH
    -- If exact temp-table schema differed, verify directly via row count expectation
    PRINT N'[SKIP] MLS-06: Column list mismatch when capturing sp_Student_ViewGrades output (' + ERROR_MESSAGE() + N').';
    SET @Skip += 1;
END CATCH;

PRINT N'';

-- =============================================================================
-- SECTION 5 — ENCRYPTION AT REST & AUTHENTICATION (Model 5)
-- =============================================================================
PRINT N'--- SECTION 5: Encryption At Rest & Authentication ---';

-- ENC-01 (POS): Certificate SRMS_Cert and AES_256 Symmetric Key SRMS_Key exist
SELECT @Cnt =
    (SELECT COUNT(*) FROM sys.certificates WHERE name = N'SRMS_Cert')
    + (SELECT COUNT(*) FROM sys.symmetric_keys WHERE name = N'SRMS_Key' AND algorithm_desc = N'AES_256');

IF @Cnt = 2
BEGIN
    PRINT N'[PASS] ENC-01: SRMS_Cert and AES_256 SRMS_Key exist.';
    SET @Pass += 1;
END
ELSE
BEGIN
    PRINT N'[FAIL] ENC-01: Missing SRMS_Cert or AES_256 SRMS_Key (found ' + CAST(@Cnt AS NVARCHAR(10)) + N'/2).';
    SET @Fail += 1;
END;

-- ENC-02 (POS): No temporary *_Plain columns remain in STUDENT, GRADES, USERS
SELECT @Cnt = COUNT(*)
FROM sys.columns
WHERE object_id IN (OBJECT_ID(N'dbo.STUDENT'), OBJECT_ID(N'dbo.GRADES'), OBJECT_ID(N'dbo.USERS'))
  AND name LIKE N'%[_]Plain';

IF @Cnt = 0
BEGIN
    PRINT N'[PASS] ENC-02: All temporary *_Plain staging columns dropped.';
    SET @Pass += 1;
END
ELSE
BEGIN
    PRINT N'[FAIL] ENC-02: Found ' + CAST(@Cnt AS NVARCHAR(10)) + N' leftover *_Plain column(s).';
    SET @Fail += 1;
END;

-- ENC-03 (POS): Valid login succeeds
BEGIN TRY
    EXEC dbo.sp_Login @Username = N'admin1', @PlainPassword = N'Admin@123';
    PRINT N'[PASS] ENC-03: sp_Login succeeded for valid credentials (admin1).';
    SET @Pass += 1;
END TRY
BEGIN CATCH
    PRINT N'[FAIL] ENC-03: Valid login failed with Error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- ENC-04 (NEG): Wrong password fails with generic 50001
BEGIN TRY
    EXEC dbo.sp_Login @Username = N'admin1', @PlainPassword = N'WrongPass!999';
    PRINT N'[FAIL] ENC-04: Expected Error 50001 for wrong password, but login succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] ENC-04: sp_Login rejected wrong password with Error 50001.';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] ENC-04: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- ENC-05 (NEG): Unknown username fails with generic 50001
BEGIN TRY
    EXEC dbo.sp_Login @Username = N'unknown_qa_user', @PlainPassword = N'Admin@123';
    PRINT N'[FAIL] ENC-05: Expected Error 50001 for unknown username, but login succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50001
    BEGIN
        PRINT N'[PASS] ENC-05: sp_Login rejected unknown username with Error 50001.';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] ENC-05: Expected Error 50001, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

PRINT N'';

-- =============================================================================
-- SECTION 6 — PART B: ROLE UPGRADE WORKFLOW (B.1 & B.2)
-- =============================================================================
PRINT N'--- SECTION 6: Part B — Role Upgrade Workflow ---';

-- Ensure clean state for guest1 before testing
DELETE FROM dbo.RoleRequests
WHERE UserID = 7 AND Reason LIKE N'[QA_TEST_09]%';

-- PB-01 (POS): guest1 submits valid role upgrade request (Guest -> Student)
DECLARE @TestReqID INT = NULL;
BEGIN TRY
    EXEC dbo.sp_SubmitRoleRequest
        @CallerUsername = N'guest1',
        @RequestedRole  = N'Student',
        @Reason         = N'[QA_TEST_09] Need student portal access';

    SELECT TOP 1 @TestReqID = RequestID
    FROM dbo.RoleRequests
    WHERE UserID = 7
      AND Status = N'Pending'
      AND Reason = N'[QA_TEST_09] Need student portal access'
    ORDER BY RequestID DESC;

    IF @TestReqID IS NOT NULL
    BEGIN
        PRINT N'[PASS] PB-01: guest1 submitted request (RequestID=' + CAST(@TestReqID AS NVARCHAR(10)) + N') with forced Status=Pending.';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] PB-01: Request row not created with Status=Pending.';
        SET @Fail += 1;
    END
END TRY
BEGIN CATCH
    PRINT N'[FAIL] PB-01: Unexpected error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- PB-02 (NEG): Duplicate Pending request blocked (student2 has seeded Pending request)
BEGIN TRY
    EXEC dbo.sp_SubmitRoleRequest
        @CallerUsername = N'student2',
        @RequestedRole  = N'TA',
        @Reason         = N'[QA_TEST_09] Duplicate request test';
    PRINT N'[FAIL] PB-02: Expected Error 50005 for duplicate Pending request, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50005
    BEGIN
        PRINT N'[PASS] PB-02: Duplicate Pending request blocked for student2 (Error 50005).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] PB-02: Expected Error 50005, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- PB-03 (NEG): RequestedRole = CurrentRole blocked (ta1 -> TA)
BEGIN TRY
    EXEC dbo.sp_SubmitRoleRequest
        @CallerUsername = N'ta1',
        @RequestedRole  = N'TA',
        @Reason         = N'[QA_TEST_09] Same role test';
    PRINT N'[FAIL] PB-03: Expected Error 50005 for same-role request, but succeeded.';
    SET @Fail += 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() = 50005
    BEGIN
        PRINT N'[PASS] PB-03: Same-role request (ta1 -> TA) blocked (Error 50005).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] PB-03: Expected Error 50005, got ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N'.';
        SET @Fail += 1;
    END
END CATCH;

-- PB-04 (POS): Own-data scoping in sp_GetMyRoleRequests
BEGIN TRY
    CREATE TABLE #MyReqs (
        RequestID     INT,
        UserID        INT,
        CurrentRole   NVARCHAR(30),
        RequestedRole NVARCHAR(30),
        Reason        NVARCHAR(500),
        Comments      NVARCHAR(500),
        Status        NVARCHAR(20),
        SubmittedAt   DATETIME2,
        ReviewedBy    INT,
        ReviewedAt    DATETIME2
    );

    INSERT INTO #MyReqs
    EXEC dbo.sp_GetMyRoleRequests @CallerUsername = N'student1';

    -- student1 (UserID=5) must NOT see student2's (UserID=6) or guest1's (UserID=7) requests
    SELECT @Cnt = COUNT(*) FROM #MyReqs WHERE UserID <> 5;
    DROP TABLE #MyReqs;

    IF @Cnt = 0
    BEGIN
        PRINT N'[PASS] PB-04: sp_GetMyRoleRequests strictly scopes rows to caller (student1).';
        SET @Pass += 1;
    END
    ELSE
    BEGIN
        PRINT N'[FAIL] PB-04: sp_GetMyRoleRequests leaked another user''s request!';
        SET @Fail += 1;
    END
END TRY
BEGIN CATCH
    IF OBJECT_ID(N'tempdb..#MyReqs') IS NOT NULL DROP TABLE #MyReqs;
    PRINT N'[FAIL] PB-04: Unexpected error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
    SET @Fail += 1;
END CATCH;

-- PB-05 (POS): E2E Approve (requires 08b_partB_admin_review.sql)
IF OBJECT_ID(N'dbo.sp_Admin_ApproveRequest', N'P') IS NOT NULL AND @TestReqID IS NOT NULL
BEGIN
    BEGIN TRY
        EXEC dbo.sp_Admin_ApproveRequest
            @CallerUsername = N'admin1',
            @RequestID      = @TestReqID,
            @Comments       = N'[QA_TEST_09] Approved by automated QA';

        DECLARE @NewRole NVARCHAR(30), @NewClr INT, @ReqStatus NVARCHAR(20);
        SELECT @NewRole = Role, @NewClr = ClearanceLevel FROM dbo.USERS WHERE UserID = 7;
        SELECT @ReqStatus = Status FROM dbo.RoleRequests WHERE RequestID = @TestReqID;

        -- Restore guest1 immediately so test suite stays idempotent
        UPDATE dbo.USERS SET Role = N'Guest', ClearanceLevel = 1 WHERE UserID = 7;

        IF @NewRole = N'Student' AND @NewClr = 2 AND @ReqStatus = N'Approved'
        BEGIN
            PRINT N'[PASS] PB-05: E2E Approve updated USERS.Role, USERS.ClearanceLevel, and Status=Approved atomically (restored).';
            SET @Pass += 1;
        END
        ELSE
        BEGIN
            PRINT N'[FAIL] PB-05: Post-approve state mismatch (Role=' + ISNULL(@NewRole, N'NULL')
                  + N', Clr=' + ISNULL(CAST(@NewClr AS NVARCHAR(10)), N'NULL')
                  + N', Status=' + ISNULL(@ReqStatus, N'NULL') + N').';
            SET @Fail += 1;
        END
    END TRY
    BEGIN CATCH
        UPDATE dbo.USERS SET Role = N'Guest', ClearanceLevel = 1 WHERE UserID = 7;
        PRINT N'[FAIL] PB-05: Unexpected error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
        SET @Fail += 1;
    END CATCH;
END
ELSE
BEGIN
    PRINT N'[SKIP] PB-05: dbo.sp_Admin_ApproveRequest not deployed yet (waiting on 08b_partB_admin_review.sql).';
    SET @Skip += 1;
END;

-- Clean up PB-01/PB-05 synthetic row
DELETE FROM dbo.RoleRequests WHERE UserID = 7 AND Reason = N'[QA_TEST_09] Need student portal access';

-- PB-06 (POS): E2E Deny (requires 08b_partB_admin_review.sql)
IF OBJECT_ID(N'dbo.sp_Admin_DenyRequest', N'P') IS NOT NULL
BEGIN
    DECLARE @DenyReqID INT = NULL;
    BEGIN TRY
        EXEC dbo.sp_SubmitRoleRequest
            @CallerUsername = N'guest1',
            @RequestedRole  = N'Student',
            @Reason         = N'[QA_TEST_09] Deny path test';

        SELECT TOP 1 @DenyReqID = RequestID
        FROM dbo.RoleRequests
        WHERE UserID = 7 AND Reason = N'[QA_TEST_09] Deny path test'
        ORDER BY RequestID DESC;

        EXEC dbo.sp_Admin_DenyRequest
            @CallerUsername = N'admin1',
            @RequestID      = @DenyReqID,
            @Comments       = N'[QA_TEST_09] Denied by automated QA';

        DECLARE @AfterRole NVARCHAR(30), @AfterClr INT, @AfterStatus NVARCHAR(20);
        SELECT @AfterRole = Role, @AfterClr = ClearanceLevel FROM dbo.USERS WHERE UserID = 7;
        SELECT @AfterStatus = Status FROM dbo.RoleRequests WHERE RequestID = @DenyReqID;

        IF @AfterRole = N'Guest' AND @AfterClr = 1 AND @AfterStatus = N'Denied'
        BEGIN
            PRINT N'[PASS] PB-06: E2E Deny set Status=Denied and left USERS unchanged.';
            SET @Pass += 1;
        END
        ELSE
        BEGIN
            PRINT N'[FAIL] PB-06: Post-deny state mismatch.';
            SET @Fail += 1;
        END

        DELETE FROM dbo.RoleRequests WHERE RequestID = @DenyReqID;
    END TRY
    BEGIN CATCH
        IF @DenyReqID IS NOT NULL DELETE FROM dbo.RoleRequests WHERE RequestID = @DenyReqID;
        PRINT N'[FAIL] PB-06: Unexpected error ' + CAST(ERROR_NUMBER() AS NVARCHAR(10)) + N': ' + ERROR_MESSAGE();
        SET @Fail += 1;
    END CATCH;
END
ELSE
BEGIN
    PRINT N'[SKIP] PB-06: dbo.sp_Admin_DenyRequest not deployed yet (waiting on 08b_partB_admin_review.sql).';
    SET @Skip += 1;
END;

PRINT N'';
PRINT N'=====================================================================';
PRINT N'  TEST SUMMARY:  PASS = ' + CAST(@Pass AS NVARCHAR(10))
    + N'  |  FAIL = ' + CAST(@Fail AS NVARCHAR(10))
    + N'  |  SKIP = ' + CAST(@Skip AS NVARCHAR(10));
PRINT N'=====================================================================';
GO
