/* ============================================================================
   File:        sql/02_seed_data.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Mahmoud Gad (Team Leader)
   Gate:        H1
   Description: Inserts invented test data into SRMS. Plaintext sensitive
                columns (*_Plain) are populated here and then encrypted and
                dropped by 03_encryption_auth.sql.
   Test Design:
     - Course 1 (CS301): 5 students  -> Inference PASS (>= 3)
     - Course 2 (DS302): 2 students  -> Inference FAIL (< 3)
     - Course 3 (CS101): 3 students  -> Inference EXACT BOUNDARY (= 3)
     - Dept 'Computer Science': 4 students -> Attendance Inference PASS
     - Dept 'Cybersecurity':    2 students -> Attendance Inference FAIL
     - ta1 assigned to Courses 1 & 2 ONLY (Course 3 = negative test)
     - Mix of IsPublished = 1 and IsPublished = 0 in GRADES
     - Top Secret rows in DisciplinaryRecords for MLS & Flow Control proofs
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. STUDENT (6 invented students across 2 departments)
   ============================================================================ */
INSERT INTO dbo.STUDENT (StudentID_Plain, FullName, Email, Phone_Plain, DOB, Department, ClearanceLevel)
VALUES
    (2024001, N'Omar Khaled',     N'omar.khaled@srms.edu',     N'01011110001', '2005-03-14', N'Computer Science', 2),
    (2024002, N'Salma Tarek',     N'salma.tarek@srms.edu',     N'01011110002', '2005-07-22', N'Computer Science', 2),
    (2024003, N'Yassin Adel',     N'yassin.adel@srms.edu',     N'01011110003', '2004-11-05', N'Computer Science', 2),
    (2024004, N'Nourhan Sameh',   N'nourhan.sameh@srms.edu',   N'01011110004', '2005-01-19', N'Computer Science', 2),
    (2024005, N'Kareem Hisham',   N'kareem.hisham@srms.edu',   N'01011110005', '2004-09-30', N'Cybersecurity',    2),
    (2024006, N'Mariam Sherif',   N'mariam.sherif@srms.edu',   N'01011110006', '2005-05-11', N'Cybersecurity',    2);
GO

/* ============================================================================
   2. INSTRUCTOR (2 invented instructors)
   ============================================================================ */
INSERT INTO dbo.INSTRUCTOR (FullName, Email, ClearanceLevel)
VALUES
    (N'Dr. Hany Mansour',  N'hany.mansour@srms.edu',  2),
    (N'Dr. Mona El-Sayed', N'mona.elsayed@srms.edu',  2);
GO

/* ============================================================================
   3. COURSE (3 courses with PublicInfo for Guest view)
   ============================================================================ */
INSERT INTO dbo.COURSE (CourseName, Description, PublicInfo, ClearanceLevel)
VALUES
    (N'CS301 - Database Security',
     N'Access control, encryption, inference, flow control, and MLS.',
     N'Open to Level 3 CS & DS students. Lectures: Sun & Tue 10:00 AM, Hall B2.', 1),

    (N'DS302 - Big Data Systems',
     N'Distributed storage and stream processing fundamentals.',
     N'Elective for Data Science track. Lectures: Mon 12:00 PM, Lab 4.', 1),

    (N'CS101 - Intro to Programming',
     N'Core programming concepts using Python.',
     N'Foundation course for Level 1. Open syllabus available on department board.', 1);
GO

/* ============================================================================
   4. USERS (All 5 roles covered; 2 students for "own data only" tests)
   ============================================================================ */
INSERT INTO dbo.USERS (Username_Plain, Password_Plain, Role, ClearanceLevel, StudentKey, InstructorID)
VALUES
    (N'admin1',   N'Admin@123',   N'Admin',      4, NULL, NULL),
    (N'inst1',    N'Inst@123',    N'Instructor', 3, NULL, 1),
    (N'inst2',    N'Inst@456',    N'Instructor', 3, NULL, 2),
    (N'ta1',      N'Ta@123',      N'TA',         2, NULL, NULL),
    (N'student1', N'Stud@123',    N'Student',    2, 1,    NULL), -- Omar Khaled (StudentKey = 1)
    (N'student2', N'Stud@456',    N'Student',    2, 2,    NULL), -- Salma Tarek (StudentKey = 2)
    (N'guest1',   N'Guest@123',   N'Guest',      1, NULL, NULL);
GO

/* ============================================================================
   5. Enrollments
      - Course 1: 5 students (Keys 1,2,3,4,5) -> >= 3
      - Course 2: 2 students (Keys 1,6)       -> < 3 (Inference negative test)
      - Course 3: 3 students (Keys 2,3,4)     -> = 3 (Exact boundary test)
   ============================================================================ */
INSERT INTO dbo.Enrollments (StudentKey, CourseID)
VALUES
    -- Course 1 (5 students)
    (1, 1), (2, 1), (3, 1), (4, 1), (5, 1),
    -- Course 2 (2 students)
    (1, 2), (6, 2),
    -- Course 3 (3 students)
    (2, 3), (3, 3), (4, 3);
GO

/* ============================================================================
   6. TA_Courses (ta1 = UserID 4 -> assigned to Courses 1 & 2, NOT Course 3)
   ============================================================================ */
INSERT INTO dbo.TA_Courses (UserID, CourseID)
VALUES
    (4, 1),
    (4, 2);
GO

/* ============================================================================
   7. GRADES (Secret - Level 3 | Mix of Published & Unpublished)
   ============================================================================ */
INSERT INTO dbo.GRADES (StudentKey, StudentID_Plain, CourseID, GradeValue_Plain, IsPublished, ClearanceLevel)
VALUES
    -- Course 1 (5 grades: mix of published & unpublished)
    (1, 2024001, 1, 92.50, 1, 3),
    (2, 2024002, 1, 85.00, 1, 3),
    (3, 2024003, 1, 78.25, 1, 3),
    (4, 2024004, 1, 88.00, 0, 3), -- Unpublished
    (5, 2024005, 1, 91.00, 1, 3),

    -- Course 2 (2 grades -> Inference must block aggregates!)
    (1, 2024001, 2, 74.00, 0, 3), -- Unpublished (Student1 must NOT see this)
    (6, 2024006, 2, 81.50, 1, 3),

    -- Course 3 (3 grades -> Exact boundary = 3, Inference must allow)
    (2, 2024002, 3, 95.00, 1, 3),
    (3, 2024003, 3, 82.00, 1, 3),
    (4, 2024004, 3, 79.50, 0, 3);
GO

/* ============================================================================
   8. ATTENDANCE (Secret - Level 3 | Mix of Present=1 and Absent=0)
   ============================================================================ */
INSERT INTO dbo.ATTENDANCE (StudentKey, CourseID, Status, ClearanceLevel)
VALUES
    -- Course 1
    (1, 1, 1, 3),
    (2, 1, 1, 3),
    (3, 1, 0, 3),
    (4, 1, 1, 3),
    (5, 1, 0, 3),
    -- Course 2
    (1, 2, 1, 3),
    (6, 2, 1, 3),
    -- Course 3
    (2, 3, 0, 3),
    (3, 3, 1, 3),
    (4, 3, 1, 3);
GO

/* ============================================================================
   9. DisciplinaryRecords (Top Secret - Level 4 | MLS & Flow Control proof)
   ============================================================================ */
INSERT INTO dbo.DisciplinaryRecords (StudentKey, IncidentSummary, RecordedBy, ClearanceLevel)
VALUES
    (3, N'Academic integrity warning — unauthorized lab code sharing.', 1, 4),
    (5, N'Confidential conduct review — pending committee hearing.',    1, 4);
GO

/* ============================================================================
   10. RoleRequests (1 initial Pending row so 08b can be tested right away)
       student2 (UserID = 6) requests upgrade to TA; student1 & ta1 left free
       for Ahmed's 08a submission tests.
   ============================================================================ */
INSERT INTO dbo.RoleRequests (UserID, CurrentRole, RequestedRole, Reason, Comments, Status)
VALUES
    (6, N'Student', N'TA',
     N'Top grade in CS101 and CS301; nominated to assist in lab sessions.',
     N'Available Sun and Tue afternoons.',
     N'Pending');
GO

PRINT N'02_seed_data.sql completed successfully — all test records inserted.';
GO