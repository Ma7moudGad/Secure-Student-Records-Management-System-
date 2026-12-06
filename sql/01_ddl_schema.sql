/* ============================================================================
   File:        sql/01_ddl_schema.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Mahmoud Gad (Team Leader)
   Gate:        H1 (Schema Freeze)
   Description: Drops & recreates the SRMS database with all core and helper
                tables, keys, and base constraints.
   Notes:
     1. Clearance Levels: 1 = Unclassified, 2 = Confidential,
                          3 = Secret, 4 = Top Secret.
     2. Columns ending in `_Plain` are temporary staging columns populated by
        02_seed_data.sql, encrypted into `*_Enc` by 03_encryption_auth.sql,
        and then dropped by 03_encryption_auth.sql.
     3. Business CHECK/DEFAULT constraints on RoleRequests.Status are left
        for Ahmed Wael to add in 08a_partB_submit_request.sql.
   ============================================================================ */

USE master;
GO

-- Make script safely re-runnable on localhost
IF DB_ID(N'SRMS') IS NOT NULL
BEGIN
    ALTER DATABASE SRMS SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE SRMS;
END
GO

CREATE DATABASE SRMS;
GO

USE SRMS;
GO

/* ============================================================================
   1. STUDENT (Classification: Confidential - Level 2)
   ============================================================================ */
CREATE TABLE dbo.STUDENT (
    StudentKey      INT IDENTITY(1,1)   NOT NULL,
    StudentID_Plain INT                 NULL,       -- Temp: encrypted & dropped in 03
    StudentID_Enc   VARBINARY(256)      NULL,       -- AES_256 encrypted
    FullName        NVARCHAR(100)       NOT NULL,   -- Confidential
    Email           NVARCHAR(100)       NOT NULL,   -- Confidential
    Phone_Plain     NVARCHAR(20)        NULL,       -- Temp: encrypted & dropped in 03
    Phone_Enc       VARBINARY(256)      NULL,       -- AES_256 encrypted At Rest
    DOB             DATE                NOT NULL,   -- Confidential
    Department      NVARCHAR(50)        NOT NULL,   -- Unclassified
    ClearanceLevel  INT                 NOT NULL    CONSTRAINT DF_STUDENT_Clearance DEFAULT (2),

    CONSTRAINT PK_STUDENT PRIMARY KEY CLUSTERED (StudentKey),
    CONSTRAINT UQ_STUDENT_Email UNIQUE (Email),
    CONSTRAINT CK_STUDENT_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

/* ============================================================================
   2. INSTRUCTOR (Classification: Confidential - Level 2)
   ============================================================================ */
CREATE TABLE dbo.INSTRUCTOR (
    InstructorID    INT IDENTITY(1,1)   NOT NULL,
    FullName        NVARCHAR(100)       NOT NULL,   -- Confidential
    Email           NVARCHAR(100)       NOT NULL,   -- Confidential
    ClearanceLevel  INT                 NOT NULL    CONSTRAINT DF_INSTRUCTOR_Clearance DEFAULT (2),

    CONSTRAINT PK_INSTRUCTOR PRIMARY KEY CLUSTERED (InstructorID),
    CONSTRAINT UQ_INSTRUCTOR_Email UNIQUE (Email),
    CONSTRAINT CK_INSTRUCTOR_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

/* ============================================================================
   3. COURSE (Classification: Unclassified - Level 1)
   ============================================================================ */
CREATE TABLE dbo.COURSE (
    CourseID        INT IDENTITY(1,1)   NOT NULL,
    CourseName      NVARCHAR(100)       NOT NULL,   -- Unclassified
    Description     NVARCHAR(MAX)       NULL,       -- Unclassified
    PublicInfo      NVARCHAR(MAX)       NULL,       -- Visible to Guest
    ClearanceLevel  INT                 NOT NULL    CONSTRAINT DF_COURSE_Clearance DEFAULT (1),

    CONSTRAINT PK_COURSE PRIMARY KEY CLUSTERED (CourseID),
    CONSTRAINT CK_COURSE_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

/* ============================================================================
   4. GRADES (Classification: Secret - Level 3)
   ============================================================================ */
CREATE TABLE dbo.GRADES (
    GradeID          INT IDENTITY(1,1)  NOT NULL,
    StudentKey       INT                NOT NULL,
    StudentID_Plain  INT                NULL,       -- Temp: encrypted & dropped in 03
    StudentID_Enc    VARBINARY(256)     NULL,       -- AES_256 encrypted
    CourseID         INT                NOT NULL,
    GradeValue_Plain DECIMAL(5,2)       NULL,       -- Temp: encrypted & dropped in 03
    GradeValue_Enc   VARBINARY(256)     NULL,       -- AES_256 encrypted At Rest
    DateEntered      DATETIME           NOT NULL    CONSTRAINT DF_GRADES_DateEntered DEFAULT (GETDATE()),
    IsPublished      BIT                NOT NULL    CONSTRAINT DF_GRADES_IsPublished DEFAULT (0), -- TA Note 1
    ClearanceLevel   INT                NOT NULL    CONSTRAINT DF_GRADES_Clearance DEFAULT (3),

    CONSTRAINT PK_GRADES PRIMARY KEY CLUSTERED (GradeID),
    CONSTRAINT FK_GRADES_STUDENT FOREIGN KEY (StudentKey) REFERENCES dbo.STUDENT (StudentKey),
    CONSTRAINT FK_GRADES_COURSE  FOREIGN KEY (CourseID)   REFERENCES dbo.COURSE (CourseID),
    CONSTRAINT UQ_GRADES_StudentCourse UNIQUE (StudentKey, CourseID),
    CONSTRAINT CK_GRADES_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

/* ============================================================================
   5. ATTENDANCE (Classification: Secret - Level 3)
   ============================================================================ */
CREATE TABLE dbo.ATTENDANCE (
    AttendanceID    INT IDENTITY(1,1)   NOT NULL,
    StudentKey      INT                 NOT NULL,
    CourseID        INT                 NOT NULL,
    Status          BIT                 NOT NULL,   -- 1 = Present, 0 = Absent
    DateRecorded    DATETIME            NOT NULL    CONSTRAINT DF_ATTENDANCE_DateRecorded DEFAULT (GETDATE()),
    ClearanceLevel  INT                 NOT NULL    CONSTRAINT DF_ATTENDANCE_Clearance DEFAULT (3),

    CONSTRAINT PK_ATTENDANCE PRIMARY KEY CLUSTERED (AttendanceID),
    CONSTRAINT FK_ATTENDANCE_STUDENT FOREIGN KEY (StudentKey) REFERENCES dbo.STUDENT (StudentKey),
    CONSTRAINT FK_ATTENDANCE_COURSE  FOREIGN KEY (CourseID)   REFERENCES dbo.COURSE (CourseID),
    CONSTRAINT CK_ATTENDANCE_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

/* ============================================================================
   6. USERS (Authentication Table)
   ============================================================================ */
CREATE TABLE dbo.USERS (
    UserID          INT IDENTITY(1,1)   NOT NULL,
    Username_Plain  NVARCHAR(50)        NULL,       -- Temp: encrypted & dropped in 03
    Username_Enc    VARBINARY(256)      NULL,       -- AES_256 encrypted
    UsernameHash    VARBINARY(32)       NULL,       -- SHA-256 hash for deterministic lookup
    Password_Plain  NVARCHAR(100)       NULL,       -- Temp: hashed/encrypted & dropped in 03
    Password        VARBINARY(256)      NULL,       -- Salted SHA-256 + AES encrypted At Rest
    Salt            VARBINARY(16)       NULL,       -- Per-user random salt
    Role            NVARCHAR(20)        NOT NULL,
    ClearanceLevel  INT                 NOT NULL,
    StudentKey      INT                 NULL,       -- Link if Role = 'Student'
    InstructorID    INT                 NULL,       -- Link if Role = 'Instructor'

    CONSTRAINT PK_USERS PRIMARY KEY CLUSTERED (UserID),
    CONSTRAINT FK_USERS_STUDENT    FOREIGN KEY (StudentKey)   REFERENCES dbo.STUDENT (StudentKey),
    CONSTRAINT FK_USERS_INSTRUCTOR FOREIGN KEY (InstructorID) REFERENCES dbo.INSTRUCTOR (InstructorID),
    CONSTRAINT CK_USERS_Role CHECK (Role IN (N'Admin', N'Instructor', N'TA', N'Student', N'Guest')),
    CONSTRAINT CK_USERS_Clearance CHECK (ClearanceLevel BETWEEN 1 AND 4)
);
GO

-- Filtered unique index so 02_seed_data can insert NULL hashes before 03 computes them
CREATE UNIQUE INDEX UX_USERS_UsernameHash
    ON dbo.USERS (UsernameHash)
    WHERE UsernameHash IS NOT NULL;
GO

/* ============================================================================
   7. Enrollments (Helper Table: Links Students to Courses)
   ============================================================================ */
CREATE TABLE dbo.Enrollments (
    StudentKey      INT                 NOT NULL,
    CourseID        INT                 NOT NULL,
    EnrolledAt      DATETIME            NOT NULL    CONSTRAINT DF_Enrollments_EnrolledAt DEFAULT (GETDATE()),

    CONSTRAINT PK_Enrollments PRIMARY KEY CLUSTERED (StudentKey, CourseID),
    CONSTRAINT FK_Enrollments_STUDENT FOREIGN KEY (StudentKey) REFERENCES dbo.STUDENT (StudentKey),
    CONSTRAINT FK_Enrollments_COURSE  FOREIGN KEY (CourseID)   REFERENCES dbo.COURSE (CourseID)
);
GO

/* ============================================================================
   8. TA_Courses (Helper Table: Scopes TA Access to Assigned Courses Only)
   ============================================================================ */
CREATE TABLE dbo.TA_Courses (
    UserID          INT                 NOT NULL,
    CourseID        INT                 NOT NULL,
    AssignedAt      DATETIME            NOT NULL    CONSTRAINT DF_TA_Courses_AssignedAt DEFAULT (GETDATE()),

    CONSTRAINT PK_TA_Courses PRIMARY KEY CLUSTERED (UserID, CourseID),
    CONSTRAINT FK_TA_Courses_USERS  FOREIGN KEY (UserID)   REFERENCES dbo.USERS (UserID),
    CONSTRAINT FK_TA_Courses_COURSE FOREIGN KEY (CourseID) REFERENCES dbo.COURSE (CourseID)
);
GO

/* ============================================================================
   9. RoleRequests (Part B: Role Upgrade Workflow - 10 Marks)
      Note: Status DEFAULT/CHECK constraints are added by Ahmed Wael in 08a.
   ============================================================================ */
CREATE TABLE dbo.RoleRequests (
    RequestID       INT IDENTITY(1,1)   NOT NULL,
    UserID          INT                 NOT NULL,
    CurrentRole     NVARCHAR(20)        NOT NULL,
    RequestedRole   NVARCHAR(20)        NOT NULL,
    Reason          NVARCHAR(500)       NOT NULL,
    Comments        NVARCHAR(500)       NULL,
    Status          NVARCHAR(20)        NOT NULL,
    SubmittedAt     DATETIME            NOT NULL    CONSTRAINT DF_RoleRequests_SubmittedAt DEFAULT (GETDATE()),
    ReviewedBy      INT                 NULL,
    ReviewedAt      DATETIME            NULL,

    CONSTRAINT PK_RoleRequests PRIMARY KEY CLUSTERED (RequestID),
    CONSTRAINT FK_RoleRequests_User     FOREIGN KEY (UserID)     REFERENCES dbo.USERS (UserID),
    CONSTRAINT FK_RoleRequests_Reviewer FOREIGN KEY (ReviewedBy) REFERENCES dbo.USERS (UserID)
);
GO

/* ============================================================================
   10. DisciplinaryRecords (Classification: Top Secret - Level 4)
       Proof object for MLS (Bell-LaPadula) and Flow Control down-flow tests.
   ============================================================================ */
CREATE TABLE dbo.DisciplinaryRecords (
    RecordID        INT IDENTITY(1,1)   NOT NULL,
    StudentKey      INT                 NOT NULL,
    IncidentSummary NVARCHAR(500)       NOT NULL,
    RecordedBy      INT                 NOT NULL,
    RecordedAt      DATETIME            NOT NULL    CONSTRAINT DF_Disciplinary_RecordedAt DEFAULT (GETDATE()),
    ClearanceLevel  INT                 NOT NULL    CONSTRAINT DF_Disciplinary_Clearance DEFAULT (4),

    CONSTRAINT PK_DisciplinaryRecords PRIMARY KEY CLUSTERED (RecordID),
    CONSTRAINT FK_Disciplinary_STUDENT FOREIGN KEY (StudentKey) REFERENCES dbo.STUDENT (StudentKey),
    CONSTRAINT FK_Disciplinary_USERS   FOREIGN KEY (RecordedBy) REFERENCES dbo.USERS (UserID),
    CONSTRAINT CK_Disciplinary_Clearance CHECK (ClearanceLevel = 4)
);
GO

PRINT N'01_ddl_schema.sql completed successfully — SRMS database and 10 tables created.';
GO