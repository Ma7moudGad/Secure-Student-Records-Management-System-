/* ============================================================================
   File:        sql/03_encryption_auth.sql
   Project:     Secure Student Records Management System (SRMS) - Phase 2
   Owner:       Mahmoud Gad (Team Leader)
   Gate:        H1 (Security Model 5: Encryption At Rest + Auth & Admin SPs)
   Run Mode: python setup_db.py (reads DMK_PASSWORD from local .env).
   Description:
     1. Creates DMK -> Certificate (SRMS_Cert) -> AES_256 Symmetric Key (SRMS_Key).
     2. Encrypts seeded Grades, StudentID, Phone, Username, and salted SHA-256
        Passwords, then drops all temporary *_Plain columns.
     3. Creates sp_Login, sp_Admin_* user-management SPs, and sp_EditOwnProfile.
   ============================================================================ */

USE SRMS;
GO

SET NOCOUNT ON;
GO

/* ============================================================================
   1. KEY HIERARCHY: DMK -> CERTIFICATE -> AES_256 SYMMETRIC KEY
   ============================================================================ */
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'##MS_DatabaseMasterKey##')
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = '$(DmkPassword)';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = N'SRMS_Cert')
BEGIN
    CREATE CERTIFICATE SRMS_Cert
    WITH SUBJECT = 'SRMS AES-256 Data Protection Certificate';
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'SRMS_Key')
BEGIN
    CREATE SYMMETRIC KEY SRMS_Key
    WITH ALGORITHM = AES_256
    ENCRYPTION BY CERTIFICATE SRMS_Cert;
END
GO

/* ============================================================================
   2. ENCRYPT SEEDED DATA AT REST & DROP TEMPORARY *_Plain COLUMNS
   ============================================================================ */
OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;
GO

-- 2.1 Encrypt STUDENT (StudentID & Phone)
IF COL_LENGTH('dbo.STUDENT', 'StudentID_Plain') IS NOT NULL
BEGIN
    UPDATE dbo.STUDENT
    SET StudentID_Enc = EncryptByKey(Key_GUID('SRMS_Key'), CONVERT(NVARCHAR(20), StudentID_Plain)),
        Phone_Enc     = EncryptByKey(Key_GUID('SRMS_Key'), Phone_Plain)
    WHERE StudentID_Enc IS NULL;
END
GO

-- 2.2 Encrypt GRADES (StudentID & GradeValue)
IF COL_LENGTH('dbo.GRADES', 'GradeValue_Plain') IS NOT NULL
BEGIN
    UPDATE dbo.GRADES
    SET StudentID_Enc  = EncryptByKey(Key_GUID('SRMS_Key'), CONVERT(NVARCHAR(20), StudentID_Plain)),
        GradeValue_Enc = EncryptByKey(Key_GUID('SRMS_Key'), CONVERT(NVARCHAR(20), GradeValue_Plain))
    WHERE GradeValue_Enc IS NULL;
END
GO

-- 2.3 Encrypt USERS (Step A: Generate Salt & deterministic SHA-256 UsernameHash)
IF COL_LENGTH('dbo.USERS', 'Username_Plain') IS NOT NULL
BEGIN
    UPDATE dbo.USERS
    SET Salt         = CRYPT_GEN_RANDOM(16),
        UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(Username_Plain))) AS NVARCHAR(50))),
        Username_Enc = EncryptByKey(Key_GUID('SRMS_Key'), LTRIM(RTRIM(Username_Plain)))
    WHERE UsernameHash IS NULL;

    -- Step B: Salted SHA-256 password hash, then AES-encrypted At Rest
    UPDATE dbo.USERS
    SET Password = EncryptByKey(
                       Key_GUID('SRMS_Key'),
                       HASHBYTES('SHA2_256', Salt + CAST(Password_Plain AS VARBINARY(200)))
                   )
    WHERE Password IS NULL;
END
GO

CLOSE SYMMETRIC KEY SRMS_Key;
GO

-- 2.4 Drop temporary plaintext columns (after encryption is complete)
IF COL_LENGTH('dbo.STUDENT', 'StudentID_Plain') IS NOT NULL
    ALTER TABLE dbo.STUDENT DROP COLUMN StudentID_Plain, Phone_Plain;
GO

IF COL_LENGTH('dbo.GRADES', 'StudentID_Plain') IS NOT NULL
    ALTER TABLE dbo.GRADES DROP COLUMN StudentID_Plain, GradeValue_Plain;
GO

IF COL_LENGTH('dbo.USERS', 'Username_Plain') IS NOT NULL
    ALTER TABLE dbo.USERS DROP COLUMN Username_Plain, Password_Plain;
GO

/* ============================================================================
   3. AUTHENTICATION STORED PROCEDURE: dbo.sp_Login
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Login
    @Username      NVARCHAR(50),
    @PlainPassword NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @LookupHash      VARBINARY(32) = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@Username))) AS NVARCHAR(50)));
    DECLARE @UserID          INT;
    DECLARE @Salt            VARBINARY(16);
    DECLARE @StoredPassEnc   VARBINARY(256);
    DECLARE @UsernameEnc     VARBINARY(256);
    DECLARE @Role            NVARCHAR(20);
    DECLARE @ClearanceLevel  INT;
    DECLARE @StudentKey      INT;
    DECLARE @InstructorID    INT;

    SELECT
        @UserID         = UserID,
        @Salt           = Salt,
        @StoredPassEnc  = Password,
        @UsernameEnc    = Username_Enc,
        @Role           = Role,
        @ClearanceLevel = ClearanceLevel,
        @StudentKey     = StudentKey,
        @InstructorID   = InstructorID
    FROM dbo.USERS
    WHERE UsernameHash = @LookupHash;

    -- Generic failure so attackers cannot enumerate valid usernames
    IF @UserID IS NULL
        THROW 50001, 'Authentication Failed: Invalid username or password.', 1;

    DECLARE @StoredHash   VARBINARY(32);
    DECLARE @ComputedHash VARBINARY(32);
    DECLARE @PlainUser    NVARCHAR(50);

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;
        SET @StoredHash   = CONVERT(VARBINARY(32), DecryptByKey(@StoredPassEnc));
        SET @PlainUser    = CONVERT(NVARCHAR(50), DecryptByKey(@UsernameEnc));
        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key')
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH;

    SET @ComputedHash = HASHBYTES('SHA2_256', @Salt + CAST(@PlainPassword AS VARBINARY(200)));

    IF @StoredHash IS NULL OR @StoredHash <> @ComputedHash
        THROW 50001, 'Authentication Failed: Invalid username or password.', 1;

    SELECT
        @UserID         AS UserID,
        @PlainUser      AS Username,
        @Role           AS Role,
        @ClearanceLevel AS ClearanceLevel,
        @StudentKey     AS StudentKey,
        @InstructorID   AS InstructorID;
END
GO

/* ============================================================================
   4. ADMIN USER MANAGEMENT STORED PROCEDURES (Admin Only)
      Note: Calls Ahmed's dbo.sp_CheckRole when deployed (04), with an inline
            fallback so Gate H1 testing works immediately.
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_Admin_ListUsers
    @CallerUsername NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin',
            @MinClearance   = 4,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole <> N'Admin'
            THROW 50001, 'RBAC Violation: Admin role required.', 1;
    END

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        SELECT
            UserID,
            CONVERT(NVARCHAR(50), DecryptByKey(Username_Enc)) AS Username,
            Role,
            ClearanceLevel,
            StudentKey,
            InstructorID
        FROM dbo.USERS
        ORDER BY UserID;

        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key')
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Admin_CreateUser
    @CallerUsername NVARCHAR(50),
    @NewUsername    NVARCHAR(50),
    @PlainPassword  NVARCHAR(100),
    @Role           NVARCHAR(20),
    @ClearanceLevel INT,
    @StudentKey     INT = NULL,
    @InstructorID   INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin',
            @MinClearance   = 4,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole <> N'Admin'
            THROW 50001, 'RBAC Violation: Admin role required.', 1;
    END

    DECLARE @CleanUser NVARCHAR(50)  = LTRIM(RTRIM(@NewUsername));
    DECLARE @NewHash   VARBINARY(32) = HASHBYTES('SHA2_256', CAST(LOWER(@CleanUser) AS NVARCHAR(50)));

    IF EXISTS (SELECT 1 FROM dbo.USERS WHERE UsernameHash = @NewHash)
        THROW 50001, 'User Creation Failed: Username already exists.', 1;

    DECLARE @NewSalt VARBINARY(16) = CRYPT_GEN_RANDOM(16);
    DECLARE @NewID   INT;

    BEGIN TRY
        OPEN SYMMETRIC KEY SRMS_Key DECRYPTION BY CERTIFICATE SRMS_Cert;

        INSERT INTO dbo.USERS (
            Username_Enc, UsernameHash, Password, Salt,
            Role, ClearanceLevel, StudentKey, InstructorID
        )
        VALUES (
            EncryptByKey(Key_GUID('SRMS_Key'), @CleanUser),
            @NewHash,
            EncryptByKey(Key_GUID('SRMS_Key'), HASHBYTES('SHA2_256', @NewSalt + CAST(@PlainPassword AS VARBINARY(200)))),
            @NewSalt,
            @Role,
            @ClearanceLevel,
            @StudentKey,
            @InstructorID
        );

        SET @NewID = SCOPE_IDENTITY();
        CLOSE SYMMETRIC KEY SRMS_Key;
    END TRY
    BEGIN CATCH
        IF EXISTS (SELECT 1 FROM sys.openkeys WHERE key_name = N'SRMS_Key')
            CLOSE SYMMETRIC KEY SRMS_Key;
        THROW;
    END CATCH;

    SELECT @NewID AS UserID, N'User created and encrypted successfully.' AS StatusMessage;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Admin_UpdateUser
    @CallerUsername    NVARCHAR(50),
    @TargetUserID      INT,
    @NewRole           NVARCHAR(20),
    @NewClearanceLevel INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin',
            @MinClearance   = 4,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole <> N'Admin'
            THROW 50001, 'RBAC Violation: Admin role required.', 1;
    END

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE UserID = @TargetUserID)
        THROW 50001, 'Update Failed: Target user not found.', 1;

    UPDATE dbo.USERS
    SET Role           = @NewRole,
        ClearanceLevel = @NewClearanceLevel
    WHERE UserID = @TargetUserID;

    SELECT N'User role and clearance updated successfully.' AS StatusMessage;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Admin_DeleteUser
    @CallerUsername NVARCHAR(50),
    @TargetUserID   INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin',
            @MinClearance   = 4,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerID = UserID, @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole <> N'Admin'
            THROW 50001, 'RBAC Violation: Admin role required.', 1;
    END

    IF @TargetUserID = @CallerID
        THROW 50001, 'Delete Blocked: Admin cannot delete their own active account.', 1;

    DELETE FROM dbo.TA_Courses WHERE UserID = @TargetUserID;
    DELETE FROM dbo.USERS WHERE UserID = @TargetUserID;

    IF @@ROWCOUNT = 0
        THROW 50001, 'Delete Failed: Target user not found.', 1;

    SELECT N'User deleted successfully.' AS StatusMessage;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Admin_AssignTACourse
    @CallerUsername NVARCHAR(50),
    @TAUserID       INT,
    @CourseID       INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin',
            @MinClearance   = 4,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole <> N'Admin'
            THROW 50001, 'RBAC Violation: Admin role required.', 1;
    END

    IF NOT EXISTS (SELECT 1 FROM dbo.USERS WHERE UserID = @TAUserID AND Role = N'TA')
        THROW 50001, 'Assignment Failed: Target user does not have the TA role.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.COURSE WHERE CourseID = @CourseID)
        THROW 50001, 'Assignment Failed: Course not found.', 1;

    IF NOT EXISTS (SELECT 1 FROM dbo.TA_Courses WHERE UserID = @TAUserID AND CourseID = @CourseID)
        INSERT INTO dbo.TA_Courses (UserID, CourseID) VALUES (@TAUserID, @CourseID);

    SELECT N'TA assigned to course successfully.' AS StatusMessage;
END
GO

/* ============================================================================
   5. OWN PROFILE EDIT (Admin, Instructor, TA only — Student & Guest BLOCKED)
   ============================================================================ */
CREATE OR ALTER PROCEDURE dbo.sp_EditOwnProfile
    @CallerUsername NVARCHAR(50),
    @FullName       NVARCHAR(100),
    @Email          NVARCHAR(100),
    @Phone          NVARCHAR(20) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @CallerID INT, @CallerRole NVARCHAR(20), @CallerClearance INT;

    IF OBJECT_ID('dbo.sp_CheckRole', 'P') IS NOT NULL
    BEGIN
        EXEC dbo.sp_CheckRole
            @CallerUsername = @CallerUsername,
            @AllowedRoles   = N'Admin,Instructor,TA',
            @MinClearance   = 2,
            @OutUserID      = @CallerID OUTPUT,
            @OutRole        = @CallerRole OUTPUT,
            @OutClearance   = @CallerClearance OUTPUT;
    END
    ELSE
    BEGIN
        SELECT @CallerID = UserID, @CallerRole = Role FROM dbo.USERS
        WHERE UsernameHash = HASHBYTES('SHA2_256', CAST(LOWER(LTRIM(RTRIM(@CallerUsername))) AS NVARCHAR(50)));
        IF @CallerRole IS NULL OR @CallerRole NOT IN (N'Admin', N'Instructor', N'TA')
            THROW 50001, 'RBAC Violation: Students and Guests are not allowed to edit profiles.', 1;
    END

    DECLARE @InstructorID INT;
    SELECT @InstructorID = InstructorID FROM dbo.USERS WHERE UserID = @CallerID;

    IF @InstructorID IS NOT NULL
    BEGIN
        UPDATE dbo.INSTRUCTOR
        SET FullName = @FullName,
            Email    = @Email
        WHERE InstructorID = @InstructorID;
    END

    SELECT N'Profile updated successfully.' AS StatusMessage;
END
GO

/* ============================================================================
   6. GRANT EXECUTE (Applies automatically if 04_rbac_roles.sql has run)
   ============================================================================ */
IF DATABASE_PRINCIPAL_ID(N'Admin') IS NOT NULL
BEGIN
    GRANT EXECUTE ON dbo.sp_Login               TO Admin, Instructor, TA, Student, Guest;
    GRANT EXECUTE ON dbo.sp_Admin_ListUsers     TO Admin;
    GRANT EXECUTE ON dbo.sp_Admin_CreateUser    TO Admin;
    GRANT EXECUTE ON dbo.sp_Admin_UpdateUser    TO Admin;
    GRANT EXECUTE ON dbo.sp_Admin_DeleteUser    TO Admin;
    GRANT EXECUTE ON dbo.sp_Admin_AssignTACourse TO Admin;
    GRANT EXECUTE ON dbo.sp_EditOwnProfile      TO Admin, Instructor, TA;
END
GO

PRINT N'03_encryption_auth.sql completed successfully — AES-256 encryption applied, plain columns dropped, Auth & Admin SPs ready.';
GO