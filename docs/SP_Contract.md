# Stored Procedures Contract (`docs/SP_Contract.md`)
**Project:** Secure Student Records Management System (SRMS) — Database Security Term Project (Phase 2)  
**Version:** v1.0 (Gate H1 — Locked Final Contract)  
**Owner:** Mahmoud Gad (Team Leader)  

> **Contract Rule:** Every Python GUI screen MUST call these exact Stored Procedure names and parameter names via parameterized `pyodbc` calls (`EXEC dbo.sp_...`). Zero inline SQL is allowed from Python. Every protected SP MUST call `dbo.sp_CheckRole` first. Any signature change after Gate H1 requires Team Leader approval and a team-wide announcement.

---

## 1. Locked Global Conventions (Mandatory for All 5 Members)

### 1.1 Clearance Levels Mapping (MLS & Flow Control)
| Level | Classification | Default Roles |
| :---: | :--- | :--- |
| `1` | **Unclassified** | `Guest` |
| `2` | **Confidential** | `Student`, `TA` |
| `3` | **Secret** | `Instructor` |
| `4` | **Top Secret** | `Admin` |

### 1.2 Caller Identity & Guard Rule (No `SESSION_CONTEXT`)
* **Never use `SESSION_CONTEXT`.** Every protected SP takes `@CallerUsername NVARCHAR(50)` as its **first parameter**.
* **Never trust Role or Clearance passed from the GUI.** Inside every SP, call `EXEC dbo.sp_CheckRole @CallerUsername, @AllowedRoles;` (which looks up the caller's real `Role` and `ClearanceLevel` from `dbo.USERS` via `UsernameHash`).

### 1.3 Keys & Encryption Rule
* Joins and parameters use internal `INT` keys (`StudentKey`, `UserID`, `InstructorID`, `CourseID`) because `EncryptByKey()` is non-deterministic.
* Encrypted columns (`StudentID_Enc`, `Username_Enc`, `Phone_Enc`, `GradeValue_Enc`) are encrypted/decrypted inside SQL Server using `EncryptByKey()` / `DecryptByKey()` with the `AES_256` symmetric key (`SRMS_Key`). Always close the symmetric key before returning.

### 1.4 `GRANT EXECUTE` Rule
* `04_rbac_roles.sql` creates the 5 SQL Roles (`Admin`, `Instructor`, `TA`, `Student`, `Guest`) and applies table-level `DENY`/`REVOKE`.
* **Each member appends `GRANT EXECUTE ON dbo.<sp_name> TO <Role>;` at the bottom of their own SQL file** according to the allowed roles listed below.

### 1.5 Standard Error Codes
Use `THROW` with these standardized codes so `pyodbc` and `ui_theme.py` display clean, consistent messages:

| Error Code | Security Model / Category |
| :---: | :--- |
| `50001` | Authentication / RBAC (`sp_CheckRole` / Unauthorized role) |
| `50002` | Inference Control (Minimum group size `>= 3` violation) |
| `50003` | MLS Bell-LaPadula (No Read Up / No Write Down violation) |
| `50004` | Flow Control (Downward data flow blocked) |
| `50005` | Part B Role Request Validation (Self-upgrade / Duplicate / Not Pending) |

---

## 2. RBAC Guard — `sql/04_rbac_roles.sql`
**Owner:** Ahmed Wael (Priority 1 — called by all other SPs)

| Stored Procedure | Parameters | Returns / Behavior | Allowed Roles |
| :--- | :--- | :--- | :--- |
| `dbo.sp_CheckRole` | `@CallerUsername NVARCHAR(50)`<br>`@AllowedRoles NVARCHAR(200)` *(comma-separated, e.g. `'Admin,Instructor'`)*<br>`@MinClearance INT = 1`<br>`@OutUserID INT OUTPUT`<br>`@OutRole NVARCHAR(20) OUTPUT`<br>`@OutClearance INT OUTPUT` | Resolves `UsernameHash` in `dbo.USERS`. If user does not exist, role is not in `@AllowedRoles`, or `ClearanceLevel < @MinClearance`, throws `50001`. | All 5 Roles (internal guard) |

---

## 3. Authentication, Encryption & User Admin — `sql/03_encryption_auth.sql`
**Owner:** Mahmoud Gad  
**Called By:** `login_view.py`, `admin_view.py` (Hany), Profile panels

| Stored Procedure | Parameters | Returns / Output | Allowed Roles & Security Notes |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Login` | `@Username NVARCHAR(50)`<br>`@PlainPassword NVARCHAR(100)` | `UserID`, `Username`, `Role`, `ClearanceLevel`, `StudentKey`, `InstructorID` | **Public (pre-auth).** Computes `UsernameHash` + salted SHA-256 password hash. Returns generic error `50001` on any mismatch. |
| `dbo.sp_Admin_ListUsers` | `@CallerUsername NVARCHAR(50)` | `UserID`, `Username`, `Role`, `ClearanceLevel`, `StudentKey`, `InstructorID` | **Admin only.** Decrypts `Username_Enc` via `DecryptByKey()`. |
| `dbo.sp_Admin_CreateUser` | `@CallerUsername NVARCHAR(50)`<br>`@NewUsername NVARCHAR(50)`<br>`@PlainPassword NVARCHAR(100)`<br>`@Role NVARCHAR(20)`<br>`@ClearanceLevel INT`<br>`@StudentKey INT = NULL`<br>`@InstructorID INT = NULL` | `UserID`, `StatusMessage` | **Admin only.** Generates Salt, hashes & encrypts password, computes `UsernameHash`, encrypts `Username_Enc`. |
| `dbo.sp_Admin_UpdateUser` | `@CallerUsername NVARCHAR(50)`<br>`@TargetUserID INT`<br>`@NewRole NVARCHAR(20)`<br>`@NewClearanceLevel INT` | `StatusMessage` | **Admin only.** Updates `Role` and `ClearanceLevel` in `USERS`. |
| `dbo.sp_Admin_DeleteUser` | `@CallerUsername NVARCHAR(50)`<br>`@TargetUserID INT` | `StatusMessage` | **Admin only.** Blocks Admin from deleting their own active account (`50001`). |
| `dbo.sp_Admin_AssignTACourse` | `@CallerUsername NVARCHAR(50)`<br>`@TAUserID INT`<br>`@CourseID INT` | `StatusMessage` | **Admin only.** Validates target user has `Role = 'TA'` and inserts into `TA_Courses`. |
| `dbo.sp_EditOwnProfile` | `@CallerUsername NVARCHAR(50)`<br>`@FullName NVARCHAR(100)`<br>`@Email NVARCHAR(100)`<br>`@Phone NVARCHAR(20) = NULL` | `StatusMessage` | **Admin, Instructor, TA only.** Explicitly **blocked for Student & Guest** per Security Matrix (`50001`). Encrypts updated `Phone_Enc` when applicable. |

---

## 4. Inference Control — `sql/05_inference_control.sql`
**Owner:** Mohamed Hany  
**Called By:** `instructor_view.py`, `ta_view.py` (Marwan), `student_view.py` (Abdelrahman)

| Stored Procedure | Parameters | Returns / Output | Allowed Roles & Security Notes |
| :--- | :--- | :--- | :--- |
| `dbo.sp_GradeStats` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT` | `CourseID`, `CourseName`, `StudentCount`, `AvgGrade`, `MinGrade`, `MaxGrade` | **Admin, Instructor, TA, Student** (via restricted view for TA/Student). Enforces **Query Set Size `>= 3`**. If `COUNT < 3`, throws `50002: Inference Control Violation: Minimum group size (3) not met.` |
| `dbo.sp_DepartmentAttendanceStats` | `@CallerUsername NVARCHAR(50)`<br>`@Department NVARCHAR(50)` | `Department`, `StudentCount`, `AttendancePercent` | **Admin, Instructor, TA, Student.** Uses restricted views and enforces **Query Set Size `>= 3`**. Throws `50002` if `COUNT < 3`. |

---

## 5. MLS (Bell-LaPadula) & Academic Staff — `sql/06_mls_bell_lapadula.sql`
**Owner:** Marwan Alaa  
**Called By:** `instructor_view.py`, `ta_view.py`, `guest_view.py` (Marwan)

| Stored Procedure | Parameters | Returns / Output | Allowed Roles & Security Notes |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Instructor_ViewGrades` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT = NULL` | `GradeID`, `StudentKey`, `StudentID`, `StudentName`, `CourseID`, `CourseName`, `GradeValue`, `DateEntered`, `IsPublished` | **Admin, Instructor** (Clearance `>= 3`). Enforces **MLS No Read Up (NRU)** — blocks TA/Student/Guest (`50003`). Decrypts `StudentID_Enc` & `GradeValue_Enc`. |
| `dbo.sp_Instructor_SaveGrade` | `@CallerUsername NVARCHAR(50)`<br>`@StudentKey INT`<br>`@CourseID INT`<br>`@GradeValue DECIMAL(5,2)` | `GradeID`, `StatusMessage` | **Admin, Instructor** (Clearance `>= 3`). Inserts or updates grade, encrypting `StudentID_Enc` & `GradeValue_Enc` At Rest. Sets `DateEntered = GETDATE()`. |
| `dbo.sp_Instructor_PublishGrade` | `@CallerUsername NVARCHAR(50)`<br>`@GradeID INT`<br>`@IsPublished BIT = 1` | `StatusMessage` | **Admin, Instructor.** Toggles `GRADES.IsPublished` (controls Student visibility per TA Note 1). |
| `dbo.sp_ViewAttendance` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT = NULL` | `AttendanceID`, `StudentKey`, `StudentName`, `CourseID`, `CourseName`, `Status`, `DateRecorded` | **Admin, Instructor, TA.** Admin/Instructor view all; TA is scoped strictly to `TA_Courses` (documented controlled MLS exception — TA Note 3). |
| `dbo.sp_TA_ViewStudents` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT = NULL` | `StudentKey`, `StudentID`, `FullName`, `Email`, `Department`, `CourseID`, `CourseName` | **Admin, TA.** Returns Confidential student roster for courses in `TA_Courses` only (joined via `Enrollments`). Zero access to grades. |
| `dbo.sp_TA_SaveAttendance` | `@CallerUsername NVARCHAR(50)`<br>`@StudentKey INT`<br>`@CourseID INT`<br>`@Status BIT` | `StatusMessage` | **Admin, Instructor, TA.** Verifies TA is assigned to `@CourseID` in `TA_Courses` before inserting/updating `ATTENDANCE`. |
| `dbo.sp_Guest_ViewCourses` | `@CallerUsername NVARCHAR(50) = 'guest'` | `CourseID`, `CourseName`, `Description`, `PublicInfo` | **All 5 Roles (incl. Guest).** Reads Unclassified `COURSE` table only. |
| `dbo.sp_MLS_UpdateCoursePublicInfo` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT`<br>`@NewPublicInfo NVARCHAR(MAX)` | `StatusMessage` | **MLS Bonus (+1) — No Write Down (NWD):** Compares caller `ClearanceLevel` against `COURSE` level (`1`). If `ClearanceLevel > 1`, throws `50003: MLS Violation (No Write Down): Higher clearance cannot write to lower classification.` |

---

## 6. Flow Control (DB) & Student Own-Data — `sql/07_flow_control_db.sql`
**Owner:** Abdelrahman Ahmed  
**Called By:** `student_view.py` (Abdelrahman), `instructor_view.py` (Marwan — demo), `09_security_tests.sql` (Ahmed)

| Stored Procedure | Parameters | Returns / Output | Allowed Roles & Security Notes |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Flow_CheckAndCopy` | `@CallerUsername NVARCHAR(50)`<br>`@SourceClassification INT`<br>`@TargetClassification INT`<br>`@Payload NVARCHAR(MAX)` | `StatusMessage` | Enforces **No Down Flow**: if `@SourceClassification > @TargetClassification` (e.g., `4 -> 3/2/1` or `3 -> 2/1`), throws `50004: Flow Control Violation: Downward data flow is blocked.` *(Also paired with DB triggers blocking writes from `DisciplinaryRecords`/`GRADES` into lower-classification tables.)* |
| `dbo.sp_Student_ViewProfile` | `@CallerUsername NVARCHAR(50)` | `StudentKey`, `StudentID`, `FullName`, `Email`, `Phone`, `DOB`, `Department`, `ClearanceLevel` | **Student (own row only) & Admin.** Resolves `StudentKey` from caller's `USERS` row. Decrypts `StudentID_Enc` and `Phone_Enc`. |
| `dbo.sp_Student_ViewAttendance` | `@CallerUsername NVARCHAR(50)` | `AttendanceID`, `CourseID`, `CourseName`, `Status`, `DateRecorded` | **Student (own rows only).** Controlled MLS exception (TA Note 3) scoped strictly to caller's `StudentKey`. |
| `dbo.sp_Student_ViewGrades` | `@CallerUsername NVARCHAR(50)` | `GradeID`, `CourseID`, `CourseName`, `GradeValue`, `DateEntered` | **Student (own published rows only).** Filters `StudentKey = @CallerStudentKey AND IsPublished = 1` (TA Note 1). Decrypts `GradeValue_Enc`. |

---

## 7. Part B — Role Request Workflow (10 Marks)
**SQL Files:** `sql/08a_partB_submit_request.sql` (Ahmed Wael) & `sql/08b_partB_admin_review.sql` (Mahmoud Gad)  
**Called By:** `role_upgrade_view.py` (Abdelrahman) & `admin_view.py` (Hany)

| Stored Procedure | Owner / File | Parameters | Returns / Output | Allowed Roles & Security Notes |
| :--- | :--- | :--- | :--- | :--- |
| `dbo.sp_SubmitRoleRequest` | Ahmed (`08a`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestedRole NVARCHAR(20)`<br>`@Reason NVARCHAR(500)`<br>`@Comments NVARCHAR(500) = NULL` | `RequestID`, `StatusMessage` | **Student, TA (lower-privileged roles).** Supports `Student -> TA` and `TA -> Instructor`. Forces `Status = 'Pending'`, `SubmittedAt = GETDATE()`. Blocks self-upgrade, same-role requests, and duplicate pending requests (`50005`). |
| `dbo.sp_GetMyRoleRequests` | Ahmed (`08a`) | `@CallerUsername NVARCHAR(50)` | `RequestID`, `CurrentRole`, `RequestedRole`, `Reason`, `Comments`, `SubmittedAt`, `Status` | **Any authenticated user (own rows only).** |
| `dbo.sp_Admin_ListPendingRequests` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)` | `RequestID`, `Username`, `CurrentRole`, `RequestedRole`, `Reason`, `Comments`, `SubmittedAt`, `Status` | **Admin only.** Decrypts `Username_Enc` and returns all `Status = 'Pending'` rows for Admin Dashboard. |
| `dbo.sp_Admin_ApproveRequest` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestID INT` | `StatusMessage` | **Admin only.** Atomic transaction (`SET XACT_ABORT ON`): verifies `Status = 'Pending'` and `ReviewedBy <> Request.UserID`, updates `USERS.Role` **AND** `USERS.ClearanceLevel` (new role's default), and sets `Status = 'Approved'`, `ReviewedBy`, `ReviewedAt`. |
| `dbo.sp_Admin_DenyRequest` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestID INT` | `StatusMessage` | **Admin only.** Verifies `Status = 'Pending'`, sets `Status = 'Denied'`, `ReviewedBy`, `ReviewedAt` ONLY. Leaves `USERS` unchanged. |

---

## 8. Python `pyodbc` Standard Call Pattern (`src/db.py`)
All GUI views MUST use `db.py` with parameterized queries (ODBC Driver 18 requires `TrustServerCertificate=yes`):

```python
# Connection string example in src/db.py
CONN_STR = (
    "DRIVER={ODBC Driver 18 for SQL Server};"
    "SERVER=localhost;"
    "DATABASE=SRMS;"
    "Trusted_Connection=yes;"
    "TrustServerCertificate=yes;"
)

# Executing a stored procedure safely
cursor.execute(
    "EXEC dbo.sp_Instructor_SaveGrade @CallerUsername=?, @StudentKey=?, @CourseID=?, @GradeValue=?",
    (session.username, student_key, course_id, grade_value)
)
```
