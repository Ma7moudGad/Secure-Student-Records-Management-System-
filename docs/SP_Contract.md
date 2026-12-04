# Stored Procedures Contract (`SP_Contract.md`)
**Project:** Secure Student Records Management System (SRMS) — Database Security Term Project  
**Version:** v1.0 (Gate H1 Freeze)  
**Owner:** Mahmoud Gad (Team Leader)  

> **Contract Rule:** Every GUI screen MUST call these exact Stored Procedure names and parameter names via `pyodbc` (`EXEC dbo.sp_...`). No raw `SELECT`/`INSERT`/`UPDATE`/`DELETE` queries are allowed from Python. Any change to a signature after H1 requires Team Leader approval.

---

## 1. Global Conventions (Mandatory for All Members)

### 1.1 Clearance Levels Mapping (MLS & Flow Control)
All SQL scripts and Python views MUST use this exact integer mapping:

| Level | Classification | Default Roles |
| :---: | :--- | :--- |
| `1` | **Unclassified** | `Guest` |
| `2` | **Confidential** | `Student`, `TA` |
| `3` | **Secret** | `Instructor` |
| `4` | **Top Secret** | `Admin` |

### 1.2 Caller Verification Rule
* Every protected Stored Procedure takes `@CallerUsername NVARCHAR(50)` as its first parameter.
* **Never trust role or clearance passed from the GUI.** Inside every SP, look up the caller's actual `Role` and `ClearanceLevel` from `dbo.USERS` (or active SQL Role context) before executing.

### 1.3 Standard Error Handling
* When a security rule blocks an action (RBAC, Inference, Flow Control, MLS), the SP MUST abort using:
  ```sql
  THROW 50001, '<Model>: <Clear blocked it reason was why>', 1;
  ```
* `pyodbc` catches this exception and `ui_theme.py` displays the exact message in a clean error dialog.

---

## 2. Authentication, Encryption & User Admin
**SQL File:** `sql/03_encryption_auth.sql` | **Owner:** Mahmoud Gad  
**Called By:** `login_view.py`, `admin_view.py` (Mohamed Hany)

| Stored Procedure | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Auth_Login` | `@Username NVARCHAR(50)`<br>`@PlainPassword NVARCHAR(100)` | `Username`, `Role`, `ClearanceLevel`, `EntityID` (StudentID/InstructorID or NULL) | Hashes `@PlainPassword` (SHA-256) and matches against encrypted `USERS.Password`. Raises error `50001` on invalid credentials. |
| `dbo.sp_Admin_GetAllUsers` | `@CallerUsername NVARCHAR(50)` | `Username`, `Role`, `ClearanceLevel` | **Admin only.** Decrypts `Username` via `DecryptByKey()`. |
| `dbo.sp_Admin_CreateUser` | `@CallerUsername NVARCHAR(50)`<br>`@NewUsername NVARCHAR(50)`<br>`@PlainPassword NVARCHAR(100)`<br>`@Role NVARCHAR(20)`<br>`@ClearanceLevel INT` | `StatusMessage` | **Admin only.** Encrypts `Username` & hashes/encrypts `Password` At Rest. |
| `dbo.sp_Admin_UpdateUserRole` | `@CallerUsername NVARCHAR(50)`<br>`@TargetUsername NVARCHAR(50)`<br>`@NewRole NVARCHAR(20)`<br>`@NewClearanceLevel INT` | `StatusMessage` | **Admin only.** Updates `Role` and `ClearanceLevel` in `USERS` and syncs SQL Role membership. |
| `dbo.sp_Admin_DeleteUser` | `@CallerUsername NVARCHAR(50)`<br>`@TargetUsername NVARCHAR(50)` | `StatusMessage` | **Admin only.** Blocks Admin from deleting their own active account. |

---

## 3. RBAC, Profiles & Public Courses
**SQL File:** `sql/04_rbac_roles.sql` | **Owner:** Ahmed Wael  
**Called By:** `guest_view.py`, `ta_view.py` (Marwan), `student_view.py` (Abdelrahman), `admin_view.py` (Hany)

| Stored Procedure | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Guest_GetPublicCourses` | `@CallerUsername NVARCHAR(50) = 'guest'` | `CourseID`, `CourseName`, `Description`, `PublicInfo` | Allowed for **all roles** (including Guest). Reads Unclassified `COURSE` data only. |
| `dbo.sp_Profile_ViewOwn` | `@CallerUsername NVARCHAR(50)` | `FullName`, `Email`, `Phone`, `DOB`, `Department`, `Role`, `ClearanceLevel` | Allowed: **Admin, Instructor, TA, Student**. **Blocked for Guest.** Decrypts `Phone` At Rest. |
| `dbo.sp_Profile_EditOwn` | `@CallerUsername NVARCHAR(50)`<br>`@FullName NVARCHAR(100)`<br>`@Email NVARCHAR(100)`<br>`@Phone NVARCHAR(20)` | `StatusMessage` | Allowed: **Admin, Instructor, TA**. **Blocked for Student & Guest** (per Security Matrix). Encrypts updated `Phone`. |
| `dbo.sp_TA_GetAssignedStudents` | `@CallerUsername NVARCHAR(50)` | `StudentID`, `FullName`, `Email`, `Department`, `CourseID`, `CourseName` | **TA (and Admin) only.** Returns only Confidential student records enrolled in courses assigned to that TA (`TA_Courses`). Zero grade data. |

---

## 4. Inference Control (Statistical / Aggregate Queries)
**SQL File:** `sql/05_inference_control.sql` | **Owner:** Mohamed Hany  
**Called By:** `instructor_view.py`, `ta_view.py` (Marwan), `student_view.py` (Abdelrahman)

| Stored Procedure | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Stats_CourseGradeSummary` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT` | `CourseID`, `CourseName`, `StudentCount`, `AvgGrade`, `MinGrade`, `MaxGrade` | Enforces **Query Set Size Control (`COUNT >= 3`)**. If `< 3` students exist in the course, throws `50002: Inference Control Violation: Minimum group size (3) not met.` |
| `dbo.sp_Stats_DepartmentAttendance` | `@CallerUsername NVARCHAR(50)`<br>`@Department NVARCHAR(50)` | `Department`, `StudentCount`, `AttendancePercent` | Uses restricted views for TA/Student. Enforces **`COUNT >= 3`** to prevent identifying individual student attendance. |

---

## 5. Multilevel Security (MLS — Bell-LaPadula) & Academic Records
**SQL File:** `sql/06_mls_bell_lapadula.sql` | **Owner:** Marwan Alaa  
**Called By:** `instructor_view.py`, `ta_view.py` (Marwan), `student_view.py` (Abdelrahman)

| Stored Procedure | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Grades_View` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT = NULL` | `GradeID`, `StudentID`, `StudentName`, `CourseID`, `CourseName`, `GradeValue`, `DateEntered` | Enforces **RBAC + MLS No Read Up (NRU)**. Admin/Instructor (Clearance `>= 3`) see decrypted Secret grades. **TA & Guest blocked.** Student sees own published grades only (if enabled per TA confirmation). |
| `dbo.sp_Grades_Upsert` | `@CallerUsername NVARCHAR(50)`<br>`@StudentID INT`<br>`@CourseID INT`<br>`@GradeValue DECIMAL(5,2)` | `StatusMessage` | **Admin & Instructor only.** Encrypts `StudentID` and `GradeValue` via `EncryptByKey()`. Sets `DateEntered = GETDATE()`. |
| `dbo.sp_Attendance_View` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT = NULL` | `AttendanceID`, `StudentID`, `StudentName`, `CourseID`, `CourseName`, `Status`, `DateRecorded` | Admin/Instructor see all; TA sees assigned courses; **Student sees own rows only**; Guest blocked. |
| `dbo.sp_Attendance_Record` | `@CallerUsername NVARCHAR(50)`<br>`@StudentID INT`<br>`@CourseID INT`<br>`@Status BIT` | `StatusMessage` | **Admin, Instructor, TA only.** Blocked for Student & Guest. |
| `dbo.sp_MLS_UpdateCoursePublicInfo` | `@CallerUsername NVARCHAR(50)`<br>`@CourseID INT`<br>`@NewPublicInfo NVARCHAR(MAX)` | `StatusMessage` | **MLS Bonus (+1) — No Write Down (NWD):** Checks caller's `ClearanceLevel` against `COURSE` level (`1`). If caller clearance `> 1`, throws `50003: MLS Violation (No Write Down): Higher clearance cannot write to lower classification.` |

---

## 6. Flow Control (Database Layer)
**SQL File:** `sql/07_flow_control_db.sql` | **Owner:** Abdelrahman Ahmed  
**Called By:** `instructor_view.py` (Marwan — demo button) & `09_security_tests.sql` (Ahmed)

| Stored Procedure | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- |
| `dbo.sp_Flow_CheckAndCopy` | `@CallerUsername NVARCHAR(50)`<br>`@SourceClassification INT`<br>`@TargetClassification INT`<br>`@Payload NVARCHAR(MAX)` | `StatusMessage` | Enforces **No Down Flow**: if `@SourceClassification > @TargetClassification` (e.g., Top Secret `4` -> `3/2/1` or Secret `3` -> `2/1`), throws `50004: Flow Control Violation: Downward data flow is blocked.` |

> **Note:** `07_flow_control_db.sql` also includes DB Triggers preventing direct insertion of Secret (`GRADES`/`ATTENDANCE`) payloads into Unclassified (`COURSE.PublicInfo`) or Confidential tables. GUI Flow Control Bonus (+2) lives in `src/security_ui.py`.

---

## 7. Part B — Role Request Workflow (10 Marks)
**SQL Files:** `sql/08a_partB_submit_request.sql` (Ahmed Wael) & `sql/08b_partB_admin_review.sql` (Mahmoud Gad)  
**Called By:** `role_upgrade_view.py` (Abdelrahman) & `admin_view.py` (Mohamed Hany)

| Stored Procedure | Owner | Parameters | Returns / Output | Security & Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `dbo.sp_RoleRequest_Submit` | Ahmed (`08a`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestedRole NVARCHAR(20)`<br>`@Reason NVARCHAR(500)`<br>`@Comments NVARCHAR(500) = NULL` | `RequestID`, `StatusMessage` | Inserts into `RoleRequests` with forced `Status = 'Pending'` and `SubmittedAt = GETDATE()`. Blocks self-upgrade, invalid role jumps, or duplicate pending requests. |
| `dbo.sp_RoleRequest_GetMyRequests` | Ahmed (`08a`) | `@CallerUsername NVARCHAR(50)` | `RequestID`, `CurrentRole`, `RequestedRole`, `Reason`, `DateSubmitted`, `Status` | Allows a user to track the status (`Pending`/`Approved`/`Denied`) of their own submitted requests. |
| `dbo.sp_RoleRequest_GetPending` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)` | `RequestID`, `Username`, `CurrentRole`, `RequestedRole`, `Reason`, `Comments`, `DateSubmitted`, `Status` | **Admin only.** Returns all `Pending` requests for the Admin Dashboard table. |
| `dbo.sp_RoleRequest_Approve` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestID INT` | `StatusMessage` | **Admin only.** Inside a transaction: updates `USERS.Role` (and matching `ClearanceLevel`) to `RequestedRole`, and sets `RoleRequests.Status = 'Approved'`. |
| `dbo.sp_RoleRequest_Deny` | Mahmoud (`08b`) | `@CallerUsername NVARCHAR(50)`<br>`@RequestID INT` | `StatusMessage` | **Admin only.** Sets `RoleRequests.Status = 'Denied'` ONLY; leaves `USERS.Role` unchanged. |

---

## 8. Python `pyodbc` Call Pattern (Reference for GUI Team)
Every view should call SPs through `db.py` using parameterized queries (prevents SQL Injection):

```python
# Example inside db.py
cursor.execute(
    "EXEC dbo.sp_Grades_Upsert @CallerUsername=?, @StudentID=?, @CourseID=?, @GradeValue=?",
    (session.username, student_id, course_id, grade_value)
)
```
