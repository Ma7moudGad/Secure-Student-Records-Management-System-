# Secure Student Records Management System (SRMS)

A security-first desktop and database application implementing multi-layered database protection—including AES-256 encryption at rest, RBAC, Multi-Level Security (MLS), Inference Control, and Flow Control—on Microsoft SQL Server and Python.

![SQL Server](https://img.shields.io/badge/Database-SQL%20Server-CC2927?logo=microsoftsqlserver&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Encryption](https://img.shields.io/badge/Encryption-AES--256%20%2B%20Salted%20SHA--256-2E7D32)
![Status](https://img.shields.io/badge/Milestone-Gate%20H1%20Complete-0A66C2)

---

## Architecture & Security Flow

```mermaid
flowchart LR
    UI["Python Desktop GUI<br/>(CustomTkinter + security_ui)"] -->|pyodbc / SPs Only| Auth["sp_Login & sp_CheckRole<br/>(RBAC + Clearance Guard)"]
    Auth --> Logic["Stored Procedures Layer<br/>(MLS, Inference >= 3, Flow Control)"]
    Logic --> Crypto["Key Hierarchy<br/>DMK -> SRMS_Cert -> SRMS_Key (AES-256)"]
    Crypto --> DB[("SQL Server: SRMS<br/>10 Core Tables")]
    Env[".env (Local Only)"] -.->|setup_db.py| Crypto
```

---

## Core Features

* **Encryption at Rest (AES-256):** Hierarchical key architecture (`DMK` -> `SRMS_Cert` -> `SRMS_Key`) encrypting `StudentID`, `Phone`, `GradeValue`, and `Username`, with temporary plaintext staging columns dropped automatically after seeding.
* **Salted Password Authentication:** 16-byte random salt (`CRYPT_GEN_RANDOM`) combined with `SHA2_256` hashing and AES-256 storage, paired with deterministic `UsernameHash` lookups and generic login errors to prevent username enumeration.
* **Multi-Layered Access Control:** Designed for 5 roles (`Admin`, `Instructor`, `TA`, `Student`, `Guest`) across 4 security clearance levels (`1 = Public` to `4 = Top Secret`).
* **Built-In Test Coverage:** Seed data engineered for boundary testing—courses with 5, 3, and 2 students for Inference Control (`COUNT >= 3`), published vs. unpublished grades, TA course-scoping, and `Top Secret` disciplinary records.
* **Cross-Platform Automated Setup:** Single `setup_db.py` runner supporting both Windows (Windows Authentication) and macOS/Docker (SQL Authentication) without requiring SSMS `SQLCMD Mode` or hardcoded paths.

---

## Quickstart & Setup

### Prerequisites
* **Microsoft SQL Server** (Local instance on Windows, or Docker container on macOS/Linux)
* **ODBC Driver 17 or 18 for SQL Server**
* **Python 3.10+**
* Required Python packages:
  ```bash
  pip install pyodbc customtkinter
  ```

### 1. Clone the Repository
```bash
git clone [https://github.com/Ma7moudGad/Secure-Student-Records-Management-System-.git](https://github.com/Ma7moudGad/Secure-Student-Records-Management-System-.git)
cd Secure-Student-Records-Management-System-
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` in the repository root (`.env` is gitignored and must never be committed):

```env
# Windows default: localhost (or localhost\SQLEXPRESS if using Express)
DB_SERVER=localhost
DB_AUTH=windows

# Only required when DB_AUTH=sql (e.g., macOS / Docker SQL Server)
DB_USER=sa
DB_PASS=

# Ask the Team Leader for the shared Master Key password
DMK_PASSWORD=PUT_SHARED_MASTER_KEY_PASSWORD_HERE
```

### 3. Initialize & Encrypt the Database
Run the automated setup script from the repository root:
```bash
python setup_db.py
```

The script automatically executes `01_ddl_schema.sql` -> `02_seed_data.sql` -> `03_encryption_auth.sql`, injects `DMK_PASSWORD` in memory, drops plaintext columns, and runs a smoke test against `dbo.sp_Login`.

**Expected Output:**
```text
Running 01_ddl_schema.sql (16 batches) ...
  [OK] 01_ddl_schema.sql completed.
Running 02_seed_data.sql (13 batches) ...
  [OK] 02_seed_data.sql completed.
Running 03_encryption_auth.sql (22 batches) ...
  [OK] 03_encryption_auth.sql completed.

Smoke Test [sp_Login]: Logged in as admin1 | Role=Admin | Clearance=4

Gate H1 database setup finished cleanly!
```

---

## Project Structure

```text
SRMS-Project/
├── docs/
│   └── SP_Contract.md           # Unified Stored Procedure signatures & team contract
├── sql/
│   ├── 01_ddl_schema.sql        # Database creation & 10 core tables
│   ├── 02_seed_data.sql         # Test dataset (RBAC, MLS, Inference boundaries)
│   └── 03_encryption_auth.sql   # AES-256 key hierarchy, encryption, sp_Login & Admin SPs
├── src/                         # Python CustomTkinter application modules (upcoming)
├── .env.example                 # Environment template (copy to .env locally)
├── .gitignore                   # Excludes .env, secrets*, and local artifacts
├── setup_db.py                  # Cross-platform automated DB initializer
└── README.md
```

---

## Usage & Test Accounts

### Seeded Credentials
| Username | Password | Role | Clearance | Test Scenario |
| :--- | :--- | :--- | :---: | :--- |
| `admin1` | `Admin@123` | Admin | 4 | Full access + RoleRequest approvals |
| `inst1` | `Inst@123` | Instructor | 3 | Secret-level grades & attendance |
| `inst2` | `Inst@456` | Instructor | 3 | Secondary instructor test account |
| `ta1` | `Ta@123` | TA | 2 | Assigned to Courses 1 & 2 only (Course 3 blocked) |
| `student1` | `Stud@123` | Student | 2 | Published grade (Course 1) & unpublished grade (Course 2) |
| `student2` | `Stud@456` | Student | 2 | Has an initial `Pending` RoleRequest for admin review |
| `guest1` | `Guest@123` | Guest | 1 | Public course `PublicInfo` only |

### Sample Verification Queries (SSMS / Azure Data Studio)
```sql
USE SRMS;

-- Verify encryption at rest (binary ciphertext, no *_Plain columns)
SELECT TOP 3 StudentKey, StudentID_Enc, Phone_Enc FROM dbo.STUDENT;
SELECT TOP 3 GradeID, GradeValue_Enc FROM dbo.GRADES;

-- Test authenticated login
EXEC dbo.sp_Login @Username = N'admin1', @PlainPassword = N'Admin@123';

-- Test Admin user listing (decrypts usernames for Admin only)
EXEC dbo.sp_Admin_ListUsers @CallerUsername = N'admin1';
```