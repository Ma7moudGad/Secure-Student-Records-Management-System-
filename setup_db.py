import re
import sys
from pathlib import Path
import pyodbc

ROOT_DIR = Path(__file__).resolve().parent
ENV_FILE = ROOT_DIR / ".env"
SQL_SCRIPTS = [
    ROOT_DIR = Path(__file__).resolve().parent
ENV_FILE = ROOT_DIR / ".env"
SQL_SCRIPTS = sorted(
    p for p in (ROOT_DIR / "sql").glob("*.sql")
    if "test" not in p.stem.lower()
)


def load_env(path: Path) -> dict:
    if not path.exists():
        print("Error: .env file not found in repo root.")
        print("Copy .env.example to .env and fill in DMK_PASSWORD.")
        sys.exit(1)

    config = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def pick_odbc_driver() -> str:
    installed = pyodbc.drivers()
    for candidate in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server"):
        if candidate in installed:
            return candidate
    print(f"Error: No supported SQL Server ODBC Driver (17 or 18) found. Installed: {installed}")
    sys.exit(1)


def build_conn_str(cfg: dict, driver: str) -> str:
    server = cfg.get("DB_SERVER", "localhost")
    auth = cfg.get("DB_AUTH", "windows").lower()

    base = f"DRIVER={{{driver}}};SERVER={server};DATABASE=master;TrustServerCertificate=yes;"
    if auth == "sql":
        user = cfg.get("DB_USER", "sa")
        pwd = cfg.get("DB_PASS", "")
        return base + f"UID={user};PWD={pwd};"
    return base + "Trusted_Connection=yes;"


def read_sql_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252")


def run_sql_file(cursor: pyodbc.Cursor, sql_path: Path, dmk_password: str) -> None:
    if not sql_path.exists():
        print(f"Error: Missing SQL file: {sql_path}")
        sys.exit(1)

    sql_text = read_sql_text(sql_path)
    safe_pwd = dmk_password.replace("'", "''")
    sql_text = sql_text.replace("$(DmkPassword)", safe_pwd)

    batches = [b.strip() for b in re.split(r"(?im)^\s*GO\s*(?:--.*)?$", sql_text) if b.strip()]
    if not batches:
        print(f"Error: {sql_path.name} is empty! Make sure you saved the SQL code into it.")
        sys.exit(1)

    print(f"Running {sql_path.name} ({len(batches)} batches) ...")
    for stmt in batches:
        cursor.execute(stmt)
        while cursor.nextset():
            pass
    print(f"  [OK] {sql_path.name} completed.")


def main() -> None:
    cfg = load_env(ENV_FILE)
    dmk_password = cfg.get("DMK_PASSWORD", "")
    if not dmk_password or dmk_password == "PUT_SHARED_MASTER_KEY_PASSWORD_HERE":
        print("Error: Please set a real DMK_PASSWORD inside .env first.")
        sys.exit(1)

    driver = pick_odbc_driver()
    conn_str = build_conn_str(cfg, driver)

    print(f"Connecting to {cfg.get('DB_SERVER', 'localhost')} using {driver} ...")
    with pyodbc.connect(conn_str, autocommit=True) as conn:
        cursor = conn.cursor()
        for script in SQL_SCRIPTS:
            run_sql_file(cursor, script, dmk_password)

        cursor.execute("USE SRMS")
        cursor.execute("EXEC dbo.sp_Login @Username = ?, @PlainPassword = ?", ("admin1", "Admin@123"))
        row = cursor.fetchone()
        print(f"\nSmoke Test [sp_Login]: Logged in as {row.Username} | Role={row.Role} | Clearance={row.ClearanceLevel}")
        print("\nGate H1 database setup finished cleanly!")


if __name__ == "__main__":
    main()