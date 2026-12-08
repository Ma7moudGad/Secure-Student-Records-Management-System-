import os
import pyodbc
from typing import Any, Dict, List, Optional, Sequence, Tuple

SERVER_NAME = os.getenv("SRMS", r"localhost\SQLEXPRESS")
DATABASE_NAME = os.getenv("SRMS_DB_NAME", "SRMS")


class DatabaseError(Exception):
    """Custom exception for database errors or block messages from Stored Procedures."""
    pass

#Gets the driver and adds trust server certificate
def _pick_odbc_driver() -> str:
    installed = pyodbc.drivers()
    for candidate in ("ODBC Driver 18 for SQL Server", "ODBC Driver 17 for SQL Server"):
        if candidate in installed:
            return candidate
    raise DatabaseError(
        "ODBC Driver 17 or 18 for SQL Server was not found. Please install it first."
    )
"""
Opens the connection via windows auth,
uses autocommit=False so the transaction saved if it done without any errors only
"""
def get_connection() -> pyodbc.Connection:
    driver = _pick_odbc_driver()
    conn_str = (
        f"DRIVER={{{driver}}};"
        f"SERVER={SERVER_NAME};"
        f"DATABASE={DATABASE_NAME};"
        "Trusted_Connection=yes;"
    )
    if "Driver 18" in driver:
        conn_str += "TrustServerCertificate=yes;"
    return pyodbc.connect(conn_str, autocommit=False)


def _extract_sql_message(err: pyodbc.Error) -> str:
    if err.args and len(err.args) > 1:
        msg = str(err.args[1])
        # Strip verbose ODBC prefix to display a clear SQL Server message to the user
        if "]" in msg:
            return msg.split("]")[-1].strip()
        return msg
    return str(err)


def execute_sp(
    sp_name: str,
    params: Sequence[Any] = (),
    fetch: bool = True,
) -> List[Dict[str, Any]]:
    """
    Executes a Stored Procedure strictly via Parameterized EXEC.
    - sp_name: Procedure name, e.g., 'dbo.sp_Login'
    - params: Ordered list of parameter values (first parameter for protected SPs is @CallerUsername)
    - fetch: True to return results as list[dict], or False for insert/update operations
    """
    placeholders = ", ".join("?" for _ in params)
    sql = f"EXEC {sp_name} {placeholders}".strip()

    conn: Optional[pyodbc.Connection] = None
    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute(sql, tuple(params))

        rows: List[Dict[str, Any]] = []
        if fetch:
            # (PRINT / ROWCOUNT)
            while cursor.description is None:
                if not cursor.nextset():
                    break
            if cursor.description is not None:
                columns = [col[0] for col in cursor.description]
                rows = [dict(zip(columns, row)) for row in cursor.fetchall()]

        conn.commit()
        return rows
    except pyodbc.Error as exc:
        if conn is not None:
            conn.rollback()
        raise DatabaseError(_extract_sql_message(exc)) from exc
    finally:
        if conn is not None:
            conn.close()