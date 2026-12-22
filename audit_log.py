"""
audit_log.py
------------
Records security events in SQLite, detects suspicious activity for Admins,
and exports audit logs to CSV safely (mitigating spreadsheet formula injection).
"""

import csv
from datetime import datetime, timedelta, timezone
import io

from db import DB_PATH, get_connection, init_db

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S UTC"
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def log_event(username: str, action: str, details: str = "", db_path: str = DB_PATH) -> None:
    """Insert an audit log entry with the current UTC timestamp."""
    init_db(db_path)
    timestamp = datetime.now(timezone.utc).strftime(TIMESTAMP_FORMAT)
    with get_connection(db_path) as conn:
        conn.execute(
            "INSERT INTO audit_logs (timestamp, username, action, details) VALUES (?, ?, ?, ?)",
            (timestamp, username, action, details),
        )
        conn.commit()


def get_audit_logs(requester_role: str, requester_username: str, db_path: str = DB_PATH) -> list[dict]:
    """
    Return all audit logs.
    Enforces backend RBAC: only Admin users are allowed to view audit logs.
    """
    if requester_role != "Admin":
        log_event(
            requester_username,
            "ACCESS_DENIED",
            "Non-admin attempted to view audit logs",
            db_path=db_path,
        )
        raise PermissionError("Only Admin users can view audit logs.")

    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, timestamp, username, action, details FROM audit_logs ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def sanitize_csv_cell(value: object) -> str:
    """
    Prevent spreadsheet formula injection (CSV injection) by prefixing cells
    that start with '=', '+', '-', '@', tab, or CR with a single quote.
    """
    text = "" if value is None else str(value)
    if text and text[0] in FORMULA_PREFIXES:
        return "'" + text
    return text


def export_audit_logs_csv(
    requester_role: str, requester_username: str, db_path: str = DB_PATH
) -> bytes:
    """
    Export audit logs as UTF-8 CSV bytes (Admin only), sanitized against
    spreadsheet formula injection.
    """
    logs = get_audit_logs(requester_role, requester_username, db_path=db_path)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Timestamp", "Username", "Action", "Details"])
    for entry in logs:
        writer.writerow(
            [
                entry["id"],
                sanitize_csv_cell(entry["timestamp"]),
                sanitize_csv_cell(entry["username"]),
                sanitize_csv_cell(entry["action"]),
                sanitize_csv_cell(entry["details"]),
            ]
        )

    log_event(requester_username, "AUDIT_EXPORT", "Exported audit logs as CSV", db_path=db_path)
    return output.getvalue().encode("utf-8")


def get_suspicious_activity_alerts(
    requester_role: str,
    requester_username: str,
    db_path: str = DB_PATH,
    now: datetime | None = None,
) -> list[dict]:
    """
    Detect suspicious activity within the last 10 minutes (Admin only):
    - 3 or more failed logins (LOGIN_FAILURE) by one user
    - 5 or more downloads (DOWNLOAD) by one user
    """
    if requester_role != "Admin":
        log_event(
            requester_username,
            "ACCESS_DENIED",
            "Non-admin attempted to view suspicious activity alerts",
            db_path=db_path,
        )
        raise PermissionError("Only Admin users can view suspicious activity alerts.")

    init_db(db_path)
    current_time = now or datetime.now(timezone.utc)
    cutoff = current_time - timedelta(minutes=10)

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT timestamp, username, action FROM audit_logs "
            "WHERE action IN ('LOGIN_FAILURE', 'DOWNLOAD')"
        ).fetchall()

    failed_counts: dict[str, int] = {}
    download_counts: dict[str, int] = {}

    for row in rows:
        try:
            event_time = datetime.strptime(row["timestamp"], TIMESTAMP_FORMAT).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue
        if event_time < cutoff or event_time > current_time + timedelta(minutes=1):
            continue

        uname = row["username"]
        if row["action"] == "LOGIN_FAILURE":
            failed_counts[uname] = failed_counts.get(uname, 0) + 1
        elif row["action"] == "DOWNLOAD":
            download_counts[uname] = download_counts.get(uname, 0) + 1

    alerts = []
    for uname, count in sorted(failed_counts.items()):
        if count >= 3:
            alerts.append(
                {
                    "username": uname,
                    "type": "Multiple Failed Logins",
                    "count": count,
                    "message": f"User '{uname}' had {count} failed login attempts in the last 10 minutes.",
                }
            )
    for uname, count in sorted(download_counts.items()):
        if count >= 5:
            alerts.append(
                {
                    "username": uname,
                    "type": "High Download Volume",
                    "count": count,
                    "message": f"User '{uname}' performed {count} downloads in the last 10 minutes.",
                }
            )
    return alerts


def get_admin_dashboard_stats(
    requester_role: str,
    requester_username: str,
    db_path: str = DB_PATH,
    now: datetime | None = None,
) -> dict:
    """
    Return summary counts and chart series for the Admin dashboard (Admin only).
    """
    if requester_role != "Admin":
        log_event(
            requester_username,
            "ACCESS_DENIED",
            "Non-admin attempted to view admin dashboard stats",
            db_path=db_path,
        )
        raise PermissionError("Only Admin users can view admin dashboard statistics.")

    init_db(db_path)
    current_time = now or datetime.now(timezone.utc)

    with get_connection(db_path) as conn:
        total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_files = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        failed_logins = conn.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action = 'LOGIN_FAILURE'"
        ).fetchone()[0]

        locked_rows = conn.execute(
            "SELECT locked_until FROM users WHERE locked_until IS NOT NULL"
        ).fetchall()
        locked_accounts = 0
        for row in locked_rows:
            if datetime.fromisoformat(row["locked_until"]) > current_time:
                locked_accounts += 1

        upload_rows = conn.execute(
            "SELECT timestamp FROM audit_logs WHERE action = 'UPLOAD' ORDER BY id ASC"
        ).fetchall()
        failed_rows = conn.execute(
            "SELECT timestamp, username FROM audit_logs WHERE action = 'LOGIN_FAILURE' ORDER BY id ASC"
        ).fetchall()

    # Aggregate uploads and failed logins by hour/minute bucket for charts
    uploads_by_minute: dict[str, int] = {}
    for row in upload_rows:
        bucket = row["timestamp"][:16]  # YYYY-MM-DD HH:MM
        uploads_by_minute[bucket] = uploads_by_minute.get(bucket, 0) + 1

    failed_by_user: dict[str, int] = {}
    for row in failed_rows:
        uname = row["username"]
        failed_by_user[uname] = failed_by_user.get(uname, 0) + 1

    return {
        "total_users": total_users,
        "total_files": total_files,
        "failed_logins": failed_logins,
        "locked_accounts": locked_accounts,
        "uploads_series": uploads_by_minute,
        "failed_logins_by_user": failed_by_user,
    }
