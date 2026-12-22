"""
auth.py
-------
Handles user registration, bcrypt password hashing, role-based authentication,
and 5-minute account lockout after 5 consecutive failed login attempts.
"""

from datetime import datetime, timedelta, timezone
import bcrypt

from audit_log import log_event
from db import DB_PATH, get_connection, init_db

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5
SESSION_TIMEOUT_MINUTES = 5


def is_session_timed_out(
    last_activity: datetime | None,
    now: datetime | None = None,
    timeout_minutes: int = SESSION_TIMEOUT_MINUTES,
) -> bool:
    """Return True if the user has been idle longer than `timeout_minutes`."""
    if last_activity is None:
        return False
    current_time = now or datetime.now(timezone.utc)
    return (current_time - last_activity) >= timedelta(minutes=timeout_minutes)


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a generated salt."""
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def register_user(username: str, password: str, db_path: str = DB_PATH) -> tuple[bool, str]:
    """
    Register a new user. Public registration ALWAYS assigns the 'User' role.
    """
    init_db(db_path)
    username = username.strip()
    if not username or not password:
        return False, "Username and password cannot be empty."
    if len(password) < 6:
        return False, "Password must be at least 6 characters long."

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT username FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            return False, f"Username '{username}' is already taken."

        pw_hash = hash_password(password)
        conn.execute(
            "INSERT INTO users (username, password_hash, role, failed_attempts, locked_until) "
            "VALUES (?, ?, 'User', 0, NULL)",
            (username, pw_hash),
        )
        conn.commit()

    return True, f"User '{username}' registered successfully with role 'User'."


def create_admin_user(
    username: str, password: str, db_path: str = DB_PATH
) -> tuple[bool, str]:
    """
    Create (or update password for) an Admin account.
    Intended to be called only by the CLI `setup_admin.py` script.
    """
    init_db(db_path)
    username = username.strip()
    if not username or not password:
        return False, "Admin username and password cannot be empty."

    pw_hash = hash_password(password)
    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT username FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET password_hash = ?, role = 'Admin', failed_attempts = 0, locked_until = NULL "
                "WHERE username = ?",
                (pw_hash, username),
            )
            conn.commit()
            return True, f"Admin user '{username}' updated successfully."

        conn.execute(
            "INSERT INTO users (username, password_hash, role, failed_attempts, locked_until) "
            "VALUES (?, ?, 'Admin', 0, NULL)",
            (username, pw_hash),
        )
        conn.commit()
    return True, f"Admin user '{username}' created successfully."


def login_user(
    username: str,
    password: str,
    db_path: str = DB_PATH,
    now: datetime | None = None,
) -> tuple[bool, str, dict | None]:
    """
    Authenticate a user with bcrypt and enforce a 5-minute lockout after 5 failed attempts.
    Returns (success, message, user_dict_or_None).
    """
    init_db(db_path)
    username = username.strip()
    current_time = now or datetime.now(timezone.utc)

    with get_connection(db_path) as conn:
        user = conn.execute(
            "SELECT username, password_hash, role, failed_attempts, locked_until "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if not user:
            log_event(username or "<empty>", "LOGIN_FAILURE", "Unknown username", db_path=db_path)
            return False, "Invalid username or password.", None

        # Check if account is currently locked
        if user["locked_until"]:
            locked_until_dt = datetime.fromisoformat(user["locked_until"])
            if current_time < locked_until_dt:
                remaining_sec = int((locked_until_dt - current_time).total_seconds())
                mins, secs = divmod(max(remaining_sec, 1), 60)
                log_event(
                    username,
                    "LOGIN_FAILURE",
                    "Attempted login while account is locked",
                    db_path=db_path,
                )
                return (
                    False,
                    f"Account is locked due to too many failed attempts. Try again in {mins}m {secs}s.",
                    None,
                )
            else:
                # Lockout expired: reset counters before checking password
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?",
                    (username,),
                )
                conn.commit()
                failed_attempts = 0
        else:
            failed_attempts = user["failed_attempts"]

        # Verify password using bcrypt
        if verify_password(password, user["password_hash"]):
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?",
                (username,),
            )
            conn.commit()
            log_event(username, "LOGIN_SUCCESS", f"Role: {user['role']}", db_path=db_path)
            return (
                True,
                "Login successful.",
                {"username": user["username"], "role": user["role"]},
            )

        # Password failed: increment failed_attempts and lock if threshold reached
        new_attempts = failed_attempts + 1
        if new_attempts >= MAX_FAILED_ATTEMPTS:
            lock_until = current_time + timedelta(minutes=LOCKOUT_MINUTES)
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
                (new_attempts, lock_until.isoformat(), username),
            )
            conn.commit()
            log_event(
                username,
                "LOGIN_FAILURE",
                f"Account locked for {LOCKOUT_MINUTES} minutes after {new_attempts} failed attempts",
                db_path=db_path,
            )
            return (
                False,
                f"Too many failed login attempts. Account locked for {LOCKOUT_MINUTES} minutes.",
                None,
            )

        conn.execute(
            "UPDATE users SET failed_attempts = ? WHERE username = ?",
            (new_attempts, username),
        )
        conn.commit()
        remaining = MAX_FAILED_ATTEMPTS - new_attempts
        log_event(
            username,
            "LOGIN_FAILURE",
            f"Invalid password ({new_attempts}/{MAX_FAILED_ATTEMPTS})",
            db_path=db_path,
        )
        return (
            False,
            f"Invalid username or password. {remaining} attempt(s) remaining before lockout.",
            None,
        )
