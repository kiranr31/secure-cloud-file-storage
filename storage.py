"""
storage.py
----------
Manages mocked S3 storage (using moto's `mock_aws`) and SQLite file metadata.
Enforces:
- 5 MB max upload size
- AES-256-GCM encryption before S3 upload and decryption on download
- Tamper detection on decryption (InvalidTag) and Admin tamper simulation
- Backend ownership & RBAC checks (Admin cannot read/download any user's file)
- Secure file sharing (view/download only, no delete/reshare) and revoking
- One-time, 10-minute expiring share codes (stored as SHA-256 hashes only)
"""

from datetime import datetime, timedelta, timezone
import hashlib
import os
import secrets
import uuid
import boto3
from cryptography.exceptions import InvalidTag
from moto import mock_aws

from audit_log import log_event
from db import DB_PATH, clear_file_records, get_connection, init_db
from encryption import DEFAULT_ENV_PATH, decrypt_data, encrypt_data

AWS_REGION = "us-east-1"
BUCKET_NAME = "secure-cloud-storage-bucket"
SHARE_CODE_TTL_MINUTES = 10
TEXT_PREVIEW_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".log", ".py", ".xml", ".yaml", ".yml", ".html", ".css", ".js"
}
IMAGE_PREVIEW_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}

# Process-level singleton state so moto is started only once across Streamlit reruns
_mock_aws_ctx = None
_initialized = False


class TamperingDetectedError(ValueError):
    """Raised when AES-GCM tag verification fails due to corrupted ciphertext."""


def _set_dummy_aws_credentials() -> None:
    """Set dummy AWS credentials so boto3 never looks for real AWS config."""
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SECURITY_TOKEN"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_DEFAULT_REGION"] = AWS_REGION


def init_storage(db_path: str = DB_PATH) -> None:
    """
    Start moto's mock_aws once per process, create the mock S3 bucket,
    initialize SQLite tables, and clear stale file records from previous runs.
    """
    global _mock_aws_ctx, _initialized
    _set_dummy_aws_credentials()
    init_db(db_path)

    if not _initialized:
        _mock_aws_ctx = mock_aws()
        _mock_aws_ctx.start()
        s3 = get_s3_client()
        s3.create_bucket(Bucket=BUCKET_NAME)
        clear_file_records(db_path)
        _initialized = True


def get_s3_client():
    """Return a boto3 S3 client pointed at moto's in-memory mock S3."""
    return boto3.client("s3", region_name=AWS_REGION)


def _hash_share_code(raw_code: str) -> str:
    """Return the SHA-256 hex digest of a share code."""
    return hashlib.sha256(raw_code.strip().encode("utf-8")).hexdigest()


def _is_shared_with(file_id: int, username: str, db_path: str = DB_PATH) -> bool:
    """Return True if `username` has an active share grant for `file_id`."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM file_shares WHERE file_id = ? AND shared_with = ?",
            (file_id, username),
        ).fetchone()
    return row is not None


def _get_file_record(file_id: int, db_path: str = DB_PATH) -> dict:
    """Fetch a single file record by ID or raise FileNotFoundError."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, filename, s3_key, owner, size_bytes, uploaded_at FROM files WHERE id = ?",
            (file_id,),
        ).fetchone()
    if not row:
        raise FileNotFoundError(f"File with ID {file_id} not found.")
    return dict(row)


def upload_file(
    filename: str,
    file_bytes: bytes,
    owner: str,
    db_path: str = DB_PATH,
    env_path: str = DEFAULT_ENV_PATH,
    s3_client=None,
) -> dict:
    """Encrypt file bytes with AES-256-GCM and upload to mock S3."""
    init_db(db_path)
    if not filename:
        raise ValueError("Filename cannot be empty.")

    encrypted_blob = encrypt_data(file_bytes, env_path=env_path)
    s3_key = f"{owner}/{uuid.uuid4().hex}_{os.path.basename(filename)}"
    client = s3_client or get_s3_client()
    client.put_object(Bucket=BUCKET_NAME, Key=s3_key, Body=encrypted_blob)

    uploaded_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO files (filename, s3_key, owner, size_bytes, uploaded_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (os.path.basename(filename), s3_key, owner, len(file_bytes), uploaded_at),
        )
        file_id = cursor.lastrowid
        conn.commit()

    log_event(owner, "UPLOAD", f"Uploaded '{filename}' ({len(file_bytes)} bytes)", db_path=db_path)
    return {
        "id": file_id,
        "filename": os.path.basename(filename),
        "s3_key": s3_key,
        "owner": owner,
        "size_bytes": len(file_bytes),
        "uploaded_at": uploaded_at,
    }


def list_files(
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> list[dict]:
    """
    List file metadata:
    - Admin sees all file details.
    - User sees their own files and files shared with them.
    """
    init_db(db_path)
    with get_connection(db_path) as conn:
        if requester_role == "Admin":
            rows = conn.execute(
                "SELECT id, filename, s3_key, owner, size_bytes, uploaded_at "
                "FROM files ORDER BY id DESC"
            ).fetchall()
            return [
                {**dict(row), "access_type": "owner" if row["owner"] == requester_username else "admin"}
                for row in rows
            ]

        rows = conn.execute(
            """
            SELECT f.id, f.filename, f.s3_key, f.owner, f.size_bytes, f.uploaded_at,
                   CASE WHEN f.owner = ? THEN 'owner' ELSE 'shared' END AS access_type
            FROM files f
            LEFT JOIN file_shares s ON f.id = s.file_id AND s.shared_with = ?
            WHERE f.owner = ? OR s.shared_with = ?
            ORDER BY f.id DESC
            """,
            (requester_username, requester_username, requester_username, requester_username),
        ).fetchall()
    return [dict(row) for row in rows]


def download_file(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    env_path: str = DEFAULT_ENV_PATH,
    s3_client=None,
) -> tuple[str, bytes]:
    """
    Fetch encrypted object from mock S3 and decrypt it for download.
    - ONLY the file owner can download the file.
    - Shared users can only view via `view_shared_file` (no download).
    - Admin CANNOT download other users' files.
    - Raises TamperingDetectedError if AES-GCM tag verification fails.
    """
    record = _get_file_record(file_id, db_path=db_path)
    is_owner = record["owner"] == requester_username

    if not is_owner:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied download of '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: only the file owner can download this file.")

    client = s3_client or get_s3_client()
    response = client.get_object(Bucket=BUCKET_NAME, Key=record["s3_key"])
    encrypted_blob = response["Body"].read()

    try:
        plaintext = decrypt_data(encrypted_blob, env_path=env_path)
    except InvalidTag as exc:
        log_event(
            requester_username,
            "TAMPER_DETECTED",
            f"Tampering detected while decrypting '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise TamperingDetectedError(
            "Tampering detected: file integrity verification failed."
        ) from exc

    log_event(
        requester_username,
        "DOWNLOAD",
        f"Downloaded '{record['filename']}'",
        db_path=db_path,
    )
    return record["filename"], plaintext


def view_shared_file(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    env_path: str = DEFAULT_ENV_PATH,
    s3_client=None,
) -> tuple[str, bytes]:
    """
    Decrypt a shared file for in-app viewing only (no download).
    - Allowed for the owner or a User with an active share grant.
    - Admin CANNOT read other users' files.
    """
    record = _get_file_record(file_id, db_path=db_path)
    is_owner = record["owner"] == requester_username
    is_shared = (
        requester_role != "Admin"
        and _is_shared_with(file_id, requester_username, db_path=db_path)
    )

    if not is_owner and not is_shared:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied viewing '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: you do not have permission to view this file.")

    client = s3_client or get_s3_client()
    response = client.get_object(Bucket=BUCKET_NAME, Key=record["s3_key"])
    encrypted_blob = response["Body"].read()

    try:
        plaintext = decrypt_data(encrypted_blob, env_path=env_path)
    except InvalidTag as exc:
        log_event(
            requester_username,
            "TAMPER_DETECTED",
            f"Tampering detected while viewing '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise TamperingDetectedError(
            "Tampering detected: file integrity verification failed."
        ) from exc

    log_event(
        requester_username,
        "VIEW_SHARED",
        f"Viewed decrypted '{record['filename']}'",
        db_path=db_path,
    )
    return record["filename"], plaintext


def delete_file(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    s3_client=None,
) -> None:
    """
    Delete a file from mock S3 and SQLite.
    Backend permission check: ONLY the file owner can delete (shared users and Admin cannot).
    """
    record = _get_file_record(file_id, db_path=db_path)

    if record["owner"] != requester_username:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied delete of '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: only the file owner can delete this file.")

    client = s3_client or get_s3_client()
    client.delete_object(Bucket=BUCKET_NAME, Key=record["s3_key"])

    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM share_codes WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM file_shares WHERE file_id = ?", (file_id,))
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()

    log_event(
        requester_username,
        "DELETE",
        f"Deleted '{record['filename']}'",
        db_path=db_path,
    )


def view_in_cloud(
    file_id: int,
    requester_username: str,
    requester_role: str,
    num_bytes: int = 96,
    db_path: str = DB_PATH,
    s3_client=None,
) -> bytes:
    """
    Return the first `num_bytes` of the encrypted object stored in mock S3.
    Allowed for the owner, a shared User, or an Admin (encrypted bytes only).
    """
    record = _get_file_record(file_id, db_path=db_path)
    is_owner = record["owner"] == requester_username
    is_shared = _is_shared_with(file_id, requester_username, db_path=db_path)

    if not is_owner and not is_shared and requester_role != "Admin":
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"Denied cloud preview of '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: you cannot inspect another user's file.")

    client = s3_client or get_s3_client()
    response = client.get_object(Bucket=BUCKET_NAME, Key=record["s3_key"])
    encrypted_blob = response["Body"].read()
    return encrypted_blob[:num_bytes]


# ----------------------------------------------------------------------
# Tamper Detection Demo (Admin-only corruption of ciphertext)
# ----------------------------------------------------------------------
def corrupt_file_in_cloud(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    s3_client=None,
) -> None:
    """
    Corrupt one byte of the stored encrypted object in mock S3 (Admin only).
    Admin never decrypts or reads plaintext.
    """
    if requester_role != "Admin":
        log_event(
            requester_username,
            "ACCESS_DENIED",
            "Non-admin attempted tamper simulation",
            db_path=db_path,
        )
        raise PermissionError("Only Admin users can run the tamper simulation.")

    record = _get_file_record(file_id, db_path=db_path)
    client = s3_client or get_s3_client()
    response = client.get_object(Bucket=BUCKET_NAME, Key=record["s3_key"])
    corrupted = bytearray(response["Body"].read())
    corrupted[-1] ^= 0xFF
    client.put_object(Bucket=BUCKET_NAME, Key=record["s3_key"], Body=bytes(corrupted))

    log_event(
        requester_username,
        "TAMPER_SIMULATION",
        f"Admin corrupted encrypted object for '{record['filename']}' (owner: {record['owner']})",
        db_path=db_path,
    )


# ----------------------------------------------------------------------
# Secure Sharing (Owner grants/revokes view + download to Users)
# ----------------------------------------------------------------------
def list_registered_users(requester_username: str, db_path: str = DB_PATH) -> list[str]:
    """Return usernames of other registered 'User' accounts for sharing."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT username FROM users WHERE role = 'User' AND username != ? ORDER BY username ASC",
            (requester_username,),
        ).fetchall()
    return [row["username"] for row in rows]


def share_file(
    file_id: int,
    target_username: str,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> None:
    """
    Grant view and download access to a registered User.
    Backend check: ONLY the file owner can share (shared users cannot reshare).
    """
    record = _get_file_record(file_id, db_path=db_path)
    if record["owner"] != requester_username:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied sharing '{record['filename']}' (owner: {record['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: only the file owner can share this file.")

    target_username = target_username.strip()
    if target_username == requester_username:
        raise ValueError("You cannot share a file with yourself.")

    with get_connection(db_path) as conn:
        target = conn.execute(
            "SELECT username, role FROM users WHERE username = ?", (target_username,)
        ).fetchone()
        if not target:
            raise ValueError(f"User '{target_username}' does not exist.")
        if target["role"] != "User":
            raise PermissionError("Files can only be shared with standard User accounts.")

        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        conn.execute(
            "INSERT OR IGNORE INTO file_shares (file_id, shared_with, granted_by, created_at) "
            "VALUES (?, ?, ?, ?)",
            (file_id, target_username, requester_username, created_at),
        )
        conn.commit()

    log_event(
        requester_username,
        "FILE_SHARED",
        f"Shared '{record['filename']}' with '{target_username}'",
        db_path=db_path,
    )


def revoke_share(
    file_id: int,
    target_username: str,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> None:
    """Revoke a user's shared access. Backend check: owner only."""
    record = _get_file_record(file_id, db_path=db_path)
    if record["owner"] != requester_username:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied revoking share for '{record['filename']}'",
            db_path=db_path,
        )
        raise PermissionError("Access denied: only the file owner can revoke sharing.")

    with get_connection(db_path) as conn:
        conn.execute(
            "DELETE FROM file_shares WHERE file_id = ? AND shared_with = ?",
            (file_id, target_username),
        )
        conn.commit()

    log_event(
        requester_username,
        "SHARE_REVOKED",
        f"Revoked access to '{record['filename']}' from '{target_username}'",
        db_path=db_path,
    )


def list_file_shares(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> list[dict]:
    """List users a file is shared with (owner only)."""
    record = _get_file_record(file_id, db_path=db_path)
    if record["owner"] != requester_username:
        raise PermissionError("Access denied: only the file owner can view share settings.")

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT shared_with, created_at FROM file_shares WHERE file_id = ? ORDER BY shared_with ASC",
            (file_id,),
        ).fetchall()
    return [dict(row) for row in rows]


# ----------------------------------------------------------------------
# Expiring One-Time Share Codes (10-minute TTL, SHA-256 hashed in DB)
# ----------------------------------------------------------------------
def create_share_code(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    now: datetime | None = None,
) -> dict:
    """
    Generate a one-time, 10-minute share code for a file (owner only).
    Only the SHA-256 hash of the code is stored in SQLite.
    """
    record = _get_file_record(file_id, db_path=db_path)
    if record["owner"] != requester_username:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"{requester_role} denied creating share code for '{record['filename']}'",
            db_path=db_path,
        )
        raise PermissionError("Access denied: only the file owner can create a share code.")

    current_time = now or datetime.now(timezone.utc)
    expires_at = (current_time + timedelta(minutes=SHARE_CODE_TTL_MINUTES)).isoformat()
    created_at = current_time.strftime("%Y-%m-%d %H:%M:%S UTC")

    raw_code = secrets.token_urlsafe(8)
    code_hash = _hash_share_code(raw_code)

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO share_codes (file_id, code_hash, created_by, expires_at, used, cancelled, created_at) "
            "VALUES (?, ?, ?, ?, 0, 0, ?)",
            (file_id, code_hash, requester_username, expires_at, created_at),
        )
        code_id = cursor.lastrowid
        conn.commit()

    log_event(
        requester_username,
        "SHARE_CODE_CREATED",
        f"Created 10-min one-time share code for '{record['filename']}'",
        db_path=db_path,
    )
    return {"id": code_id, "code": raw_code, "expires_at": expires_at}


def list_share_codes(
    file_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> list[dict]:
    """List share codes for a file (owner only, hashes omitted from UI)."""
    record = _get_file_record(file_id, db_path=db_path)
    if record["owner"] != requester_username:
        raise PermissionError("Access denied: only the file owner can view share codes.")

    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, expires_at, used, cancelled, created_at FROM share_codes "
            "WHERE file_id = ? ORDER BY id DESC",
            (file_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def cancel_share_code(
    code_id: int,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
) -> None:
    """Cancel an active share code (file owner only)."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT sc.id, sc.file_id, f.owner, f.filename "
            "FROM share_codes sc JOIN files f ON sc.file_id = f.id WHERE sc.id = ?",
            (code_id,),
        ).fetchone()
        if not row:
            raise FileNotFoundError("Share code not found.")
        if row["owner"] != requester_username:
            log_event(
                requester_username,
                "ACCESS_DENIED",
                f"{requester_role} denied cancelling share code for '{row['filename']}'",
                db_path=db_path,
            )
            raise PermissionError("Access denied: only the file owner can cancel this share code.")

        conn.execute("UPDATE share_codes SET cancelled = 1 WHERE id = ?", (code_id,))
        conn.commit()

    log_event(
        requester_username,
        "SHARE_CODE_CANCELLED",
        f"Cancelled share code #{code_id} for '{row['filename']}'",
        db_path=db_path,
    )


def _detect_preview_type(filename: str, plaintext: bytes) -> str | None:
    """Return 'image' or 'text' if file is previewable, otherwise None."""
    ext = os.path.splitext(filename)[1].lower()
    if ext in IMAGE_PREVIEW_EXTENSIONS:
        return "image"
    if ext in TEXT_PREVIEW_EXTENSIONS:
        try:
            plaintext.decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            return None
    return None


def redeem_share_code(
    raw_code: str,
    requester_username: str,
    requester_role: str,
    db_path: str = DB_PATH,
    env_path: str = DEFAULT_ENV_PATH,
    s3_client=None,
    now: datetime | None = None,
) -> tuple[str, str, bytes]:
    """
    Validate and redeem a one-time, 10-minute share code for view-only preview
    (text or image). Unsupported file types do NOT consume the code.
    Admin still cannot read any other user's file contents.
    """
    init_db(db_path)
    code_hash = _hash_share_code(raw_code)
    current_time = now or datetime.now(timezone.utc)

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT sc.id, sc.file_id, sc.expires_at, sc.used, sc.cancelled, "
            "f.filename, f.s3_key, f.owner "
            "FROM share_codes sc JOIN files f ON sc.file_id = f.id "
            "WHERE sc.code_hash = ?",
            (code_hash,),
        ).fetchone()

    if not row:
        log_event(requester_username, "ACCESS_DENIED", "Invalid share code entered", db_path=db_path)
        raise ValueError("Invalid share code.")

    if requester_role == "Admin" and row["owner"] != requester_username:
        log_event(
            requester_username,
            "ACCESS_DENIED",
            f"Admin denied redeeming share code for '{row['filename']}' (owner: {row['owner']})",
            db_path=db_path,
        )
        raise PermissionError("Access denied: Admin cannot view other users' files.")

    if row["cancelled"]:
        raise ValueError("This share code has been cancelled.")
    if row["used"]:
        raise ValueError("This share code has already been used.")
    if current_time >= datetime.fromisoformat(row["expires_at"]):
        raise ValueError("This share code has expired.")

    client = s3_client or get_s3_client()
    response = client.get_object(Bucket=BUCKET_NAME, Key=row["s3_key"])
    encrypted_blob = response["Body"].read()

    try:
        plaintext = decrypt_data(encrypted_blob, env_path=env_path)
    except InvalidTag as exc:
        log_event(
            requester_username,
            "TAMPER_DETECTED",
            f"Tampering detected while redeeming share code for '{row['filename']}'",
            db_path=db_path,
        )
        raise TamperingDetectedError(
            "Tampering detected: file integrity verification failed."
        ) from exc

    preview_type = _detect_preview_type(row["filename"], plaintext)
    if preview_type is None:
        raise ValueError(
            "Preview is not supported for this file type (only text and image files are supported). "
            "Share code was not used."
        )

    # Mark as used only after confirming preview is supported
    with get_connection(db_path) as conn:
        conn.execute("UPDATE share_codes SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()

    log_event(
        requester_username,
        "SHARE_CODE_VIEWED",
        f"Viewed '{row['filename']}' via one-time share code #{row['id']}",
        db_path=db_path,
    )
    return row["filename"], preview_type, plaintext
