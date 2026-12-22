"""
test_app.py
-----------
Pytest suite covering:
1. AES-256-GCM encryption, decryption, .env key persistence, and tamper detection.
2. Bcrypt registration (User role only), 5-attempt / 5-minute login lockout, and 5-min idle timeout.
3. Backend access control (Users see/download/delete only their own or shared files;
   Admin sees all file details & audit logs, but CANNOT download/delete others' files).
4. Tamper detection demo (Admin corrupts S3 object -> owner decrypt raises TamperingDetectedError & logs).
5. Secure sharing & revocation (shared user can view/download, cannot delete or reshare).
6. Expiring one-time share codes (10-min expiry, one-use, hash-only in DB, owner cancel, Admin blocked).
7. Suspicious activity alerts & Admin-only CSV export safe against formula injection.
"""

from datetime import datetime, timedelta, timezone
import boto3
from cryptography.exceptions import InvalidTag
from moto import mock_aws
import pytest

from audit_log import (
    export_audit_logs_csv,
    get_admin_dashboard_stats,
    get_audit_logs,
    get_suspicious_activity_alerts,
    log_event,
    sanitize_csv_cell,
)
from auth import create_admin_user, is_session_timed_out, login_user, register_user
from db import get_connection, init_db
from encryption import decrypt_data, encrypt_data, get_or_create_key
from storage import (
    AWS_REGION,
    BUCKET_NAME,
    TamperingDetectedError,
    cancel_share_code,
    corrupt_file_in_cloud,
    create_share_code,
    delete_file,
    download_file,
    list_files,
    redeem_share_code,
    revoke_share,
    share_file,
    upload_file,
    view_in_cloud,
    view_shared_file,
)


@pytest.fixture
def isolated_env(tmp_path):
    """Provide an isolated SQLite DB path and .env path for each test."""
    db_path = str(tmp_path / "test_storage.db")
    env_path = str(tmp_path / ".env")
    init_db(db_path)
    return db_path, env_path


# ----------------------------------------------------------------------
# 1. Encryption Tests
# ----------------------------------------------------------------------
def test_aes_256_gcm_encrypt_decrypt_and_env_key(isolated_env):
    _, env_path = isolated_env
    key1 = get_or_create_key(env_path)
    key2 = get_or_create_key(env_path)

    assert len(key1) == 32
    assert key1 == key2

    plaintext = b"Top secret college assignment data!"
    encrypted = encrypt_data(plaintext, env_path=env_path)

    assert encrypted != plaintext
    assert plaintext not in encrypted
    assert decrypt_data(encrypted, env_path=env_path) == plaintext


def test_aes_256_gcm_tamper_detection(isolated_env):
    _, env_path = isolated_env
    encrypted = bytearray(encrypt_data(b"Integrity check", env_path=env_path))
    encrypted[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_data(bytes(encrypted), env_path=env_path)


# ----------------------------------------------------------------------
# 2. Authentication, Lockout & Idle Session Timeout Tests
# ----------------------------------------------------------------------
def test_register_creates_only_user_role(isolated_env):
    db_path, _ = isolated_env
    ok, _ = register_user("alice", "StrongPass123", db_path=db_path)
    assert ok is True

    ok_login, _, user_info = login_user("alice", "StrongPass123", db_path=db_path)
    assert ok_login is True
    assert user_info == {"username": "alice", "role": "User"}


def test_account_locks_for_5_minutes_after_5_failed_logins(isolated_env):
    db_path, _ = isolated_env
    register_user("bob", "CorrectPass123", db_path=db_path)
    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    for _ in range(4):
        ok, msg, _ = login_user("bob", "WrongPass", db_path=db_path, now=t0)
        assert ok is False
        assert "remaining" in msg.lower()

    ok, msg, _ = login_user("bob", "WrongPass", db_path=db_path, now=t0)
    assert ok is False
    assert "locked for 5 minutes" in msg.lower()

    ok, msg, _ = login_user(
        "bob", "CorrectPass123", db_path=db_path, now=t0 + timedelta(minutes=1)
    )
    assert ok is False
    assert "locked" in msg.lower()

    ok, _, user_info = login_user(
        "bob", "CorrectPass123", db_path=db_path, now=t0 + timedelta(minutes=5, seconds=1)
    )
    assert ok is True
    assert user_info["username"] == "bob"


def test_session_timeout_after_5_idle_minutes():
    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    assert is_session_timed_out(t0, now=t0 + timedelta(minutes=4, seconds=59)) is False
    assert is_session_timed_out(t0, now=t0 + timedelta(minutes=5)) is True
    assert is_session_timed_out(t0, now=t0 + timedelta(minutes=6)) is True


# ----------------------------------------------------------------------
# 3. Access Control & Tampering Demo Tests
# ----------------------------------------------------------------------
@mock_aws
def test_access_control_and_tamper_detection_demo(isolated_env):
    db_path, env_path = isolated_env
    s3 = boto3.client("s3", region_name=AWS_REGION)
    s3.create_bucket(Bucket=BUCKET_NAME)

    register_user("alice", "AlicePass123", db_path=db_path)
    register_user("bob", "BobPass123", db_path=db_path)
    create_admin_user("admin", "AdminPass123", db_path=db_path)

    secret_content = b"Alice's confidential notes"
    alice_file = upload_file(
        "notes.txt", secret_content, owner="alice", db_path=db_path, env_path=env_path, s3_client=s3
    )

    # Bob cannot access Alice's unshared file
    assert list_files("bob", "User", db_path=db_path) == []
    with pytest.raises(PermissionError):
        download_file(alice_file["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)

    # Admin sees metadata, but cannot download or delete Alice's file
    assert len(list_files("admin", "Admin", db_path=db_path)) == 1
    with pytest.raises(PermissionError):
        download_file(alice_file["id"], "admin", "Admin", db_path=db_path, env_path=env_path, s3_client=s3)
    with pytest.raises(PermissionError):
        delete_file(alice_file["id"], "admin", "Admin", db_path=db_path, s3_client=s3)

    # Non-admin cannot run tamper simulation
    with pytest.raises(PermissionError):
        corrupt_file_in_cloud(alice_file["id"], "bob", "User", db_path=db_path, s3_client=s3)

    # Admin corrupts stored S3 object -> owner decrypt detects tampering and logs it
    corrupt_file_in_cloud(alice_file["id"], "admin", "Admin", db_path=db_path, s3_client=s3)
    with pytest.raises(TamperingDetectedError, match="Tampering detected"):
        download_file(alice_file["id"], "alice", "User", db_path=db_path, env_path=env_path, s3_client=s3)

    logs = get_audit_logs("Admin", "admin", db_path=db_path)
    assert any(entry["action"] == "TAMPER_DETECTED" for entry in logs)


# ----------------------------------------------------------------------
# 4. Secure Sharing & Revocation Tests
# ----------------------------------------------------------------------
@mock_aws
def test_secure_sharing_and_revoke(isolated_env):
    db_path, env_path = isolated_env
    s3 = boto3.client("s3", region_name=AWS_REGION)
    s3.create_bucket(Bucket=BUCKET_NAME)

    register_user("alice", "AlicePass123", db_path=db_path)
    register_user("bob", "BobPass123", db_path=db_path)
    register_user("carol", "CarolPass123", db_path=db_path)
    create_admin_user("admin", "AdminPass123", db_path=db_path)

    f = upload_file(
        "report.txt", b"Shared report", owner="alice", db_path=db_path, env_path=env_path, s3_client=s3
    )

    # Cannot share with Admin
    with pytest.raises(PermissionError):
        share_file(f["id"], "admin", "alice", "User", db_path=db_path)

    # Alice shares with Bob
    share_file(f["id"], "bob", "alice", "User", db_path=db_path)
    bob_files = list_files("bob", "User", db_path=db_path)
    assert len(bob_files) == 1
    assert bob_files[0]["access_type"] == "shared"

    # Bob can view in cloud and view decrypted inline, but CANNOT download, delete, or reshare
    preview = view_in_cloud(f["id"], "bob", "User", db_path=db_path, s3_client=s3)
    assert b"Shared report" not in preview
    fname, content = view_shared_file(f["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)
    assert fname == "report.txt" and content == b"Shared report"

    with pytest.raises(PermissionError):
        download_file(f["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)
    with pytest.raises(PermissionError):
        delete_file(f["id"], "bob", "User", db_path=db_path, s3_client=s3)
    with pytest.raises(PermissionError):
        share_file(f["id"], "carol", "bob", "User", db_path=db_path)

    # Alice revokes Bob's access -> Bob can no longer list, view, or download
    revoke_share(f["id"], "bob", "alice", "User", db_path=db_path)
    assert list_files("bob", "User", db_path=db_path) == []
    with pytest.raises(PermissionError):
        view_shared_file(f["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)
    with pytest.raises(PermissionError):
        download_file(f["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)


# ----------------------------------------------------------------------
# 5. Expiring One-Time Share Code Tests
# ----------------------------------------------------------------------
@mock_aws
def test_expiring_share_code_one_use_expiry_and_cancel(isolated_env):
    db_path, env_path = isolated_env
    s3 = boto3.client("s3", region_name=AWS_REGION)
    s3.create_bucket(Bucket=BUCKET_NAME)

    register_user("alice", "AlicePass123", db_path=db_path)
    register_user("bob", "BobPass123", db_path=db_path)
    create_admin_user("admin", "AdminPass123", db_path=db_path)

    f = upload_file(
        "secret.txt", b"One-time payload", owner="alice", db_path=db_path, env_path=env_path, s3_client=s3
    )
    t0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    # Create code and verify only its hash (not raw code) is stored in SQLite
    code_info = create_share_code(f["id"], "alice", "User", db_path=db_path, now=t0)
    raw_code = code_info["code"]
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT code_hash FROM share_codes WHERE id = ?", (code_info["id"],)).fetchone()
    assert row["code_hash"] != raw_code
    assert len(row["code_hash"]) == 64  # SHA-256 hex

    # Admin cannot redeem another user's share code
    with pytest.raises(PermissionError):
        redeem_share_code(raw_code, "admin", "Admin", db_path=db_path, env_path=env_path, s3_client=s3, now=t0)

    # Bob redeems within 10 minutes -> view-only text preview, fails on second use
    fname, ptype, data = redeem_share_code(
        raw_code, "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3, now=t0 + timedelta(minutes=2)
    )
    assert fname == "secret.txt" and ptype == "text" and data == b"One-time payload"
    with pytest.raises(ValueError, match="already been used"):
        redeem_share_code(raw_code, "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3, now=t0)

    # Image file preview via share code
    img_file = upload_file(
        "photo.png", b"\x89PNG\r\n\x1a\nfakeimg", owner="alice", db_path=db_path, env_path=env_path, s3_client=s3
    )
    img_code = create_share_code(img_file["id"], "alice", "User", db_path=db_path, now=t0)
    fname_img, ptype_img, data_img = redeem_share_code(
        img_code["code"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3, now=t0
    )
    assert fname_img == "photo.png" and ptype_img == "image" and data_img.startswith(b"\x89PNG")

    # Unsupported file type does NOT consume the share code
    bin_file = upload_file(
        "archive.zip", b"PK\x03\x04binary", owner="alice", db_path=db_path, env_path=env_path, s3_client=s3
    )
    bin_code = create_share_code(bin_file["id"], "alice", "User", db_path=db_path, now=t0)
    with pytest.raises(ValueError, match="Preview is not supported"):
        redeem_share_code(
            bin_code["code"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3, now=t0
        )
    with get_connection(db_path) as conn:
        bin_row = conn.execute("SELECT used FROM share_codes WHERE id = ?", (bin_code["id"],)).fetchone()
    assert bin_row["used"] == 0

    # Bob still cannot download Alice's file directly (only owner can download)
    with pytest.raises(PermissionError):
        download_file(f["id"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3)

    # Expired code test
    expired_info = create_share_code(f["id"], "alice", "User", db_path=db_path, now=t0)
    with pytest.raises(ValueError, match="expired"):
        redeem_share_code(
            expired_info["code"],
            "bob",
            "User",
            db_path=db_path,
            env_path=env_path,
            s3_client=s3,
            now=t0 + timedelta(minutes=11),
        )

    # Cancelled code test
    cancel_info = create_share_code(f["id"], "alice", "User", db_path=db_path, now=t0)
    with pytest.raises(PermissionError):
        cancel_share_code(cancel_info["id"], "bob", "User", db_path=db_path)
    cancel_share_code(cancel_info["id"], "alice", "User", db_path=db_path)
    with pytest.raises(ValueError, match="cancelled"):
        redeem_share_code(
            cancel_info["code"], "bob", "User", db_path=db_path, env_path=env_path, s3_client=s3, now=t0
        )


# ----------------------------------------------------------------------
# 6. Admin-Only Dashboard, Alerts & Formula-Safe CSV Export Tests
# ----------------------------------------------------------------------
def test_admin_only_alerts_stats_and_safe_csv_export(isolated_env):
    db_path, _ = isolated_env
    register_user("alice", "AlicePass123", db_path=db_path)
    create_admin_user("admin", "AdminPass123", db_path=db_path)

    # Non-admin blocked from Admin endpoints
    with pytest.raises(PermissionError):
        get_audit_logs("User", "alice", db_path=db_path)
    with pytest.raises(PermissionError):
        get_suspicious_activity_alerts("User", "alice", db_path=db_path)
    with pytest.raises(PermissionError):
        get_admin_dashboard_stats("User", "alice", db_path=db_path)
    with pytest.raises(PermissionError):
        export_audit_logs_csv("User", "alice", db_path=db_path)

    # Trigger suspicious activity: 3 failed logins and 5 downloads
    for _ in range(3):
        log_event("alice", "LOGIN_FAILURE", "Bad password", db_path=db_path)
    for _ in range(5):
        log_event("alice", "DOWNLOAD", "Downloaded file", db_path=db_path)

    # Formula injection payload in audit log details
    log_event("=CMD('calc')", "UPLOAD", "+1+1", db_path=db_path)

    alerts = get_suspicious_activity_alerts("Admin", "admin", db_path=db_path)
    alert_types = {a["type"] for a in alerts}
    assert {"Multiple Failed Logins", "High Download Volume"}.issubset(alert_types)

    stats = get_admin_dashboard_stats("Admin", "admin", db_path=db_path)
    assert stats["total_users"] == 2
    assert stats["failed_logins"] == 3

    # Verify CSV sanitization against formula injection
    assert sanitize_csv_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    assert sanitize_csv_cell("+cmd") == "'+cmd"
    assert sanitize_csv_cell("-cmd") == "'-cmd"
    assert sanitize_csv_cell("@SUM") == "'@SUM"

    csv_text = export_audit_logs_csv("Admin", "admin", db_path=db_path).decode("utf-8")
    assert "'=CMD('calc')" in csv_text
    assert "'+1+1" in csv_text
