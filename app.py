"""
app.py
------
Streamlit UI for "Secure Cloud File Storage".
Runs fully offline with moto (mock S3), AES-256-GCM encryption, bcrypt auth,
account lockout, 5-minute idle session timeout, RBAC, secure sharing,
expiring one-time share codes, tamper detection demo, and Admin analytics.
"""

from datetime import datetime, timedelta, timezone
import pandas as pd
import streamlit as st

from audit_log import (
    export_audit_logs_csv,
    get_admin_dashboard_stats,
    get_audit_logs,
    get_suspicious_activity_alerts,
)
from auth import SESSION_TIMEOUT_MINUTES, is_session_timed_out, login_user, register_user
from storage import (
    TamperingDetectedError,
    cancel_share_code,
    corrupt_file_in_cloud,
    create_share_code,
    delete_file,
    download_file,
    init_storage,
    list_file_shares,
    list_files,
    list_registered_users,
    list_share_codes,
    redeem_share_code,
    revoke_share,
    share_file,
    upload_file,
    view_in_cloud,
    view_shared_file,
)

st.set_page_config(
    page_title="Secure Cloud File Storage",
    page_icon="🔐",
    layout="wide",
)

# Dark navy gradient theme, card styling, no-wrap buttons, and hide Enter hint
st.markdown(
    """
    <style>
    .stApp {
        background: linear-gradient(135deg, #060b16 0%, #0d182e 55%, #071022 100%);
        color: #f1f5f9;
    }
    [data-testid="stSidebar"] {
        background: #0a1224;
        border-right: 1px solid #1e293b;
    }
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: rgba(17, 28, 51, 0.85);
        border: 1px solid #243656;
        border-radius: 12px;
        padding: 0.5rem 0.75rem;
    }
    [data-testid="InputInstructions"] {
        display: none !important;
    }
    button, button p {
        white-space: nowrap !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Start moto mock S3 once per process and clear stale file records on restart
init_storage()

if "user" not in st.session_state:
    st.session_state["user"] = None
if "last_activity" not in st.session_state:
    st.session_state["last_activity"] = None
if "timeout_message" not in st.session_state:
    st.session_state["timeout_message"] = None
if "view_mode" not in st.session_state:
    st.session_state["view_mode"] = "files"
if "cloud_preview_file_id" not in st.session_state:
    st.session_state["cloud_preview_file_id"] = None
if "share_file_id" not in st.session_state:
    st.session_state["share_file_id"] = None
if "redeemed_preview" not in st.session_state:
    st.session_state["redeemed_preview"] = None

# ----------------------------------------------------------------------
# Idle Session Timeout Check (5 minutes)
# ----------------------------------------------------------------------
if st.session_state["user"] is not None:
    if is_session_timed_out(st.session_state["last_activity"]):
        st.session_state["user"] = None
        st.session_state["last_activity"] = None
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.session_state["share_file_id"] = None
        st.session_state["redeemed_preview"] = None
        st.session_state["timeout_message"] = (
            "Session timed out after 5 minutes of inactivity. Please log in again."
        )
    else:
        st.session_state["last_activity"] = datetime.now(timezone.utc)

st.title("🔐 Secure Cloud File Storage")
st.caption(
    "Offline encrypted cloud storage using Python, Streamlit, AES-256-GCM, "
    "bcrypt, SQLite, and moto (mock S3)."
)

# ======================================================================
# 1. Authentication View (Login / Register)
# ======================================================================
if st.session_state["user"] is None:
    if st.session_state["timeout_message"]:
        st.warning(st.session_state["timeout_message"])

    tab_login, tab_register = st.tabs(["Login", "Register (User)"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Login", type="primary")

        if submitted:
            ok, msg, user_info = login_user(username, password)
            if ok:
                st.session_state["user"] = user_info
                st.session_state["last_activity"] = datetime.now(timezone.utc)
                st.session_state["timeout_message"] = None
                st.session_state["view_mode"] = "files"
                st.session_state["cloud_preview_file_id"] = None
                st.session_state["share_file_id"] = None
                st.session_state["redeemed_preview"] = None
                st.rerun()
            else:
                st.error(msg)

    with tab_register:
        st.info("Public registration creates standard **User** accounts only.")
        with st.form("register_form"):
            new_user = st.text_input("Choose a username")
            new_pass = st.text_input("Choose a password (min 6 characters)", type="password")
            reg_submitted = st.form_submit_button("Register")

        if reg_submitted:
            ok, msg = register_user(new_user, new_pass)
            if ok:
                st.success(msg)
            else:
                st.error(msg)

    st.stop()

# ======================================================================
# 2. Authenticated Dashboard
# ======================================================================
current_user = st.session_state["user"]
username = current_user["username"]
role = current_user["role"]

@st.fragment(run_every=1)
def render_idle_timer() -> None:
    """Live mm:ss idle timeout countdown; does NOT reset last_activity on its own refresh."""
    last_act = st.session_state.get("last_activity")
    if st.session_state.get("user") is None or last_act is None:
        return
    deadline = last_act + timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    remaining = max(0, int((deadline - datetime.now(timezone.utc)).total_seconds()))
    mins, secs = divmod(remaining, 60)
    st.markdown(f"**Session timeout:** `{mins:02d}:{secs:02d}`")
    if remaining <= 0:
        st.session_state["user"] = None
        st.session_state["last_activity"] = None
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.session_state["share_file_id"] = None
        st.session_state["redeemed_preview"] = None
        st.session_state["timeout_message"] = (
            "Session timed out after 5 minutes of inactivity. Please log in again."
        )
        st.rerun(scope="app")


@st.fragment(run_every=1)
def render_share_codes_live(file_id: int, owner_name: str, owner_role: str) -> None:
    """Live 1-second countdown beside each active share code; shows 'Expired' at 00:00."""
    codes = list_share_codes(file_id, owner_name, owner_role)
    now_utc = datetime.now(timezone.utc)
    for cd in codes:
        cc1, cc2 = st.columns([3, 1])
        if cd["cancelled"]:
            cc1.caption(f"Code #{cd['id']} — Cancelled")
        elif cd["used"]:
            cc1.caption(f"Code #{cd['id']} — Used")
        else:
            exp_dt = datetime.fromisoformat(cd["expires_at"])
            remaining = max(0, int((exp_dt - now_utc).total_seconds()))
            if remaining <= 0:
                cc1.caption(f"Code #{cd['id']} — Expired")
            else:
                mins, secs = divmod(remaining, 60)
                cc1.caption(f"Code #{cd['id']} — Active (`{mins:02d}:{secs:02d}`)")
                if cc2.button("Cancel", key=f"cancel_code_{cd['id']}"):
                    cancel_share_code(cd["id"], owner_name, owner_role)
                    st.rerun(scope="app")


with st.sidebar:
    st.markdown(f"**Signed in as:** `{username}`")
    st.markdown(f"**Role:** `{role}`")
    render_idle_timer()
    if st.button("Logout"):
        st.session_state["user"] = None
        st.session_state["last_activity"] = None
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.session_state["share_file_id"] = None
        st.session_state["redeemed_preview"] = None
        st.rerun()

# ======================================================================
# 2a. Separate Page View: Mock S3 Cloud Object Preview
# ======================================================================
if st.session_state["view_mode"] == "cloud_preview":
    file_id = st.session_state["cloud_preview_file_id"]
    files = list_files(requester_username=username, requester_role=role)
    target_file = next((item for item in files if item["id"] == file_id), None)

    if target_file is None:
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.rerun()

    try:
        raw_preview = view_in_cloud(file_id, username, role)
    except FileNotFoundError:
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.rerun()
    except PermissionError as exc:
        st.error(str(exc))
        if st.button("Back to files"):
            st.session_state["view_mode"] = "files"
            st.session_state["cloud_preview_file_id"] = None
            st.rerun()
        st.stop()

    if st.button("Back to files"):
        st.session_state["view_mode"] = "files"
        st.session_state["cloud_preview_file_id"] = None
        st.rerun()

    st.subheader("☁️ View in Cloud (Encrypted Mock S3 Object)")
    st.markdown(f"**File Name:** `{target_file['filename']}`")
    st.markdown(f"**S3 Key:** `{target_file['s3_key']}`")
    st.markdown(f"**Stored Size:** `{target_file['size_bytes']} bytes`")
    st.caption(f"First {len(raw_preview)} encrypted bytes stored in mock S3 (AES-256-GCM ciphertext):")
    st.code(
        f"Hex:\n{raw_preview.hex()}\n\nRaw:\n{repr(raw_preview)}",
        language="text",
        wrap_lines=True,
    )
    st.stop()

# ----------------------------------------------------------------------
# Upload Section & Redeem Expiring Share Code
# ----------------------------------------------------------------------
col_up, col_redeem = st.columns(2)

with col_up:
    with st.container(border=True):
        st.subheader("📤 Upload File (AES-256-GCM)")
        uploaded = st.file_uploader(
            "Choose a file",
            help="Files are encrypted in-memory with AES-256-GCM before being stored in mock S3.",
        )
        if uploaded is not None:
            file_bytes = uploaded.getvalue()
            if st.button("Encrypt & Upload to Mock S3", type="primary"):
                try:
                    upload_file(uploaded.name, file_bytes, owner=username)
                    st.success(f"'{uploaded.name}' encrypted and uploaded to mock S3.")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

with col_redeem:
    with st.container(border=True):
        st.subheader("🎟️ Redeem One-Time Share Code (View Only)")
        with st.form("redeem_code_form"):
            code_input = st.text_input("Enter 10-minute share code")
            redeem_btn = st.form_submit_button("Redeem & View")
        if redeem_btn:
            try:
                fname, ptype, plaintext = redeem_share_code(code_input, username, role)
                st.session_state["redeemed_preview"] = {
                    "filename": fname,
                    "preview_type": ptype,
                    "data": plaintext,
                }
                st.success(f"Viewing '{fname}' (view only, download disabled).")
            except TamperingDetectedError as exc:
                st.error(f"⚠️ {exc}")
            except (ValueError, PermissionError) as exc:
                st.error(str(exc))

        if st.session_state["redeemed_preview"] is not None:
            rp = st.session_state["redeemed_preview"]
            st.caption(f"View-only preview: `{rp['filename']}` (download disabled)")
            if rp["preview_type"] == "image":
                st.image(rp["data"], caption=rp["filename"])
            else:
                st.code(rp["data"].decode("utf-8"), language="text", wrap_lines=True)
            if st.button("Close", key="close_redeemed_preview"):
                st.session_state["redeemed_preview"] = None
                st.rerun()

# ----------------------------------------------------------------------
# File Listing & Actions (Buttons on their own row, full labels, no wrap)
# ----------------------------------------------------------------------
st.subheader("📁 Stored Files" if role == "User" else "📁 All Stored Files (Admin View)")
files = list_files(requester_username=username, requester_role=role)

if not files:
    st.info("No files stored yet.")
else:
    for f in files:
        is_owner = f["owner"] == username
        can_download = is_owner or (role != "Admin" and f.get("access_type") == "shared")
        badge = "Owner" if is_owner else ("Shared with you" if f.get("access_type") == "shared" else "Admin View")

        with st.container(border=True):
            c1, c2, c3 = st.columns([4, 3, 3])
            c1.markdown(f"**{f['filename']}** (`{badge}`)")
            c2.caption(f"Owner: `{f['owner']}` | {f['size_bytes']} bytes")
            c3.caption(f"Uploaded: {f['uploaded_at']}")

            # Action buttons on their own row with full labels and no wrapping
            b1, b2, b3, b4, b5 = st.columns([1.4, 1.2, 1.2, 1.2, 1.2])

            if b1.button("View in cloud", key=f"cloud_{f['id']}"):
                try:
                    view_in_cloud(f["id"], username, role)
                    st.session_state["cloud_preview_file_id"] = f["id"]
                    st.session_state["view_mode"] = "cloud_preview"
                    st.rerun()
                except (PermissionError, FileNotFoundError) as exc:
                    st.error(str(exc))

            if is_owner:
                if b2.button("Decrypt file", key=f"prep_dl_{f['id']}"):
                    try:
                        fname, plaintext = download_file(f["id"], username, role)
                        st.session_state[f"dl_data_{f['id']}"] = (fname, plaintext)
                    except TamperingDetectedError as exc:
                        st.error(f"⚠️ {exc}")
                    except PermissionError as exc:
                        st.error(str(exc))

                if f"dl_data_{f['id']}" in st.session_state:
                    fname, plaintext = st.session_state[f"dl_data_{f['id']}"]
                    b3.download_button(
                        "Download file",
                        data=plaintext,
                        file_name=fname,
                        key=f"save_dl_{f['id']}",
                    )
            elif can_download:
                if b2.button("View decrypted", key=f"view_dec_{f['id']}"):
                    try:
                        fname, plaintext = view_shared_file(f["id"], username, role)
                        st.session_state[f"shared_view_{f['id']}"] = (fname, plaintext)
                    except TamperingDetectedError as exc:
                        st.error(f"⚠️ {exc}")
                    except PermissionError as exc:
                        st.error(str(exc))
            else:
                b2.caption("🔒 Owner only")

            if is_owner:
                if b4.button("Share & codes", key=f"share_btn_{f['id']}"):
                    st.session_state["share_file_id"] = (
                        None if st.session_state["share_file_id"] == f["id"] else f["id"]
                    )

                if b5.button("Delete file", key=f"del_{f['id']}"):
                    try:
                        delete_file(f["id"], username, role)
                        st.session_state.pop(f"dl_data_{f['id']}", None)
                        if st.session_state["share_file_id"] == f["id"]:
                            st.session_state["share_file_id"] = None
                        st.rerun()
                    except PermissionError as exc:
                        st.error(str(exc))

            # Owner-only Sharing & Expiring Share Code Panel
            if is_owner and st.session_state["share_file_id"] == f["id"]:
                st.divider()
                s_col1, s_col2 = st.columns(2)

                with s_col1:
                    st.markdown("**Grant / Revoke User Access**")
                    other_users = list_registered_users(username)
                    if other_users:
                        target = st.selectbox(
                            "Select user", other_users, key=f"share_user_{f['id']}"
                        )
                        if st.button("Grant access", key=f"grant_{f['id']}"):
                            try:
                                share_file(f["id"], target, username, role)
                                st.success(f"Shared with '{target}'.")
                                st.rerun()
                            except Exception as exc:
                                st.error(str(exc))
                    else:
                        st.caption("No other registered Users available.")

                    active_shares = list_file_shares(f["id"], username, role)
                    for sh in active_shares:
                        sc1, sc2 = st.columns([3, 1])
                        sc1.caption(f"Shared with `{sh['shared_with']}` ({sh['created_at']})")
                        if sc2.button("Revoke", key=f"rev_{f['id']}_{sh['shared_with']}"):
                            revoke_share(f["id"], sh["shared_with"], username, role)
                            st.rerun()

                with s_col2:
                    st.markdown("**Expiring Share Code (10 min, 1 use)**")
                    if st.button("Generate share code", key=f"gen_code_{f['id']}"):
                        res = create_share_code(f["id"], username, role)
                        st.session_state[f"new_code_{f['id']}"] = res

                    if f"new_code_{f['id']}" in st.session_state:
                        res = st.session_state[f"new_code_{f['id']}"]
                        st.success("Copy this code now (only its hash is stored):")
                        st.code(res["code"], language="text")

                    render_share_codes_live(f["id"], username, role)

            # Inline view-only decrypted content for shared users (no download button)
            if not is_owner and can_download and f"shared_view_{f['id']}" in st.session_state:
                sv_name, sv_bytes = st.session_state[f"shared_view_{f['id']}"]
                st.divider()
                st.caption(f"Decrypted view-only preview for `{sv_name}` (download disabled):")
                try:
                    st.code(sv_bytes.decode("utf-8"), language="text", wrap_lines=True)
                except UnicodeDecodeError:
                    st.code(
                        f"Binary content ({len(sv_bytes)} bytes) — Hex:\n{sv_bytes[:256].hex()}",
                        language="text",
                        wrap_lines=True,
                    )

# ======================================================================
# 3. Admin Dashboard, Alerts, Tamper Demo & Audit Log Export
# ======================================================================
if role == "Admin":
    st.divider()
    st.subheader("📊 Admin Security Dashboard")

    alerts = get_suspicious_activity_alerts(role, username)
    if alerts:
        for alert in alerts:
            st.error(f"🚨 **Suspicious Activity Alert ({alert['type']}):** {alert['message']}")
    else:
        st.success("✅ No suspicious activity detected in the last 10 minutes.")

    stats = get_admin_dashboard_stats(role, username)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Users", stats["total_users"])
    m2.metric("Total Files", stats["total_files"])
    m3.metric("Failed Logins", stats["failed_logins"])
    m4.metric("Locked Accounts", stats["locked_accounts"])

    ch1, ch2 = st.columns(2)
    with ch1:
        st.markdown("**Uploads Over Time**")
        if stats["uploads_series"]:
            up_df = pd.DataFrame(
                list(stats["uploads_series"].items()), columns=["Time", "Uploads"]
            ).set_index("Time")
            st.bar_chart(up_df)
        else:
            st.caption("No uploads recorded yet.")

    with ch2:
        st.markdown("**Failed Logins by User**")
        if stats["failed_logins_by_user"]:
            fl_df = pd.DataFrame(
                list(stats["failed_logins_by_user"].items()), columns=["User", "Failed Logins"]
            ).set_index("User")
            st.bar_chart(fl_df)
        else:
            st.caption("No failed logins recorded yet.")

    # Tamper Detection Demo (Admin corrupts ciphertext after confirming)
    with st.container(border=True):
        st.subheader("🧪 Tamper Detection Demo")
        st.caption(
            "Corrupt a stored encrypted S3 object to demonstrate AES-256-GCM integrity verification "
            "when the owner attempts to decrypt it. Admin still cannot read file contents."
        )
        if files:
            file_options = {f"{f['filename']} (owner: {f['owner']}, id: {f['id']})": f["id"] for f in files}
            selected_label = st.selectbox("Choose a stored file to corrupt", list(file_options.keys()))
            confirm_corrupt = st.checkbox("I confirm corrupting this encrypted S3 object for the demo")
            if st.button("Corrupt Selected File", disabled=not confirm_corrupt):
                corrupt_file_in_cloud(file_options[selected_label], username, role)
                st.warning("Encrypted S3 object corrupted. Have the owner try decrypting it.")
        else:
            st.caption("Upload a file first to run the tamper detection demo.")

    # Audit Logs & Safe CSV Export
    st.subheader("📜 Security Audit Logs (Admin Only)")
    logs = get_audit_logs(requester_role=role, requester_username=username)
    st.dataframe(logs, width="stretch", hide_index=True)

    csv_bytes = export_audit_logs_csv(role, username)
    st.download_button(
        label="⬇️ Export Audit Logs as CSV",
        data=csv_bytes,
        file_name="audit_logs.csv",
        mime="text/csv",
    )
