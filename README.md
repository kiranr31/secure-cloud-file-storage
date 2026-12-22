# Secure Cloud File Storage

An offline encrypted cloud file storage web app built with **Python**, **Streamlit**, **boto3**, **moto (mock S3)**, **cryptography (AES-256-GCM)**, **bcrypt**, **SQLite**, and **pytest**.

## Features

- **Authentication & Role-Based Access Control (`auth.py`)**:
  - `bcrypt` password hashing; public registration creates `User` accounts only.
  - `Admin` account created via `setup_admin.py`.
  - Account locked for **5 minutes** after **5 failed login attempts**.
  - **5-minute idle session timeout** with a live `mm:ss` countdown in the sidebar (auto-logs out at `00:00`; only user actions reset the timer).
- **Client-Side AES-256-GCM Encryption (`encryption.py`)**:
  - Files are encrypted in memory before being stored in mock S3 (`server.maxUploadSize = 2000` in `.streamlit/config.toml`).
  - 256-bit key is generated on first run and stored in `.env` (listed in `.gitignore`).
- **Mock Cloud Storage & Access Control (`storage.py`)**:
  - `moto` `mock_aws` starts once per process; stale SQLite file records are cleared on restart.
  - **View in cloud**: opens a separate page view showing the file name, S3 key, stored size, and raw/hex encrypted bytes.
  - **Secure sharing**: owners can grant/revoke view-only decrypted access to registered `User`s (shared users have no download button and cannot download, delete, or reshare).
  - **Expiring one-time share codes**: owners generate a random code valid for **10 minutes** and **1 use** (only its SHA-256 hash is stored) with a live countdown that shows `Expired` at `00:00`. Redeeming a code shows a view-only preview (text or image) with a **Close** button and no download button; unsupported file types show a message without using up the code. Only the file owner can download files.
  - **Tamper detection demo**: Admin can corrupt an encrypted S3 object (without ever reading plaintext); when the owner decrypts it, AES-GCM tag verification fails, displays **"Tampering detected"**, and logs `TAMPER_DETECTED`.
  - **Admin privacy rule**: Admins can view file metadata and audit logs, but **cannot** download or read any user's file contents.
- **Admin Security Dashboard & Audit Logs (`audit_log.py`)**:
  - Summary metrics (users, files, failed logins, locked accounts) and charts of uploads and failed logins.
  - **Suspicious activity alerts**: flags `>= 3` failed logins or `>= 5` downloads by one user within 10 minutes.
  - **Admin-only CSV export** of audit logs sanitized against spreadsheet formula injection.

## Setup & Run Steps

1. Navigate to the project folder and install dependencies:
   ```bash
   cd secure_cloud_storage
   pip install -r requirements.txt
   ```

2. Create the Admin account (prompts for password):
   ```bash
   python setup_admin.py
   ```

3. Run all unit tests:
   ```bash
   pytest -v
   ```

4. Start the Streamlit app:
   ```bash
   streamlit run app.py
   ```

## Viva / Demo Steps

1. **Encryption & View in Cloud**: Register as `alice`, upload a text file, and click **View in cloud** to show the unreadable AES-256-GCM ciphertext in mock S3.
2. **Secure Sharing & Expiring Code**: Share a text/image file with `bob` or generate a 10-minute one-time share code. Log in as `bob` to view it inline (no download button), verify `bob` cannot download, delete, or reshare it, and cannot reuse the one-time code.
3. **Admin Privacy & Tamper Demo**: Log in as `admin`, show that Admin cannot download `alice`'s file, corrupt it in the **Tamper Detection Demo**, then log back in as `alice` and click **Decrypt file** to trigger **"Tampering detected"**.
4. **Lockout, Alerts & CSV Export**: Trigger failed logins to demonstrate the 5-minute lockout and Admin suspicious activity alerts, then export the audit logs as a formula-safe CSV.
