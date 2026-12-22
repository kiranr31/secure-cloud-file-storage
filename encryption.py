"""
encryption.py
-------------
Handles AES-256-GCM authenticated encryption and decryption.
Generates and stores the 256-bit master key in a `.env` file on first run.
"""

import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ENV_PATH = os.path.join(BASE_DIR, ".env")
KEY_ENV_VAR = "AES_ENCRYPTION_KEY"


def get_or_create_key(env_path: str = DEFAULT_ENV_PATH) -> bytes:
    """
    Load the 256-bit (32-byte) AES key from `.env`.
    If `.env` or the key does not exist yet, generate a new random key and save it.
    """
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.startswith(f"{KEY_ENV_VAR}="):
                    encoded_key = line.split("=", 1)[1].strip().strip('"').strip("'")
                    key = base64.b64decode(encoded_key)
                    if len(key) == 32:
                        return key

    # Generate a cryptographically secure 256-bit key (32 bytes)
    key = AESGCM.generate_key(bit_length=256)
    encoded_key = base64.b64encode(key).decode("utf-8")

    # Append or create .env file
    lines = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = [ln for ln in f.readlines() if not ln.strip().startswith(f"{KEY_ENV_VAR}=")]

    lines.append(f"{KEY_ENV_VAR}={encoded_key}\n")
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    return key


def encrypt_data(plaintext: bytes, key: bytes | None = None, env_path: str = DEFAULT_ENV_PATH) -> bytes:
    """
    Encrypt plaintext bytes using AES-256-GCM.
    Prepends the random 12-byte nonce to the ciphertext+tag so decryption can extract it.
    Format: [12-byte nonce][ciphertext + 16-byte GCM authentication tag]
    """
    if key is None:
        key = get_or_create_key(env_path)
    nonce = os.urandom(12)  # 96-bit nonce recommended for AES-GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ciphertext


def decrypt_data(encrypted_blob: bytes, key: bytes | None = None, env_path: str = DEFAULT_ENV_PATH) -> bytes:
    """
    Decrypt data produced by `encrypt_data` using AES-256-GCM.
    Raises `cryptography.exceptions.InvalidTag` if data was tampered with or key is wrong.
    """
    if len(encrypted_blob) < 13:
        raise ValueError("Encrypted payload is too short to contain a valid nonce and ciphertext.")
    if key is None:
        key = get_or_create_key(env_path)
    nonce = encrypted_blob[:12]
    ciphertext = encrypted_blob[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
