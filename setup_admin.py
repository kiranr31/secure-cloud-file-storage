"""
setup_admin.py
--------------
One-time CLI setup script to create the Admin user.
Prompts for the admin password securely without echoing it to the terminal.
"""

import getpass
from auth import create_admin_user


def main() -> None:
    print("=== Secure Cloud File Storage: Admin Setup ===")
    username = input("Enter admin username [default: admin]: ").strip() or "admin"
    password = getpass.getpass("Enter admin password (min 6 chars): ")
    confirm = getpass.getpass("Confirm admin password: ")

    if password != confirm:
        print("Error: Passwords do not match.")
        return
    if len(password) < 6:
        print("Error: Password must be at least 6 characters long.")
        return

    success, message = create_admin_user(username, password)
    print(message if success else f"Error: {message}")


if __name__ == "__main__":
    main()
