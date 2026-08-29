"""Initial accounts.

Two roles, which is the whole point: one account that should reach the admin
area and one that should not. Passwords are printed at startup because this is
a lab; a real deployment would provision them out of band and force a change on
first sign-in.
"""

from auth import hash_password
from db import execute, now, query

ACCOUNTS = [
    {
        "username": "admin",
        "display_name": "R. Okafor (Platform Administrator)",
        "password": "Admin#Lab2024",
        "role": "admin",
    },
    {
        "username": "jdoe",
        "display_name": "J. Doe (Standard User)",
        "password": "Analyst#Lab2024",
        "role": "user",
    },
]


def seed_users() -> int:
    created = 0
    for account in ACCOUNTS:
        exists = query(
            "SELECT id FROM users WHERE username = ?", (account["username"],), one=True
        )
        if exists:
            continue
        execute(
            """INSERT INTO users (username, display_name, password_hash, role, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (
                account["username"],
                account["display_name"],
                hash_password(account["password"]),
                account["role"],
                now(),
            ),
        )
        created += 1
    return created
