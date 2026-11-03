import secrets
import sqlite3
import bcrypt
from database import get_db

MIN_PASSWORD_LEN = 8
MAX_PASSWORD_BYTES = 72          # bcrypt only uses the first 72 bytes
STARTING_BALANCE_CENTS = 100000  # 1000.00 of test money

# Compared against when the username doesn't exist, so a missing user takes
# about as long to reject as a wrong password (mitigates timing-based user enumeration).
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt())


def _hash_password(password: str) -> str:
    # gensalt() makes a random salt; bcrypt stores it inside the hash string itself
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def register_user(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return False, "Invalid input"
    username = username.strip()
    if not username or not password:
        return False, "Username and password are required"
    if len(password) < MIN_PASSWORD_LEN:
        return False, f"Password must be at least {MIN_PASSWORD_LEN} characters"
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return False, "Password too long"

    try:
        # One `with` block = one DB transaction: user and account are created
        # together, or neither is (any exception triggers a rollback).
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, _hash_password(password)),
            )
            account_no = "".join(secrets.choice("0123456789") for _ in range(10))
            conn.execute(
                "INSERT INTO accounts (user_id, account_no, balance_cents) VALUES (?, ?, ?)",
                (cur.lastrowid, account_no, STARTING_BALANCE_CENTS),
            )
    except sqlite3.IntegrityError:
        return False, "Username unavailable"
    return True, "Registered successfully"


def check_login(username, password, ip):
    """Return the user's id on success, else None. Every attempt is logged."""
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()

        stored = row["password_hash"].encode() if row else _DUMMY_HASH
        try:
            password_ok = bcrypt.checkpw(password.encode(), stored)
        except ValueError:  # e.g. password longer than 72 bytes
            password_ok = False
        ok = bool(row) and password_ok

        # The IDS reads this table in week 3
        conn.execute(
            "INSERT INTO login_attempts (username, ip, success) VALUES (?, ?, ?)",
            (username, ip, int(ok)),
        )
        return row["id"] if ok else None