import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
import bcrypt
from database import get_db
import audit

MIN_PASSWORD_LEN = 8
MAX_PASSWORD_BYTES = 72
STARTING_BALANCE_CENTS = 100000

LOCK_THRESHOLD = 5      # failed passwords...
FAILURE_WINDOW = 300    # ...within this many seconds...
LOCK_SECONDS = 900      # ...locks the account for 15 minutes

_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt())


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _seconds_until(iso_ts):
    dt = datetime.fromisoformat(iso_ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int((dt - datetime.now(timezone.utc)).total_seconds())


def _recent_failures(conn, username):
    """Failed password attempts in the window, counted only since the last successful one."""
    return conn.execute(
        "SELECT COUNT(*) FROM login_attempts "
        "WHERE username = ? AND kind = 'password' AND success = 0 "
        "AND timestamp >= datetime('now', ?) "
        "AND id > COALESCE((SELECT MAX(id) FROM login_attempts "
        "                   WHERE username = ? AND kind = 'password' AND success = 1), 0)",
        (username, f"-{FAILURE_WINDOW} seconds", username),
    ).fetchone()[0]


def register_user(username, password, ip=None):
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
            audit.log_event("user_registered", user_id=cur.lastrowid,
                            username=username, ip=ip, conn=conn)
    except sqlite3.IntegrityError:
        audit.log_event("register_failed", username=username, ip=ip, details="username taken")
        return False, "Username unavailable"
    return True, "Registered successfully"


def check_login(username, password, ip):
    """
    Returns one of:
      {"status": "ok", "id": ..., "mfa_enabled": bool}
      {"status": "locked", "retry_after": seconds}
      {"status": "bad"}
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return {"status": "bad"}

    with get_db() as conn:
        row = conn.execute(
            "SELECT id, password_hash, mfa_enabled, locked_until FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        # Locked accounts are rejected before any password check. The attempt is still
        # recorded (kind='locked') so the IDS can see an attacker who keeps hammering.
        if row and row["locked_until"]:
            remaining = _seconds_until(row["locked_until"])
            if remaining > 0:
                conn.execute(
                    "INSERT INTO login_attempts (username, ip, success, kind) "
                    "VALUES (?, ?, 0, 'locked')", (username, ip))
                audit.log_event("login_blocked_locked", row["id"], username, ip, conn=conn)
                return {"status": "locked", "retry_after": remaining}

        stored = row["password_hash"].encode() if row else _DUMMY_HASH
        try:
            password_ok = bcrypt.checkpw(password.encode(), stored)
        except ValueError:
            password_ok = False
        ok = bool(row) and password_ok

        conn.execute(
            "INSERT INTO login_attempts (username, ip, success, kind) "
            "VALUES (?, ?, ?, 'password')", (username, ip, int(ok)))

        if ok:
            conn.execute("UPDATE users SET locked_until = NULL WHERE id = ?", (row["id"],))
            audit.log_event("login_password_ok", row["id"], username, ip, conn=conn)
            return {"status": "ok", "id": row["id"], "mfa_enabled": bool(row["mfa_enabled"])}

        audit.log_event("login_failed", row["id"] if row else None, username, ip, conn=conn)
        if row and _recent_failures(conn, username) >= LOCK_THRESHOLD:
            until = (datetime.now(timezone.utc)
                     + timedelta(seconds=LOCK_SECONDS)).isoformat(timespec="seconds")
            conn.execute("UPDATE users SET locked_until = ? WHERE id = ?", (until, row["id"]))
            audit.log_event("account_locked", row["id"], username, ip,
                            details=f"locked {LOCK_SECONDS}s", conn=conn)
        return {"status": "bad"}


def record_attempt(username, ip, ok, kind):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO login_attempts (username, ip, success, kind) VALUES (?, ?, ?, ?)",
            (username, ip, int(ok), kind),
        )


def too_many_failures(username, kind, limit=5, window_seconds=300):
    with get_db() as conn:
        n = conn.execute(
            "SELECT COUNT(*) FROM login_attempts "
            "WHERE username = ? AND kind = ? AND success = 0 "
            "AND timestamp >= datetime('now', ?)",
            (username, kind, f"-{window_seconds} seconds"),
        ).fetchone()[0]
    return n >= limit