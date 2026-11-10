import sqlite3
from contextlib import closing
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "bank.db"

print('connecting to database...')

print('wellcome to the major project !.. the beginning of the end')

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, totp_secret TEXT,
  role TEXT DEFAULT 'customer', locked_until TEXT);

CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  account_no TEXT UNIQUE NOT NULL, balance_paise INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY, from_acc INTEGER, to_acc INTEGER,
  amount REAL NOT NULL, timestamp TEXT DEFAULT CURRENT_TIMESTAMP, status TEXT);

CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY, username TEXT, ip TEXT,
  success INTEGER, timestamp TEXT DEFAULT CURRENT_TIMESTAMP);

CREATE TABLE IF NOT EXISTS security_alerts (
  id INTEGER PRIMARY KEY, type TEXT, severity TEXT, source_ip TEXT,
  details TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP);
  
CREATE TABLE IF NOT EXISTS blocked_ips (
  ip TEXT PRIMARY KEY, reason TEXT, blocked_at TEXT DEFAULT CURRENT_TIMESTAMP);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY,
  timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  event TEXT NOT NULL,
  user_id INTEGER, username TEXT, ip TEXT, details TEXT
);

-- Append-only: block edits and deletes at the database level
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

-- Indexes the IDS will need: "events from this IP / user in the last N seconds"
CREATE INDEX IF NOT EXISTS idx_attempts_ip_time ON login_attempts(ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_attempts_user_time ON login_attempts(username, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_event_time ON audit_log(event, timestamp);
"""

def get_db():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)

    #connect to the database
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")

    account_columns = {
      row[1] for row in conn.execute("PRAGMA table_info(accounts)")
    }
    if account_columns and "balance_paise" not in account_columns:
      conn.execute(
        "ALTER TABLE accounts ADD COLUMN balance_paise "
        "INTEGER NOT NULL DEFAULT 0"
      )

    #changing the behavior of rows to get optimised objets rather than tuples

    conn.row_factory = sqlite3.Row 
    return conn

def _add_column_if_missing(conn, table, column, ddl):
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db():
    with get_db() as conn:
        conn.executescript(SCHEMA)
        _add_column_if_missing(conn, "users", "mfa_enabled", "INTEGER NOT NULL DEFAULT 0")
        _add_column_if_missing(conn, "users", "totp_last_step", "INTEGER NOT NULL DEFAULT 0")
        _add_column_if_missing(conn, "login_attempts", "kind", "TEXT NOT NULL DEFAULT 'password'")
        



if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")
