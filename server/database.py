import sqlite3
print('connecting to database...')

print('wellcome to the major project !.. the beginning of the end')

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, totp_secret TEXT,
  role TEXT DEFAULT 'customer', locked_until TEXT);

CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  account_no TEXT UNIQUE NOT NULL, balance REAL NOT NULL DEFAULT 0);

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
"""

def get_db(path = "bank.db"):

    #connect to the database
    conn = sqlite3.connect(path)

    #changing the behavior of rows to get optimised objets rather than tuples

    conn.row_factory = sqlite3.Row 
    return conn

#writing the function to initialise the db
def init_Db():
    with get_db() as conn:

        #execting the schema to create the tables
        conn.executescript(SCHEMA)


if __name__ == "__main__":
    init_Db()
    print("Database initialized successfully.")
