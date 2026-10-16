from contextlib import closing
from database import get_db

with closing(get_db()) as conn:
    print("Foreign keys:", conn.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0])

    try:
        with conn:
            conn.execute("""
                INSERT INTO accounts
                    (user_id, account_no, balance_paise)
                VALUES (?, ?, ?)
            """, (999999, "TEST-001", 10000))

    except Exception as exc:
        print("Invalid account rejected:", exc)