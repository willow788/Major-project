import sqlite3
import unittest
from contextlib import closing

from support import IsolatedDatabaseTestCase
import database


class AccountForeignKeyTests(IsolatedDatabaseTestCase):
    def test_account_with_missing_user_is_rejected(self):
        with closing(database.get_db()) as conn:
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO accounts (user_id, account_no, balance_paise)
                    VALUES (?, ?, ?)
                    """,
                    (999999, "TEST-INVALID-001", 10000),
                )


if __name__ == "__main__":
    unittest.main()
