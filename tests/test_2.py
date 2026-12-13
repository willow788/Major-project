import unittest
from contextlib import closing

from support import IsolatedDatabaseTestCase
import database


class AccountCreationTests(IsolatedDatabaseTestCase):
    def test_account_can_be_created_for_existing_user(self):
        with closing(database.get_db()) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
                    (1, "alice", "test-hash"),
                )
                conn.execute(
                    """
                    INSERT INTO accounts (user_id, account_no, balance_paise)
                    VALUES (?, ?, ?)
                    """,
                    (1, "TEST-VALID-001", 20000),
                )

        with closing(database.get_db()) as conn:
            account = conn.execute(
                "SELECT user_id, account_no, balance_paise FROM accounts "
                "WHERE account_no = ?",
                ("TEST-VALID-001",),
            ).fetchone()

        self.assertIsNotNone(account)
        self.assertEqual(tuple(account), (1, "TEST-VALID-001", 20000))


if __name__ == "__main__":
    unittest.main()
