import unittest
from contextlib import closing

from support import IsolatedDatabaseTestCase
import database
from server import transactions


class TransactionTests(IsolatedDatabaseTestCase):
    def create_accounts(self, sender_balance=10000):
        with closing(database.get_db()) as conn:
            with conn:
                conn.executemany(
                    "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
                    [(1, "alice", "test-hash"), (2, "bob", "test-hash")],
                )
                conn.executemany(
                    """
                    INSERT INTO accounts (id, user_id, account_no, balance_paise)
                    VALUES (?, ?, ?, ?)
                    """,
                    [
                        (1, 1, "ACC-001", sender_balance),
                        (2, 2, "ACC-002", 0),
                    ],
                )

    def test_parse_amount_accepts_two_decimal_places(self):
        self.assertEqual(transactions.parse_amount("12.34"), 1234)
        self.assertEqual(transactions.parse_amount("0.01"), 1)

    def test_parse_amount_rejects_invalid_values(self):
        invalid_amounts = (None, True, "", "0", "-1.00", "1.234", "NaN", "100000.01")
        for amount in invalid_amounts:
            with self.subTest(amount=amount):
                self.assertIsNone(transactions.parse_amount(amount))

    def test_transfer_updates_both_balances_and_history(self):
        self.create_accounts()

        result = transactions.transfer(1, "ACC-002", "12.34")

        self.assertEqual(result, (True, "Transfer completed", 8766))
        with closing(database.get_db()) as conn:
            balances = conn.execute(
                "SELECT account_no, balance_paise FROM accounts ORDER BY id"
            ).fetchall()
        self.assertEqual(
            [tuple(row) for row in balances],
            [("ACC-001", 8766), ("ACC-002", 1234)],
        )
        sent = transactions.get_history(1)[0]
        received = transactions.get_history(2)[0]
        self.assertEqual((sent["direction"], sent["amount"]), ("sent", "12.34"))
        self.assertEqual(
            (received["direction"], received["amount"]), ("received", "12.34")
        )

    def test_insufficient_funds_preserves_balances_and_records_failure(self):
        self.create_accounts(sender_balance=500)

        result = transactions.transfer(1, "ACC-002", "5.01")

        self.assertEqual(result, (False, "Insufficient funds", None))
        with closing(database.get_db()) as conn:
            balances = conn.execute(
                "SELECT balance_paise FROM accounts ORDER BY id"
            ).fetchall()
            transaction = conn.execute(
                "SELECT amount, status FROM transactions"
            ).fetchone()
        self.assertEqual([row["balance_paise"] for row in balances], [500, 0])
        self.assertEqual(tuple(transaction), (501, "failed"))


if __name__ == "__main__":
    unittest.main()
