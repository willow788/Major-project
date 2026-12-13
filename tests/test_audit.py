import sqlite3
import unittest
from contextlib import closing

from support import IsolatedDatabaseTestCase
import database
from server import audit


class AuditTests(IsolatedDatabaseTestCase):
    def test_log_event_truncates_user_controlled_fields(self):
        audit.log_event(
            "login_success",
            user_id=1,
            username="u" * 70,
            ip="127.0.0.1",
            details="d" * 250,
        )

        with closing(database.get_db()) as conn:
            row = conn.execute(
                "SELECT event, username, ip, details FROM audit_log"
            ).fetchone()

        self.assertEqual(row["event"], "login_success")
        self.assertEqual(len(row["username"]), 64)
        self.assertEqual(row["ip"], "127.0.0.1")
        self.assertEqual(len(row["details"]), 200)

    def test_audit_log_rejects_updates_and_deletes(self):
        audit.log_event("login_success", user_id=1)

        with closing(database.get_db()) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE audit_log SET event = 'changed' WHERE id = 1")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM audit_log WHERE id = 1")
            count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()
