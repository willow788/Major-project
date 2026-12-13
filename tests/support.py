import gc
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) in sys.path:
    sys.path.remove(str(ROOT))
sys.path.insert(0, str(ROOT))

from server import database as server_database


class IsolatedDatabaseTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.cleanup_temp_dir)

        db_path_patch = patch.object(
            server_database, "DB_PATH", Path(self.temp_dir.name) / "test_bank.db"
        )
        db_path_patch.start()
        self.addCleanup(db_path_patch.stop)

    def cleanup_temp_dir(self):
        # SQLite connections may be finalized lazily after their transaction context exits.
        gc.collect()
        self.temp_dir.cleanup()
