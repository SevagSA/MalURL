import unittest
import sqlite3
import tempfile

from pathlib import Path
from unittest.mock import patch

from canary_store import init_db, save_canary


class TestCanaryStore(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(
            Path(self.temp_dir.name) / "test_canaries.db"
        )

        self.db_patch = patch(
            "canary_store.DB_PATH", self.db_path
        )
        self.db_patch.start()

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(self.db_patch.stop)

        init_db()

    def test_database_initialization(self):
        self.assertTrue(Path(self.db_path).exists())

        with sqlite3.connect(self.db_path) as conn:
            table = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name='canaries'"
            ).fetchone()

        self.assertIsNotNone(table)

    def test_canary_insertion(self):
        save_canary(
            "CANARY_TEST_1",
            "testuser",
            "http://lab.test/login",
            "lab.test"
        )

        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT canary, username, url, domain, "
                "created_at, status FROM canaries"
            ).fetchone()

        self.assertEqual(row[0], "CANARY_TEST_1")
        self.assertEqual(row[1], "testuser")
        self.assertEqual(row[2], "http://lab.test/login")
        self.assertEqual(row[3], "lab.test")
        self.assertTrue(row[4])
        self.assertEqual(row[5], "issued")

    def test_multiple_canaries(self):
        for i in range(3):
            save_canary(
                f"CANARY_TEST_{i}",
                "testuser",
                "http://lab.test/login",
                "lab.test"
            )

        with sqlite3.connect(self.db_path) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM canaries"
            ).fetchone()[0]

        self.assertEqual(count, 3)

    def test_persistent_storage(self):
        save_canary(
            "CANARY_PERSISTENT",
            "testuser",
            "http://lab.test/login",
            "lab.test"
        )

        init_db()

        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT canary FROM canaries"
            ).fetchone()

        self.assertEqual(row[0], "CANARY_PERSISTENT")


if __name__ == "__main__":
    unittest.main()