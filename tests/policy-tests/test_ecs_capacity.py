import json
import tempfile
import unittest
from pathlib import Path

from scripts.verify_ecs_capacity import main, verify_capacity


class ECSCapacityTests(unittest.TestCase):
    def test_positive_capacity_is_allowed(self):
        document = {
            "desiredCount": 1,
            "runningCount": 1,
            "pendingCount": 0,
        }
        self.assertEqual(verify_capacity(document), 1)

    def test_zero_capacity_fails_closed(self):
        document = {
            "desiredCount": 0,
            "runningCount": 0,
            "pendingCount": 0,
        }
        with self.assertRaisesRegex(ValueError, "desiredCount is zero"):
            verify_capacity(document)

    def test_negative_or_missing_capacity_is_rejected(self):
        for document in (
            {"desiredCount": -1, "runningCount": 0, "pendingCount": 0},
            {"desiredCount": 1, "runningCount": None, "pendingCount": 0},
            {},
        ):
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    verify_capacity(document)

    def test_cli_positive_capacity_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capacity.json"
            path.write_text(
                json.dumps({
                    "desiredCount": 1,
                    "runningCount": 1,
                    "pendingCount": 0,
                }),
                encoding="utf-8",
            )
            self.assertEqual(main([str(path)]), 0)

    def test_cli_zero_capacity_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capacity.json"
            path.write_text(
                json.dumps({
                    "desiredCount": 0,
                    "runningCount": 0,
                    "pendingCount": 0,
                }),
                encoding="utf-8",
            )
            self.assertEqual(main([str(path)]), 2)


if __name__ == "__main__":
    unittest.main()
