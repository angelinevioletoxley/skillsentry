import hashlib
import tempfile
import unittest

from pathlib import Path

from src.skillsentry.fingerprint import (
    calculate_sha256,
    get_fingerprint,
)


class TestFingerprint(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.file_path = Path(self.temp_dir.name) / "sample.txt"
        self.file_path.write_text("Hello SkillSentry!", encoding="utf-8")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_sha256_correctness(self):
        expected = hashlib.sha256(
            b"Hello SkillSentry!"
        ).hexdigest()

        self.assertEqual(
            calculate_sha256(self.file_path),
            expected,
        )

    def test_fingerprint_metadata(self):
        result = get_fingerprint(self.file_path)

        self.assertEqual(result["file_name"], "sample.txt")
        self.assertEqual(result["file_size"], 18)
        self.assertEqual(result["algorithm"], "SHA-256")
        self.assertEqual(len(result["hash"]), 64)

    def test_missing_file(self):
        missing = Path(self.temp_dir.name) / "missing.txt"

        with self.assertRaises(FileNotFoundError):
            calculate_sha256(missing)

    def test_directory_rejected(self):
        with self.assertRaises(ValueError):
            calculate_sha256(self.temp_dir.name)


if __name__ == "__main__":
    unittest.main()
