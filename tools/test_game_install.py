"""Synthetic tests for the locally mounted game asset contract."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from game_install import archive_entry, safe_path, sample_digest, verify


class GameInputs(unittest.TestCase):
    def test_magic_and_content_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / "file.rpf"
            archive.write_bytes(b"9FPR" + b"x" * 70000)
            ent = archive_entry(root, archive)
            self.assertEqual(ent["magic"], "9FPR")
            self.assertEqual(ent["sample_sha256"], sample_digest(archive))
            doc = {"schema": 1, "files": [ent]}
            self.assertEqual(verify(root, doc), 1)
            archive.write_bytes(b"9FPR" + b"y" * 70000)
            with self.assertRaisesRegex(ValueError, "sampled digest"):
                verify(root, doc)

    def test_reject_wrong_archive_magic(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            f = root / "bad.ttpf"
            f.write_bytes(b"XXXX" + b"data")
            with self.assertRaisesRegex(ValueError, "signature"):
                archive_entry(root, f)

    def test_reject_parent_traversal(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                safe_path(Path(folder), "../secret.txt")


if __name__ == "__main__":
    unittest.main()
