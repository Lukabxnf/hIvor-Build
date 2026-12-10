"""Synthetic tests for the locally mounted game asset contract."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from game_install import ORIGINAL, SOURCES, archive_entry, safe_path, sample_digest, snapshot, verify


class GameInputs(unittest.TestCase):
    def make_inputs(self, folder):
        root = Path(folder) / "game"
        root.mkdir()
        original = root / ORIGINAL
        original.write_bytes(b"MZ" + b"synthetic original executable")
        expected = hashlib.sha256(original.read_bytes()).hexdigest()
        (root / "file.rpf").write_bytes(b"9FPR" + b"x" * 70000)
        return root, original, expected

    def test_magic_and_content_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            root, _, expected = self.make_inputs(folder)
            archive = root / "file.rpf"
            ent = archive_entry(root, archive)
            self.assertEqual(ent["magic"], "9FPR")
            self.assertEqual(ent["sample_sha256"], sample_digest(archive))
            doc = snapshot(root, expected)
            self.assertEqual(verify(root, doc), 2)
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
            for name in ("../secret.txt", r"..\secret.txt", "C:/secret.txt", "/secret.txt"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    safe_path(Path(folder), name)

    def test_port_bink_is_not_an_independent_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root, _, expected = self.make_inputs(folder)
            (root / "bink2w64.dll").write_bytes(b"modified port dependency")
            doc = snapshot(root, expected)
            self.assertEqual(SOURCES, (ORIGINAL,))
            self.assertEqual({entry["path"] for entry in doc["files"]}, {ORIGINAL, "file.rpf"})
            (root / "bink2w64.dll").unlink()
            self.assertEqual(verify(root, doc), 2)

    def test_committed_manifest_excludes_modified_bink(self):
        repository = Path(__file__).resolve().parents[1]
        doc = json.loads((repository / "spec/game-install.json").read_text(encoding="utf-8"))
        reference = json.loads((repository / "spec/original-pe.json").read_text(encoding="utf-8"))
        self.assertNotIn("bink2w64.dll", [entry["path"] for entry in doc["files"]])
        self.assertEqual(doc["engine_sha256"], reference["sha256"])
        original = next(entry for entry in doc["files"] if entry["path"] == ORIGINAL)
        self.assertEqual(original["sha256"], reference["sha256"])
        self.assertEqual(doc["archive_counts"], {".rpf": 22, ".ttpf": 57})

    def test_explicit_external_original_is_hashed_without_copying(self):
        with tempfile.TemporaryDirectory() as folder:
            root, original, expected = self.make_inputs(folder)
            external = Path(folder) / "authorized-engine.exe"
            original.rename(external)
            # The explicit selection also takes precedence over a bad local file.
            original.write_bytes(b"MZ" + b"modified port executable")
            doc = snapshot(root, expected, original=external)
            self.assertEqual(doc["files"][0]["path"], ORIGINAL)
            self.assertEqual(verify(root, doc, original=external), 2)
            self.assertTrue(external.is_file())
            self.assertNotEqual(hashlib.sha256(original.read_bytes()).hexdigest(), expected)

    def test_missing_explicit_original_does_not_fall_back(self):
        with tempfile.TemporaryDirectory() as folder:
            root, _, expected = self.make_inputs(folder)
            doc = snapshot(root, expected)
            missing = Path(folder) / "missing.exe"
            with self.assertRaisesRegex(FileNotFoundError, "explicit original"):
                snapshot(root, expected, original=missing)
            with self.assertRaisesRegex(ValueError, "explicit original"):
                verify(root, doc, original=missing)

    def test_default_original_can_be_next_to_game_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root, original, expected = self.make_inputs(folder)
            original.rename(root.parent / ORIGINAL)
            doc = snapshot(root, expected)
            self.assertEqual(verify(root, doc), 2)
            self.assertFalse((root / ORIGINAL).exists())

    def test_modified_original_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root, original, expected = self.make_inputs(folder)
            doc = snapshot(root, expected)
            content = bytearray(original.read_bytes())
            content[-1] ^= 1  # Keep the size and MZ signature unchanged.
            original.write_bytes(content)
            with self.assertRaisesRegex(ValueError, "original engine SHA-256"):
                snapshot(root, expected)
            with self.assertRaisesRegex(ValueError, "original engine SHA-256"):
                verify(root, doc)
            # Editing only the per-file digest cannot override the manifest identity.
            doc["files"][0]["sha256"] = hashlib.sha256(content).hexdigest()
            with self.assertRaisesRegex(ValueError, "expected identity"):
                verify(root, doc)

    def test_original_identity_cannot_be_omitted(self):
        with tempfile.TemporaryDirectory() as folder:
            root, _, expected = self.make_inputs(folder)
            doc = snapshot(root, expected)
            doc["files"] = [entry for entry in doc["files"] if entry["path"] != ORIGINAL]
            with self.assertRaisesRegex(ValueError, "exactly one original"):
                verify(root, doc)

    def test_archive_links_are_rejected_even_when_target_is_inside_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root, _, _ = self.make_inputs(folder)
            try:
                (root / "linked.rpf").symlink_to(root / "file.rpf")
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Creating symbolic links is unavailable: {exc}")
            with self.assertRaises(FileNotFoundError):
                safe_path(root, "linked.rpf")


if __name__ == "__main__":
    unittest.main()
