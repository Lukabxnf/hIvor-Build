"""Regression tests for package acceptance and adversarial/truncated PE inputs."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

from inspect_pe import inspect_bytes
from verify_package import dependency_names, needed_crt, package_binaries, verify_archive, verify_checksums, write_checksums, verify_http_bridge


def pe_fixture(*, delayed=False, dll_name="kernel32.dll", forwarder=None):
    data = bytearray(0xa00)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<I", data, opt + 16, 0x1700)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<HH", data, opt + 68, 3, 0x160)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<8sIIIIIIHHI", data, opt + 240, b".rdata", 0x800, 0x1000,
                     0x800, 0x200, 0, 0, 0, 0, 0x40000040)

    def write(rva, payload):
        offset = rva - 0x1000 + 0x200
        data[offset:offset + len(payload)] = payload

    if delayed:
        struct.pack_into("<II", data, opt + 112 + 13 * 8, 0x1200, 64)
        write(0x1200, struct.pack("<IIIIIIII", 1, 0x1280, 0, 0x12c0, 0x12c0, 0, 0, 0))
        write(0x1280, dll_name.encode("ascii") + b"\0")
        write(0x12c0, struct.pack("<QQ", 0x12e0, 0))
        write(0x12e0, b"\0\0Function\0")
    else:
        struct.pack_into("<II", data, opt + 112 + 8, 0x1000, 40)
        write(0x1000, struct.pack("<IIIII", 0x10c0, 0, 0, 0x1080, 0x10c0))
        write(0x1080, dll_name.encode("ascii") + b"\0")
        write(0x10c0, struct.pack("<QQ", 0x10e0, 0))
        write(0x10e0, b"\0\0Function\0")
    struct.pack_into("<II", data, opt + 112, 0x1400, 0x200)
    write(0x1400, struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0x1490, 1, 1, 1, 0x1450, 0x1460, 0x1470))
    write(0x1450, struct.pack("<I", 0x1500 if forwarder else 0x1700))
    write(0x1460, struct.pack("<I", 0x1480))
    write(0x1470, struct.pack("<H", 0))
    write(0x1480, b"Exported\0")
    write(0x1490, b"fixture.dll\0")
    if forwarder:
        write(0x1500, forwarder.encode("ascii") + b"\0")
    return data


class PeTests(unittest.TestCase):
    def test_normal_import_and_export(self):
        meta = inspect_bytes(pe_fixture())
        self.assertEqual(meta["imports"], [{"dll": "kernel32.dll", "symbols": [{"name": "Function"}]}])
        self.assertEqual(meta["named_exports"][0], {"name": "Exported", "ordinal": 1, "rva": 0x1700})
        self.assertEqual(meta["delay_imports"], [])

    def test_delay_import_is_not_lost(self):
        meta = inspect_bytes(pe_fixture(delayed=True, dll_name="gta6_runtime.dll"))
        self.assertEqual(meta["imports"], [])
        self.assertIn("gta6_runtime.dll", dependency_names(meta))

    def test_forwarder_is_a_dependency(self):
        meta = inspect_bytes(pe_fixture(forwarder="gta6_runtime.Function"))
        self.assertIn("gta6_runtime.dll", dependency_names(meta))

    def test_lfs_pointer_is_identified(self):
        with self.assertRaisesRegex(ValueError, "Git LFS pointer"):
            inspect_bytes(b"version https://git-lfs.github.com/spec/v1\noid sha256:123\nsize 120181760\n")

    def test_truncated_optional_header_is_rejected(self):
        with self.assertRaises(ValueError):
            inspect_bytes(pe_fixture()[:0x180])

    def test_section_outside_file_is_rejected(self):
        data = pe_fixture()
        struct.pack_into("<I", data, 0x98 + 240 + 16, 0x1000)
        with self.assertRaisesRegex(ValueError, "Section outside file"):
            inspect_bytes(data)

    def test_excess_directory_count_is_rejected(self):
        data = pe_fixture()
        struct.pack_into("<I", data, 0x98 + 108, 17)
        with self.assertRaisesRegex(ValueError, "Data directories"):
            inspect_bytes(data)

    def test_missing_descriptor_terminator_is_rejected(self):
        data = pe_fixture()
        struct.pack_into("<I", data, 0x98 + 112 + 8 + 4, 20)
        with self.assertRaisesRegex(ValueError, "Unterminated import"):
            inspect_bytes(data)

    def test_name_cannot_scan_into_unmapped_bytes(self):
        data = pe_fixture()
        struct.pack_into("<I", data, 0x200 + 12, 0x17ff)
        data[-1] = ord("A")
        with self.assertRaisesRegex(ValueError, "Unterminated PE name"):
            inspect_bytes(data)

    def test_reserved_ordinal_bits_are_rejected(self):
        data = pe_fixture()
        struct.pack_into("<Q", data, 0x2c0, (1 << 63) | (1 << 62) | 1)
        with self.assertRaisesRegex(ValueError, "Reserved bits"):
            inspect_bytes(data)

    def test_ordinal_import_is_preserved(self):
        data = pe_fixture()
        struct.pack_into("<Q", data, 0x2c0, (1 << 63) | 7)
        self.assertEqual(inspect_bytes(data)["imports"][0]["symbols"], [{"ordinal": 7}])

    def test_delay_reserved_attributes_are_rejected(self):
        data = pe_fixture(delayed=True)
        struct.pack_into("<I", data, 0x400, 3)
        with self.assertRaisesRegex(ValueError, "delay-import attributes"):
            inspect_bytes(data)

    def test_invalid_export_ordinal_is_rejected(self):
        data = pe_fixture()
        struct.pack_into("<H", data, 0x670, 2)
        with self.assertRaisesRegex(ValueError, "Export ordinal"):
            inspect_bytes(data)

    def test_invalid_dependency_path_is_rejected(self):
        meta = inspect_bytes(pe_fixture(dll_name="C:\\untrusted.dll"))
        with self.assertRaisesRegex(ValueError, "module basename"):
            dependency_names(meta)


class PackageTests(unittest.TestCase):
    def test_archive_preserves_subdirectories(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            stage = base / "stage"
            (stage / "D3D12").mkdir(parents=True)
            (stage / "root.txt").write_bytes(b"root")
            (stage / "D3D12" / "nested.txt").write_bytes(b"nested")
            archive_path = base / "package.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                for path in stage.rglob("*"):
                    if path.is_file():
                        archive.write(path, path.relative_to(stage))
            verify_archive(archive_path, stage)

    def test_archive_missing_subdirectory_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            stage = base / "stage"
            (stage / "D3D12").mkdir(parents=True)
            (stage / "D3D12" / "nested.txt").write_bytes(b"nested")
            archive_path = base / "package.zip"
            with zipfile.ZipFile(archive_path, "w"):
                pass
            with self.assertRaisesRegex(ValueError, "exactly the staged files"):
                verify_archive(archive_path, stage)

    def test_gdk_http_bridge_requires_exact_entry_free_forwarders(self):
        meta = {"entry_rva": 0, "imports": [], "delay_imports": [],
                "named_exports": [{"name": "HCInitialize", "forwarder": "libHttpClient.HCInitialize"}]}
        verify_http_bridge(meta, {"HCInitialize"})
        for change in [
            {"entry_rva": 1},
            {"imports": [{"dll": "kernel32.dll"}]},
            {"delay_imports": [{"dll": "kernel32.dll"}]},
            {"named_exports": [{"name": "HCInitialize", "rva": 4096}]},
            {"named_exports": [{"name": "HCInitialize", "forwarder": "wrong.HCInitialize"}]},
            {"named_exports": []},
        ]:
            with self.assertRaisesRegex(ValueError, "GDK HTTP bridge"):
                verify_http_bridge(dict(meta, **change), {"HCInitialize"})

    def test_previous_port_delay_import_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "libHttpClient.dll").write_bytes(pe_fixture(delayed=True, dll_name="gta6_runtime.dll"))
            with self.assertRaisesRegex(ValueError, "Previous-port"):
                package_binaries(stage)

    def test_previous_port_forwarder_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "libHttpClient.dll").write_bytes(pe_fixture(forwarder="larp.Forward"))
            with self.assertRaisesRegex(ValueError, "Previous-port"):
                package_binaries(stage)

    def test_crt_dependency_must_be_staged(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "libHttpClient.dll").write_bytes(pe_fixture(dll_name="VCRUNTIME140.dll"))
            self.assertEqual(needed_crt(stage), ["vcruntime140.dll"])
            (stage / "vcruntime140.dll").write_bytes(pe_fixture())
            self.assertEqual(needed_crt(stage), [])

    def test_arm64_binary_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            data = pe_fixture()
            struct.pack_into("<H", data, 0x84, 0xaa64)
            (stage / "libHttpClient.dll").write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Non-x64"):
                package_binaries(stage)

    def test_unknown_binary_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "old_runtime.dll").write_bytes(pe_fixture())
            with self.assertRaisesRegex(ValueError, "Unapproved binary"):
                package_binaries(stage)

    def test_checksums_cover_nested_files_and_detect_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "D3D12").mkdir()
            payload = stage / "D3D12" / "data.txt"
            payload.write_bytes(b"expected")
            write_checksums(stage)
            verify_checksums(stage)
            payload.write_bytes(b"altered")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                verify_checksums(stage)

    def test_checksums_reject_unlisted_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            (stage / "known.txt").write_bytes(b"known")
            write_checksums(stage)
            (stage / "unlisted.txt").write_bytes(b"unlisted")
            with self.assertRaisesRegex(ValueError, "exactly"):
                verify_checksums(stage)

    def test_checksums_reject_parent_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            stage = Path(temporary)
            digest = hashlib.sha256(b"anything").hexdigest()
            (stage / "SHA256SUMS.txt").write_text(f"{digest}  ../outside.txt\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "Invalid checksum path"):
                verify_checksums(stage)


if __name__ == "__main__":
    unittest.main()
