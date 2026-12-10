"""Verify the actual installed title inputs without copying game files.

This is a source-port input contract, not a title re-distribution tool.
Every archive is checked by path, size, magic, and SHA-256 of first/last
64 KiB. The original executable uses full SHA-256 and can reside outside the
archive directory. Modified port DLLs are not inputs. No game bytes enter Git.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath

SCHEMA = 1
SAMPLE = 65536
MAGIC = {".rpf": b"9FPR", ".ttpf": b"RDS5"}
ORIGINAL = "game_scarlett_master.exe"
SOURCES = (ORIGINAL,)
DESCRIPTION = ("Original executable identity and observed local archive fingerprints; "
               "excludes port DLLs; no game file bytes")


def hexdigest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(chunk)
    return h.hexdigest()


def sample_digest(p):
    size = p.stat().st_size
    with p.open("rb") as f:
        h = hashlib.sha256()
        h.update(f.read(min(size, SAMPLE)))
        if size > SAMPLE:
            f.seek(max(0, size - SAMPLE))
            h.update(f.read(SAMPLE))
    return h.hexdigest()


def safe_path(root, name):
    rel = PurePosixPath(name)
    if (not name or rel.is_absolute() or len(rel.parts) < 1 or ".." in rel.parts
            or "\\" in name or ":" in name):
        raise ValueError("Invalid relative input: " + name)
    p = root.joinpath(*rel.parts)
    parts = [root.joinpath(*rel.parts[:i]) for i in range(1, len(rel.parts) + 1)]
    if (not p.is_file() or any(is_link(part) for part in parts)
            or not p.resolve().is_relative_to(root.resolve())):
        raise FileNotFoundError("Missing or invalid input: " + name)
    return p


def is_link(path):
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def original_path(root, original=None):
    """An explicit selection is authoritative, including a missing/invalid path."""
    if original is not None:
        p = Path(original)
        if not p.is_file() or is_link(p):
            raise FileNotFoundError("Missing or invalid explicit original: " + str(p))
        return p
    for directory in (root, root.parent):
        candidate = directory / ORIGINAL
        # Do not hide an invalid or modified local candidate by choosing another.
        if candidate.exists() or is_link(candidate):
            return safe_path(directory, ORIGINAL)
    raise FileNotFoundError("Original executable not found in game directory or parent; use --original")


def expected_sha256(value):
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in value)):
        raise ValueError("Missing or invalid expected original SHA-256")
    return value.lower()


def original_entry(root, original_sha, original=None):
    expected = expected_sha256(original_sha)
    p = original_path(root, original)
    with p.open("rb") as f:
        if f.read(2) != b"MZ":
            raise ValueError("Original executable has no PE signature")
        f.seek(0)
        actual = hexdigest(f)
    if actual != expected:
        raise ValueError("Unexpected original engine SHA-256")
    # This logical name is portable. An external absolute path is never written
    # into the input manifest or made relative via a parent traversal.
    return {"path": ORIGINAL, "size": p.stat().st_size, "sha256": actual}


def archive_entry(root, p):
    p = safe_path(root, p.relative_to(root).as_posix())
    suffix = p.suffix.lower()
    with p.open("rb") as f:
        magic = f.read(4)
    if magic != MAGIC[suffix]:
        raise ValueError(f"Invalid {suffix} archive signature: {p.name}")
    return {"path": p.relative_to(root).as_posix(),
            "size": p.stat().st_size, "magic": magic.decode("ascii"),
            "sample_sha256": sample_digest(p)}


def snapshot(root, original_sha, original=None):
    original_sha = expected_sha256(original_sha)
    files = [original_entry(root, original_sha, original)]
    for p in sorted(root.rglob("*")):
        if p.suffix.lower() in MAGIC and p.is_file():
            files.append(archive_entry(root, p))
    counts = {ext: sum(x["path"].lower().endswith(ext) for x in files)
              for ext in MAGIC}
    if not any(counts.values()):
        raise ValueError("No title archives found")
    return {"schema": SCHEMA, "description": DESCRIPTION,
            "engine_sha256": original_sha, "archive_counts": counts,
            "archive_bytes": sum(x["size"] for x in files if "magic" in x),
            "files": files}


def verify(root, manifest, original=None):
    if manifest["schema"] != SCHEMA:
        raise ValueError("Unsupported manifest schema")
    expected = expected_sha256(manifest.get("engine_sha256"))
    originals = [entry for entry in manifest["files"] if entry["path"] == ORIGINAL]
    if len(originals) != 1 or "magic" in originals[0]:
        raise ValueError("Manifest must contain exactly one original executable identity")
    if expected_sha256(originals[0].get("sha256")) != expected:
        raise ValueError("Manifest original engine SHA-256 differs from expected identity")
    errors = []
    for entry in manifest["files"]:
        name = entry["path"]
        try:
            if name == ORIGINAL:
                actual = original_entry(root, expected, original)
                if actual["size"] != entry["size"]:
                    raise ValueError("file size differs")
                continue
            suffix = PurePosixPath(name).suffix.lower()
            if suffix not in MAGIC or "magic" not in entry:
                raise ValueError("unsupported input in independent manifest; regenerate the manifest")
            if entry["magic"].encode("ascii") != MAGIC[suffix]:
                raise ValueError("archive signature in manifest differs from expected format")
            p = safe_path(root, name)
            if p.stat().st_size != entry["size"]:
                raise ValueError("file size differs")
            with p.open("rb") as f:
                if f.read(4) != entry["magic"].encode("ascii"):
                    raise ValueError("archive signature differs")
            if sample_digest(p) != entry["sample_sha256"]:
                raise ValueError("archive sampled digest differs")
        except (OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    if errors:
        raise ValueError("Game input contract failures:\n" + "\n".join(errors))
    return len(manifest["files"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("snapshot", "verify"))
    parser.add_argument("game_dir", type=Path)
    parser.add_argument("--original", type=Path,
                        help="Exact original executable path; without it, try the game directory then its parent")
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parents[1] / "spec/game-install.json")
    args = parser.parse_args()
    game_dir = args.game_dir.resolve(strict=True)
    spec = json.loads((Path(__file__).resolve().parents[1] / "spec/original-pe.json").read_text(encoding="utf-8"))
    original_sha = expected_sha256(spec["sha256"])
    if args.operation == "snapshot":
        result = snapshot(game_dir, original_sha, args.original)
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("Recorded", len(result["files"]), "real game input paths, archive bytes", result["archive_bytes"])
    else:
        result = json.loads(args.manifest.read_text(encoding="utf-8"))
        if expected_sha256(result.get("engine_sha256")) != original_sha:
            raise ValueError("Manifest original SHA-256 differs from spec/original-pe.json")
        count = verify(game_dir, result, args.original)
        print("Verified", count, "local title inputs; no game content copied")


if __name__ == "__main__":
    main()
