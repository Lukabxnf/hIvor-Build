"""Verify the actual installed title inputs without copying game files.

This is a source-port input contract, not a title re-distribution tool.
Every archive is checked by path, size, magic, and SHA-256 of first/last
64 KiB; the executable and Bink DLL use full SHA-256. No game bytes enter Git.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath

SCHEMA = 1
SAMPLE = 65536
MAGIC = {".rpf": b"9FPR", ".ttpf": b"RDS5"}
SOURCES = ("game_scarlett_master.exe", "bink2w64.dll")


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
    if not name or rel.is_absolute() or len(rel.parts) < 1 or ".." in rel.parts:
        raise ValueError("Invalid relative input: " + name)
    p = root.joinpath(*rel.parts)
    if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(root.resolve()):
        raise FileNotFoundError("Missing or invalid input: " + name)
    return p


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


def snapshot(root, original_sha):
    files = []
    for name in SOURCES:
        p = safe_path(root, name)
        with p.open("rb") as f:
            actual = hexdigest(f)
        if name == "game_scarlett_master.exe" and actual != original_sha:
            raise ValueError("Unexpected original engine SHA-256")
        with p.open("rb") as f:
            mz = f.read(2)
        if name.endswith(".exe") and mz != b"MZ":
            raise ValueError("Original executable has no PE signature")
        files.append({"path": name, "size": p.stat().st_size,
                      "sha256": actual})
    for p in sorted(root.rglob("*")):
        if p.suffix.lower() in MAGIC and p.is_file():
            files.append(archive_entry(root, p))
    counts = {ext: sum(x["path"].lower().endswith(ext) for x in files)
              for ext in MAGIC}
    if not any(counts.values()):
        raise ValueError("No title archives found")
    return {"schema": SCHEMA, "description": "Local original install input contract, no copyrighted file bytes",
            "engine_sha256": original_sha, "archive_counts": counts,
            "archive_bytes": sum(x["size"] for x in files if "magic" in x),
            "files": files}


def verify(root, manifest):
    if manifest["schema"] != SCHEMA:
        raise ValueError("Unsupported manifest schema")
    errors = []
    for entry in manifest["files"]:
        name = entry["path"]
        try:
            p = safe_path(root, name)
            if p.stat().st_size != entry["size"]:
                raise ValueError("file size differs")
            if "magic" in entry:
                with p.open("rb") as f:
                    if f.read(4) != entry["magic"].encode("ascii"):
                        raise ValueError("archive signature differs")
                if sample_digest(p) != entry["sample_sha256"]:
                    raise ValueError("archive sampled digest differs")
            else:
                with p.open("rb") as f:
                    if hexdigest(f) != entry["sha256"]:
                        raise ValueError("binary SHA-256 differs")
        except (OSError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    if errors:
        raise ValueError("Game input contract failures:\n" + "\n".join(errors))
    return len(manifest["files"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("snapshot", "verify"))
    parser.add_argument("game_dir", type=Path)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parents[1] / "spec/game-install.json")
    args = parser.parse_args()
    game_dir = args.game_dir.resolve(strict=True)
    if args.operation == "snapshot":
        spec = json.loads((Path(__file__).resolve().parents[1] / "spec/original-pe.json").read_text(encoding="utf-8"))
        result = snapshot(game_dir, spec["sha256"])
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        args.manifest.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("Recorded", len(result["files"]), "real game input paths, archive bytes", result["archive_bytes"])
    else:
        result = json.loads(args.manifest.read_text(encoding="utf-8"))
        count = verify(game_dir, result)
        print("Verified", count, "local title inputs; no game content copied")


if __name__ == "__main__":
    main()
