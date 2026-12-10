"""Restore locked public Rust sources and verified official desktop SDKs."""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import io
import json
import shutil
import tomllib
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "build-deps/manifest.json").read_text(encoding="utf-8"))
TARGET = ROOT / "target"


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_vendor(path, lock):
    for package in lock["package"]:
        if not package.get("source", "").startswith("registry+"):
            continue
        crate = path / (package["name"] + "-" + package["version"])
        data = json.loads((crate / ".cargo-checksum.json").read_text(encoding="utf-8"))
        if data["package"] != package["checksum"]:
            raise RuntimeError("Package checksum mismatch: " + crate.name)
        for name, digest in data["files"].items():
            file = crate / name
            if not file.is_file() or file.is_symlink() or sha(file) != digest:
                raise RuntimeError("Source checksum mismatch: " + str(file))


def restore_vendor():
    meta = MANIFEST["vendor"]
    archive = ROOT / "build-deps" / meta["file"]
    if not archive.is_file() or sha(archive) != meta["sha256"]:
        raise RuntimeError("Missing or invalid dependency archive. Run git lfs pull.")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    dest = TARGET / "vendor"
    if not dest.exists():
        temporary = TARGET / "vendor.restore"
        if temporary.exists():
            raise RuntimeError("Previous dependency restore is incomplete: " + str(temporary))
        temporary.mkdir(parents=True)
        try:
            with zipfile.ZipFile(archive) as z:
                seen = set()
                for entry in z.infolist():
                    name = entry.filename
                    parts = PurePosixPath(name).parts
                    if (not parts or name.startswith("/") or "\\" in name or ":" in name
                            or ".." in parts or name.casefold() in seen
                            or (entry.external_attr >> 16) & 0o170000 == 0o120000):
                        raise RuntimeError("Unsafe archive member: " + name)
                    seen.add(name.casefold())
                    file = temporary.joinpath(*parts)
                    if entry.is_dir():
                        file.mkdir(parents=True, exist_ok=True)
                    else:
                        file.parent.mkdir(parents=True, exist_ok=True)
                        with z.open(entry) as src, file.open("xb") as out:
                            shutil.copyfileobj(src, out)
            check_vendor(temporary, lock)
            temporary.rename(dest)
        except BaseException:
            shutil.rmtree(temporary)
            raise
    else:
        check_vendor(dest, lock)
    print("Verified Rust sources:", meta["packages"], flush=True)


def prepare_sdks():
    out = TARGET / "official-sdk"
    for package in MANIFEST["sdk_packages"]:
        name, version = package["id"].lower(), package["version"]
        licenses = out / "licenses" / name
        if all((out / dst).is_file() and sha(out / dst) == digest
               for _, dst, digest in package["files"]) and all(
                   (licenses / f).is_file() for f in package["licenses"]):
            print("Verified cached SDK:", name, version, flush=True)
            continue
        url = f"https://api.nuget.org/v3-flatcontainer/{name}/{version}/{name}.{version}.nupkg"
        request = urllib.request.Request(url, headers={"User-Agent": "hIvor-Build/1.0"})
        with urllib.request.urlopen(request, timeout=120) as response:
            blob = response.read()
        if hashlib.sha256(blob).hexdigest() != package["sha256"]:
            raise RuntimeError("Official SDK package hash mismatch: " + name)
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            validated = []
            for member, dst, digest in package["files"]:
                data = z.read(member)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise RuntimeError("SDK file hash mismatch: " + member)
                validated.append((out / dst, data))
            for member in package["licenses"]:
                validated.append((licenses / member, z.read(member)))
            for file, data in validated:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(data)
        print("Verified official SDK:", name, version, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor-only", action="store_true",
                        help="Restore locked Rust sources; build-windows.ps1 resolves its linked SDKs separately")
    args = parser.parse_args()
    TARGET.mkdir(exist_ok=True)
    restore_vendor()
    if not args.vendor_only:
        prepare_sdks()
