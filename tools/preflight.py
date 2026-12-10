"""Read-only native-host dependency and local-file preflight.
Run on Windows with Python 3. Does not load game DLLs or execute the game.
"""
import argparse
import ctypes
import json
import os
import struct
from pathlib import Path

from inspect_pe import inspect
from verify_package import dependency_names, is_previous_port


# Candidate desktop APIs are investigation leads, not ABI replacements.
CANDIDATES = {
    "d3d12_xs.dll": ["d3d12.dll", "dxgi.dll"],
    "xmem.dll": ["kernelbase.dll"],
    "gameinput.dll": ["GameInput.dll"],
    "xg_xs.dll": [],
    "xboxbvhbuilder.dll": ["d3d12.dll"],
    "xcrdapi.dll": ["dstorage.dll"],
    "chad.dll": ["xaudio2_9.dll"],
    "xapu.dll": ["xaudio2_9.dll"],
    "acphal.dll": [],
    "amd_fidelityfx_loader_xbox.dll": [],
    "libhttpclient.gdk.dll": ["libHttpClient.dll", "libHttpClient.Windows.dll"],
    "bink2scarlett.dll": ["bink2w64.dll"],
}


def probe_system_imports(imports):
    if os.name != "nt":
        raise RuntimeError("System probe requires Windows")
    k = ctypes.WinDLL("kernel32.dll", winmode=0x800, use_last_error=True)
    load = k.LoadLibraryExW
    load.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]
    load.restype = ctypes.c_void_p
    proc = k.GetProcAddress
    proc.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    proc.restype = ctypes.c_void_p
    free = k.FreeLibrary
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_int
    rows = []
    for m in imports:
        name = m["dll"]
        if not name or any(char in name for char in "/\\:"):
            raise ValueError(f"Import DLL is not a module basename: {name}")
        # Never resolve from the game directory or from the current directory.
        ctypes.set_last_error(0)
        h = load(name, None, 0x800)
        load_error = ctypes.get_last_error() if not h else 0
        missing = []
        if h:
            try:
                for symbol in m["symbols"]:
                    if "ordinal" in symbol:
                        ptr = ctypes.c_void_p(symbol["ordinal"])
                        ok = proc(h, ptr)
                    else:
                        buf = ctypes.create_string_buffer(symbol["name"].encode("ascii"))
                        ok = proc(h, ctypes.cast(buf, ctypes.c_void_p))
                    if not ok:
                        missing.append(symbol)
            finally:
                free(h)
        rows.append({
            "dll": name,
            "required_symbols": len(m["symbols"]),
            "system_load": bool(h),
            "system_load_win32_error": load_error,
            "resolved_symbols": len(m["symbols"]) - len(missing) if h else 0,
            "unresolved_symbols_if_loaded": missing,
            "desktop_api_candidates": CANDIDATES.get(name.lower(), []),
            "abi_verified": False,
        })
    return rows


def probe_local_candidates(imports, root):
    """Compare static named exports and flag previous-port dependencies. Never execute an installed game DLL."""
    candidates = {}
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file() or p.suffix.lower() != ".dll":
            continue
        rel = p.relative_to(root)
        if ".git" not in rel.parts and p.name.lower() != "gta6_runtime.dll":
            candidates.setdefault(p.name.lower(), []).append(p)
    rows = []
    for module in imports:
        required = {s["name"] for s in module["symbols"] if "name" in s}
        for name in CANDIDATES.get(module["dll"].lower(), []):
            for p in candidates.get(name.lower(), []):
                try:
                    m = inspect(p)
                    dependencies = dependency_names(m)
                except (OSError, ValueError, struct.error) as error:
                    rows.append({"imported_dll": module["dll"],
                                 "candidate": p.relative_to(root).as_posix(),
                                 "error": str(error), "abi_verified": False})
                    continue
                exported = {s["name"] for s in m["named_exports"]}
                legacy_dependencies = [{"dll": name} for name in sorted(dependencies)
                                       if is_previous_port(name)]
                rows.append({
                    "imported_dll": module["dll"],
                    "candidate": p.relative_to(root).as_posix(),
                    "candidate_sha256": m["sha256"],
                    "candidate_machine": m["machine"],
                    "previous_port_dependencies": legacy_dependencies,
                    "excluded_from_independent_runtime": bool(legacy_dependencies) or m["machine"] != "0x8664",
                    "required_named_symbols": len(required),
                    "matched_named_symbols": sorted(required & exported),
                    "missing_named_symbols": sorted(required - exported),
                    "ordinal_symbols_not_checked": [
                        s["ordinal"] for s in module["symbols"] if "ordinal" in s],
                    "abi_verified": False,
                    "provenance_verified": False,
                })
    return rows


def inventory(root, excluded_candidates=()):
    rows = []
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file() or ".git" in p.relative_to(root).parts:
            continue
        rel = p.relative_to(root)
        # No payloads. Do not import generated shaders or the old port.
        if p.suffix.lower() in (".rpf", ".ttpf"):
            kind = "local-game-data"
        elif (is_previous_port(p.name) or rel.parts[0].lower() == "shader-replace"
              or p.suffix.lower() in (".views", ".interface")):
            kind = "previous-port-excluded"
        elif p.name.lower() in ("controls.ini", "options.ini"):
            kind = "previous-port-config-review"
        elif p.suffix.lower() == ".dll":
            kind = ("previous-port-excluded" if rel.as_posix() in excluded_candidates
                    else "local-library-candidate")
        elif p.name.lower() == "game_scarlett_master.exe":
            kind = "local-original-reference"
        elif p.name.lower() == "gta-vi-native.exe":
            kind = "local-project-build"
        else:
            continue
        row = {"path": rel.as_posix(), "bytes": p.stat().st_size, "kind": kind}
        if kind == "local-game-data":
            with p.open("rb") as handle:
                signature = handle.read(4)
            expected = {".rpf": b"9FPR", ".ttpf": b"RDS5"}[p.suffix.lower()]
            row["header_signature"] = signature.hex()
            row["observed_header_matches"] = signature == expected
        rows.append(row)
    return sorted(rows, key=lambda r: r["path"].lower())


def inventory_binaries(root, rows):
    """Record architecture, file integrity and static dependency names without executing files."""
    result = []
    for row in rows:
        p = root / row["path"]
        if p.suffix.lower() not in (".dll", ".exe"):
            continue
        try:
            meta = inspect(p)
            imports = sorted(dependency_names(meta))
        except (OSError, ValueError, struct.error) as error:
            result.append({"path": row["path"], "kind": row["kind"], "error": str(error)})
            continue
        result.append({
            "path": row["path"],
            "kind": row["kind"],
            "sha256": meta["sha256"],
            "machine": meta["machine"],
            "module_count": len(imports),
            "named_export_count": len(meta["named_exports"]),
            "direct_previous_port_imports": [
                name for name in imports
                if is_previous_port(name)
            ],
            "abi_verified": False,
            "provenance_verified": False,
        })
    return result


def run(exe, game):
    m = inspect(exe)
    if m["machine"] != "0x8664":
        raise ValueError("Expected x64 PE")
    imports = m["imports"] + m.get("delay_imports", [])
    local_candidates = probe_local_candidates(imports, game)
    excluded_candidates = {
        row["candidate"] for row in local_candidates
        if row.get("excluded_from_independent_runtime")
    }
    installation = inventory(game, excluded_candidates)
    binaries = inventory_binaries(game, installation)
    return {
        "schema": 2,
        "original_sha256": m["sha256"],
        "original_file_bytes": m["file_bytes"],
        "system": probe_system_imports(imports),
        "local_candidate_exports": local_candidates,
        "local_installation": installation,
        "local_binary_inventory": binaries,
        "limitations": [
            "System export resolution is not proof of matching ABI, layouts, semantics, or initialization requirements.",
            "Candidate desktop libraries are not substitutes by name or confirmed compatible implementations.",
            "Candidates importing the previous port runtime are excluded from independent integration. A clean import list alone does not prove provenance or ABI compatibility.",
            "Local inventory contains paths, sizes, observed four-byte signatures and static PE metadata only. No resource payloads or executable contents are included. A header match does not validate the resource format or contents.",
            "Previous-port binaries and replacement shaders are not inputs to the new implementation.",
            "Dynamic imports and runtime interfaces still require legitimate documentation and tests."
        ],
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original", required=True, type=Path)
    p.add_argument("--game-dir", required=True, type=Path)
    p.add_argument("--compact", action="store_true")
    args = p.parse_args()
    print(json.dumps(run(args.original, args.game_dir), ensure_ascii=True,
                     indent=None if args.compact else 2,
                     separators=(",", ":") if args.compact else None))
