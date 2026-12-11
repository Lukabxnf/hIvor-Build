"""Validate source checkout and the distributable without executing game code.

The optional HTTP smoke test calls the official desktop libHttpClient API against
an ephemeral loopback server. It never loads the original game or another port.
"""
import argparse
import ctypes
import gzip
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import zipfile

from inspect_pe import inspect

OFFICIAL_DLL_HASHES = {
    "D3D12/D3D12Core.dll": "70a6d47d335b4a15180544c01a35b84474522a369dc582d85fe057313a3aeaa0",
    "dstorage.dll": "7f8d110fff4aaba15ba50135daf0584faa098942dc24f5853abfc66bd617e19d",
    "dstoragecore.dll": "7a5d3c9b5dee9ac9ac10af6761f5bb46b498f57c45b87bfa50aaf95210490cd8",
    "amd_fidelityfx_loader_dx12.dll": "e2191d3c0828be45eb8affd4e3ec0378f2293adc345b772a7170edcf3b021ecb",
    "amd_fidelityfx_upscaler_dx12.dll": "aad4fccccb29084a655f9a4f9f613bd22c8c03fb4a0f8840148cc6543b4ccace",
}
CRT_NAME = re.compile(r"^(?:vcruntime140(?:_\d+)?|msvcp140(?:_\d+|_atomic_wait|_codecvt_ids)?|concrt140)\.dll$", re.I)
PROJECT_BINARIES = {"hivorbuild.exe", "libHttpClient.dll", "libHttpClient.GDK.dll", *OFFICIAL_DLL_HASHES}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dependency_names(meta):
    names = {row["dll"].lower() for row in meta["imports"] + meta.get("delay_imports", [])}
    for export in meta["named_exports"]:
        if "forwarder" in export:
            module, separator, symbol = export["forwarder"].rpartition(".")
            if not separator or not module or not symbol:
                raise ValueError("Invalid PE export forwarder")
            names.add(module.lower() if module.lower().endswith(".dll") else module.lower() + ".dll")
    for name in names:
        if Path(name).name != name or any(char in name for char in "/\\:"):
            raise ValueError(f"Dependency is not a module basename: {name}")
    return names


def is_previous_port(name):
    name = name.lower()
    return name in {"gta6_runtime.dll", "gta6_native.exe", "larp.dll"} or name.startswith("larp_")


def verify_sources(root):
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8").split("\0")
    tracked = [name for name in tracked if name]
    if not tracked:
        raise ValueError("No tracked source files found")
    missing = [name for name in tracked if not (root / name).is_file()]
    if missing:
        raise ValueError("Incomplete checkout: " + ", ".join(missing[:20]))
    for required in ("AGENTS.md", "Cargo.lock", "Cargo.toml", "build.rs", "build-windows.ps1",
                     "src/lib.rs", "native/sdk_bridge.cpp", "native/ffx_bridge.cpp", "spec/original-pe.json",
                     "spec/windows-preflight.json", "tools/inspect_pe.py",
                     "reference/sdk/DirectXTex/DirectXTex/DirectXTex.h",
                     "reference/sdk/DirectXMath/Inc/DirectXMath.h",
                     "reference/sdk/D3D12MemoryAllocator/src/D3D12MemAlloc.cpp",
                     "reference/sdk/libHttpClient/include/httpClient/httpClient.h",
                     "reference/sdk/DirectStorage/include/dstorage.h",
                     "reference/sdk/FidelityFX/api/include/ffx_api.h",
                     "reference/sdk/FidelityFX/upscalers/include/ffx_upscale.h",
                     "reference/sdk/DirectX-Headers/include/directx/d3d12.h"):
        path = root / required
        if not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Missing required source file: {required}")
        if path.read_bytes()[:100].startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError(f"Required source is only a Git LFS pointer: {required}")
    reference = root / "inputs/game_scarlett_master.exe"
    if reference.is_file():
        with reference.open("rb") as handle:
            if handle.read(100).startswith(b"version https://git-lfs.github.com/spec/v1"):
                print("Original executable: Git LFS pointer; excluded from component tests and distribution.")
    print(f"Source checkout complete: {len(tracked)} tracked files, SDKs, spec, tools and Cargo.lock present.")


def package_binaries(stage):
    result = {}
    for path in stage.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Unexpected symlink in package: {path}")
        if path.is_file() and path.suffix.lower() in (".dll", ".exe"):
            relative = path.relative_to(stage).as_posix()
            if relative not in PROJECT_BINARIES and not (path.parent == stage and CRT_NAME.fullmatch(path.name)):
                raise ValueError(f"Unapproved binary in package: {relative}")
            meta = inspect(path)
            if meta["machine"] != "0x8664":
                raise ValueError(f"Non-x64 binary: {relative}")
            if bool(meta["characteristics"] & 0x2000) != (path.suffix.lower() == ".dll"):
                raise ValueError(f"PE DLL/executable type mismatch: {relative}")
            forbidden = sorted(name for name in dependency_names(meta) if is_previous_port(name))
            if forbidden:
                raise ValueError(f"Previous-port dependency in {relative}: {', '.join(forbidden)}")
            key = path.name.lower()
            if key in result:
                raise ValueError(f"Ambiguous packaged DLL basename: {path.name}")
            result[key] = (path, meta)
    return result


def needed_crt(stage):
    binaries = package_binaries(stage)
    return sorted({name for _, meta in binaries.values() for name in dependency_names(meta)
                   if CRT_NAME.fullmatch(name) and name not in binaries})


def write_checksums(stage):
    manifest = stage / "SHA256SUMS.txt"
    paths = sorted(path for path in stage.rglob("*") if path.is_file() and path != manifest)
    if any(path.is_symlink() for path in paths):
        raise ValueError("Package checksums cannot follow symlinks")
    manifest.write_text("".join(f"{sha256(path)}  {path.relative_to(stage).as_posix()}\n" for path in paths),
                        encoding="ascii")


def verify_checksums(stage):
    seen = set()
    for line in (stage / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            raise ValueError("Malformed package checksum line")
        expected, name = match.groups()
        path = stage / name
        if "\\" in name or Path(name).is_absolute() or ".." in Path(name).parts or name in seen:
            raise ValueError(f"Invalid checksum path: {name}")
        if not path.is_file() or path.is_symlink() or sha256(path) != expected:
            raise ValueError(f"Package checksum mismatch: {name}")
        seen.add(name)
    actual = {path.relative_to(stage).as_posix() for path in stage.rglob("*")
              if path.is_file() and path != stage / "SHA256SUMS.txt"}
    if seen != actual:
        raise ValueError("Package checksum manifest does not cover exactly the packaged files")


def verify_archive(archive_path, stage):
    expected = {path.relative_to(stage).as_posix(): sha256(path)
                for path in stage.rglob("*") if path.is_file()}
    with zipfile.ZipFile(archive_path) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)) or set(names) != set(expected):
            raise ValueError("ZIP must contain exactly the staged files, including D3D12 and licenses")
        for entry in entries:
            digest = hashlib.sha256()
            with archive.open(entry) as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest() != expected[entry.filename]:
                raise ValueError(f"ZIP payload mismatch: {entry.filename}")
    print(f"ZIP verified: {len(expected)} files, preserved subdirectories and matching file contents.")


def verify_package(stage, root):
    required = PROJECT_BINARIES | {"LICENSE", "README.md", "THIRD_PARTY_NOTICES.txt", "SHA256SUMS.txt"}
    for relative in required:
        if not (stage / relative).is_file():
            raise ValueError(f"Missing packaged file: {relative}")
    for relative, expected in OFFICIAL_DLL_HASHES.items():
        if sha256(stage / relative) != expected:
            raise ValueError(f"Official DLL hash mismatch: {relative}")
    for family in ("DirectX-Headers", "DirectXTex", "DirectXMath", "D3D12MemoryAllocator",
                   "DirectStorage", "Agility", "libHttpClient", "FidelityFX", "zlib", "Rust"):
        folder = stage / "licenses" / family
        if not folder.is_dir() or not any(p.is_file() and p.stat().st_size for p in folder.rglob("*")):
            raise ValueError(f"Missing license texts for {family}")
    for path in stage.rglob("*"):
        if path.is_file() and path.suffix.lower() in (".rpf", ".ttpf", ".dxil", ".pdb", ".obj", ".lib"):
            raise ValueError(f"Unexpected asset or build intermediate in package: {path.name}")
    binaries = package_binaries(stage)
    system = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32"
    for path, meta in binaries.values():
        for name in dependency_names(meta):
            if name in binaries:
                continue
            if CRT_NAME.fullmatch(name):
                raise ValueError(f"Unpackaged Visual C++ runtime dependency: {name}")
            if name.startswith(("api-ms-win-", "ext-ms-win-")):
                continue
            if os.name != "nt" or not (system / name).is_file():
                raise ValueError(f"Dependency absent from package and Windows System32: {path.name} -> {name}")
    http_exports = {row["name"] for row in binaries["libhttpclient.dll"][1]["named_exports"] if row["rva"]}
    original = json.loads((root / "spec/original-pe.json").read_text(encoding="utf-8-sig"))
    required_http = {symbol["name"] for module in original["imports"]
                     if module["dll"].lower() == "libhttpclient.gdk.dll"
                     for symbol in module["symbols"] if "name" in symbol}
    if not required_http or not required_http <= http_exports:
        raise ValueError("Missing required HTTP exports: " + ", ".join(sorted(required_http - http_exports)))
    verify_http_bridge(binaries["libhttpclient.gdk.dll"][1], required_http)
    def_path = root / "reference/sdk/libHttpClient/Build/libHttpClient.Win32/libHttpClient.Win32.def"
    official_exports = {line.strip().split()[0] for line in def_path.read_text(encoding="utf-8-sig").splitlines()
                        if line.strip() and line.strip() != "EXPORTS" and not line.lstrip().startswith(";")}
    if not official_exports <= http_exports:
        raise ValueError("Missing official desktop exports: " + ", ".join(sorted(official_exports - http_exports)))
    ffx_exports = {"ffxCreateContext", "ffxDestroyContext", "ffxConfigure", "ffxQuery", "ffxDispatch"}
    for name in ("amd_fidelityfx_loader_dx12.dll", "amd_fidelityfx_upscaler_dx12.dll"):
        actual = {row["name"] for row in binaries[name][1]["named_exports"] if row["rva"]}
        if not ffx_exports <= actual:
            raise ValueError(f"Missing FidelityFX desktop exports in {name}: " + ", ".join(sorted(ffx_exports - actual)))
    if not (stage / "licenses/FidelityFX/3rdpartynotice.md").is_file():
        raise ValueError("Missing official FidelityFX third-party notices")
    verify_checksums(stage)
    print(f"Package verified: {len(binaries)} x64 PE files; official DLL hashes; {len(required_http)} required HTTP names; FidelityFX loader/upscaler exports; licenses; static/delay/forwarded dependencies; checksums.")
    print("Symbol coverage and component tests do not verify the original console ABI or gameplay.")


def verify_http_bridge(meta, required_names):
    expected = {name: "libHttpClient." + name for name in required_names}
    actual = {row["name"]: row.get("forwarder") for row in meta["named_exports"]}
    if actual != expected or meta["imports"] or meta.get("delay_imports") or meta["entry_rva"]:
        raise ValueError("GDK HTTP bridge must be an entry-free PE forwarding exactly the public imports")


def http_smoke(dll_path):
    """Exercise the real provider through the independently built GDK-name module."""
    if os.name != "nt" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise RuntimeError("HTTP integration test requires Windows x64 Python")
    dll = ctypes.WinDLL(str(dll_path.resolve()), winmode=0x100 | 0x800)
    bridge_path = dll_path.resolve().with_name("libHttpClient.GDK.dll")
    bridge = ctypes.WinDLL(str(bridge_path), winmode=0x100 | 0x800)
    meta = inspect(bridge_path)
    names = {row["name"] for row in meta["named_exports"]}
    verify_http_bridge(meta, names)
    for name in names:
        target = ctypes.cast(getattr(dll, name), ctypes.c_void_p).value
        forwarded = ctypes.cast(getattr(bridge, name), ctypes.c_void_p).value
        if not target or target != forwarded:
            raise ValueError(f"GDK HTTP export {name} does not resolve to its actual provider")
    pointer = ctypes.c_void_p
    hr_type = ctypes.c_int32

    class XAsyncBlock(ctypes.Structure):
        _fields_ = [("queue", pointer), ("context", pointer), ("callback", pointer),
                    ("internal", ctypes.c_ubyte * (4 * ctypes.sizeof(pointer)))]

    if ctypes.sizeof(XAsyncBlock) != 56 or ctypes.alignment(XAsyncBlock) != 8:
        raise RuntimeError("XAsyncBlock does not match the official x64 layout")

    def bind(name, arguments, result=hr_type):
        function = getattr(bridge if name in names else dll, name)
        function.argtypes, function.restype = arguments, result
        return function

    initialize = bind("HCInitialize", [pointer])
    cleanup = bind("HCCleanupAsync", [ctypes.POINTER(XAsyncBlock)])
    create = bind("HCHttpCallCreate", [ctypes.POINTER(pointer)])
    close = bind("HCHttpCallCloseHandle", [pointer])
    set_url = bind("HCHttpCallRequestSetUrl", [pointer, ctypes.c_char_p, ctypes.c_char_p])
    set_body = bind("HCHttpCallRequestSetRequestBodyString", [pointer, ctypes.c_char_p])
    set_timeout = bind("HCHttpCallRequestSetTimeout", [pointer, ctypes.c_uint32])
    set_retry = bind("HCHttpCallRequestSetRetryAllowed", [pointer, ctypes.c_bool])
    enable_gzip = bind("HCHttpCallRequestEnableGzipCompression", [pointer, ctypes.c_uint32])
    expect_gzip = bind("HCHttpCallResponseSetGzipCompressed", [pointer, ctypes.c_bool])
    perform = bind("HCHttpCallPerformAsync", [pointer, ctypes.POINTER(XAsyncBlock)])
    status = bind("XAsyncGetStatus", [ctypes.POINTER(XAsyncBlock), ctypes.c_bool])
    cancel = bind("XAsyncCancel", [ctypes.POINTER(XAsyncBlock)], None)
    response = bind("HCHttpCallResponseGetResponseString", [pointer, ctypes.POINTER(ctypes.c_char_p)])
    response_status = bind("HCHttpCallResponseGetStatusCode", [pointer, ctypes.POINTER(ctypes.c_uint32)])
    network_error = bind("HCHttpCallResponseGetNetworkErrorCode", [pointer, ctypes.POINTER(hr_type), ctypes.POINTER(ctypes.c_uint32)])

    def check(result, operation):
        if result < 0:
            raise RuntimeError(f"{operation} failed: 0x{result & 0xffffffff:08X}")

    def wait(block):
        deadline = time.monotonic() + 15
        while True:
            result = status(ctypes.byref(block), False)
            if result != -2147483638:  # E_PENDING, 0x8000000A
                check(result, "XAsyncGetStatus")
                return
            if time.monotonic() >= deadline:
                cancel(ctypes.byref(block))
                # Keep the block alive until cancellation completes. The supervising
                # process imposes a second deadline if the provider cannot unwind.
                check(status(ctypes.byref(block), True), "cancelled HTTP operation")
                raise TimeoutError("HTTP operation exceeded its deadline")
            time.sleep(0.01)

    expected = b"native-winhttp-xasync-gzip-round-trip"
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.headers.get("Content-Encoding", "").lower() == "gzip":
                payload = gzip.decompress(payload)
                received.append("gzip")
            else:
                received.append("plain")
            compressed = gzip.compress(payload)
            self.send_response(200 if payload == expected else 400)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)

        def log_message(self, *_):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        check(initialize(None), "HCInitialize")
        try:
            for compressed_request in (False, True):
                handle, block = pointer(), XAsyncBlock()
                check(create(ctypes.byref(handle)), "HCHttpCallCreate")
                try:
                    url = f"http://127.0.0.1:{server.server_port}/round-trip".encode("ascii")
                    check(set_url(handle, b"POST", url), "HCHttpCallRequestSetUrl")
                    check(set_body(handle, expected), "HCHttpCallRequestSetRequestBodyString")
                    check(set_timeout(handle, 5), "HCHttpCallRequestSetTimeout")
                    check(set_retry(handle, False), "HCHttpCallRequestSetRetryAllowed")
                    check(expect_gzip(handle, True), "HCHttpCallResponseSetGzipCompressed")
                    if compressed_request:
                        check(enable_gzip(handle, 6), "HCHttpCallRequestEnableGzipCompression")
                    check(perform(handle, ctypes.byref(block)), "HCHttpCallPerformAsync")
                    wait(block)
                    net, platform = hr_type(), ctypes.c_uint32()
                    check(network_error(handle, ctypes.byref(net), ctypes.byref(platform)), "get network status")
                    check(net.value, f"WinHTTP network status ({platform.value})")
                    code, body = ctypes.c_uint32(), ctypes.c_char_p()
                    check(response_status(handle, ctypes.byref(code)), "get HTTP status")
                    check(response(handle, ctypes.byref(body)), "get HTTP response")
                    if code.value != 200 or body.value != expected:
                        raise RuntimeError(f"HTTP round-trip mismatch: status={code.value}, body={body.value!r}")
                finally:
                    check(close(handle), "HCHttpCallCloseHandle")
            if received != ["plain", "gzip"]:
                raise RuntimeError(f"Request compression was not exercised: {received!r}")
        finally:
            block = XAsyncBlock()
            check(cleanup(ctypes.byref(block)), "HCCleanupAsync")
            wait(block)
            server.shutdown()
            thread.join(timeout=5)
    print("GDK-name HTTP bridge and actual MIT provider passed: WinHTTP, XAsync completion, request/response gzip, handle release and async cleanup.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--source-only", action="store_true")
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--needed-crt", action="store_true")
    parser.add_argument("--write-checksums", action="store_true")
    parser.add_argument("--live-http", action="store_true")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--http-worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.http_worker:
        http_smoke(args.http_worker)
        return
    if args.source_only:
        verify_sources(args.source_root.resolve())
        return
    if not args.stage:
        parser.error("--stage or --source-only is required")
    stage = args.stage.resolve()
    if args.needed_crt:
        print(json.dumps(needed_crt(stage)))
        return
    if args.write_checksums:
        write_checksums(stage)
        return
    if args.archive:
        verify_archive(args.archive, stage)
        return
    verify_package(stage, args.source_root.resolve())
    if args.live_http:
        subprocess.run([sys.executable, str(Path(__file__).resolve()), "--http-worker",
                        str(stage / "libHttpClient.dll")], check=True, timeout=45)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Validation failed: {error}", file=sys.stderr)
        sys.exit(1)
