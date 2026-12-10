"""Run one Windows x64 self-test and print native crash details without dump files.

Uses the public DEBUG_EVENT, CONTEXT (x64), STACKFRAME64 and KDHELP64 layouts:
https://learn.microsoft.com/windows/win32/api/minwinbase/ns-minwinbase-debug_event
https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-context
https://learn.microsoft.com/windows/win32/api/dbghelp/ns-dbghelp-stackframe64
https://learn.microsoft.com/windows/win32/api/dbghelp/ns-dbghelp-kdhelp64
"""

import ctypes as C
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time

U16, U32, U64, PTR = C.c_uint16, C.c_uint32, C.c_uint64, C.c_void_p
BOOL = C.c_int32


class EXCEPTION_RECORD(C.Structure):
    _fields_ = [("code", U32), ("flags", U32), ("record", PTR), ("address", PTR),
                ("count", U32), ("parameters", U64 * 15)]


class EXCEPTION_DEBUG_INFO(C.Structure):
    _fields_ = [("record", EXCEPTION_RECORD), ("first_chance", U32)]


class CREATE_PROCESS_DEBUG_INFO(C.Structure):
    _fields_ = [("file", PTR), ("process", PTR), ("thread", PTR), ("base", PTR),
                ("debug_offset", U32), ("debug_size", U32), ("tls", PTR),
                ("start", PTR), ("image_name", PTR), ("unicode", U16)]


class LOAD_DLL_DEBUG_INFO(C.Structure):
    _fields_ = [("file", PTR), ("base", PTR), ("debug_offset", U32),
                ("debug_size", U32), ("image_name", PTR), ("unicode", U16)]


class DEBUG_DATA(C.Union):
    _fields_ = [("exception", EXCEPTION_DEBUG_INFO), ("create", CREATE_PROCESS_DEBUG_INFO),
                ("load", LOAD_DLL_DEBUG_INFO), ("unload_base", PTR), ("exit_code", U32)]


class DEBUG_EVENT(C.Structure):
    _fields_ = [("code", U32), ("pid", U32), ("tid", U32), ("data", DEBUG_DATA)]


class STARTUPINFO(C.Structure):
    _fields_ = [("cb", U32), ("reserved", C.c_wchar_p), ("desktop", C.c_wchar_p),
                ("title", C.c_wchar_p)] + [(name, U32) for name in
                ("x", "y", "width", "height", "x_chars", "y_chars", "fill", "flags")] + [
                ("show", U16), ("reserved_size", U16), ("reserved_data", PTR),
                ("stdin", PTR), ("stdout", PTR), ("stderr", PTR)]


class PROCESS_INFORMATION(C.Structure):
    _fields_ = [("process", PTR), ("thread", PTR), ("pid", U32), ("tid", U32)]


class M128A(C.Structure):
    _fields_ = [("low", U64), ("high", C.c_int64)]


class CONTEXT64(C.Structure):
    # The floating-state union occupies 512 bytes in the Windows x64 ABI.
    # A separately aligned allocation below supplies CONTEXT's required alignment.
    _fields_ = [(f"home{i}", U64) for i in range(1, 7)] + [
        ("flags", U32), ("mxcsr", U32)] + [(name, U16) for name in
        ("cs", "ds", "es", "fs", "gs", "ss")] + [("eflags", U32)] + [
        (name, U64) for name in ("dr0", "dr1", "dr2", "dr3", "dr6", "dr7",
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9",
        "r10", "r11", "r12", "r13", "r14", "r15", "rip")] + [
        ("float_state", C.c_ubyte * 512), ("vectors", M128A * 26),
        ("vector_control", U64), ("debug_control", U64), ("branch_to", U64),
        ("branch_from", U64), ("exception_to", U64), ("exception_from", U64)]


class ADDRESS64(C.Structure):
    _fields_ = [("offset", U64), ("segment", U16), ("mode", U32)]


class KDHELP64(C.Structure):
    _fields_ = [("thread", U64)] + [(name, U32) for name in
        ("callback_stack", "callback_bstore", "next_callback", "frame_pointer")] + [
        (name, U64) for name in ("call_user_mode", "user_callback_dispatcher", "system_start",
        "user_exception_dispatcher", "stack_base", "stack_limit")] + [
        ("build_version", U32), ("retpoline_table_size", U32), ("retpoline_table", U64),
        ("retpoline_offset", U32), ("retpoline_size", U32), ("reserved", U64 * 2)]


class STACKFRAME64(C.Structure):
    _fields_ = [(name, ADDRESS64) for name in ("pc", "ret", "frame", "stack", "bstore")] + [
        ("function", PTR), ("params", U64 * 4), ("far", BOOL), ("virtual", BOOL),
        ("reserved", U64 * 3), ("kdhelp", KDHELP64)]


def validate_layouts():
    expected = {EXCEPTION_RECORD: 152, EXCEPTION_DEBUG_INFO: 160, DEBUG_EVENT: 176,
                CREATE_PROCESS_DEBUG_INFO: 72, LOAD_DLL_DEBUG_INFO: 40, STARTUPINFO: 104,
                PROCESS_INFORMATION: 24, CONTEXT64: 1232, ADDRESS64: 16,
                KDHELP64: 112, STACKFRAME64: 264}
    for kind, size in expected.items():
        if C.sizeof(kind) != size:
            raise RuntimeError(f"Unsupported ABI: {kind.__name__} has size {C.sizeof(kind)}, expected {size}")
    if (CONTEXT64.flags.offset, CONTEXT64.rsp.offset, CONTEXT64.rip.offset) != (48, 152, 248):
        raise RuntimeError("Unsupported Windows x64 CONTEXT offsets")


def log(message):
    print(f"[native-debugger] {message}", file=sys.stderr, flush=True)


def bind(dll, name, result, args):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, args
    return function


def probe_rng():
    """Inspect Windows RNG exports in this fresh process, without loading the SDK."""
    if sys.platform != "win32" or C.sizeof(PTR) != 8:
        raise RuntimeError("The RNG loader probe requires Windows x64 and 64-bit Python")
    from inspect_pe import inspect

    log(f"Windows version: {sys.getwindowsversion()}; Python {sys.version.split()[0]}")
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            values = {}
            for name in ("ProductName", "CurrentBuildNumber", "UBR", "DisplayVersion"):
                try:
                    values[name] = winreg.QueryValueEx(key, name)[0]
                except OSError:
                    pass
            log("Windows servicing: " + json.dumps(values, sort_keys=True))
    except OSError as error:
        log(f"Windows servicing metadata unavailable: {error}")

    kernel = C.WinDLL("kernel32", use_last_error=True)
    system_dir = bind(kernel, "GetSystemDirectoryW", U32, [C.c_wchar_p, U32])
    load_module = bind(kernel, "LoadLibraryExW", PTR, [C.c_wchar_p, PTR, U32])
    get_proc = bind(kernel, "GetProcAddress", PTR, [PTR, C.c_char_p])
    module_path = bind(kernel, "GetModuleFileNameW", U32, [PTR, C.c_wchar_p, U32])
    module_at = bind(kernel, "GetModuleHandleExW", BOOL, [U32, PTR, C.POINTER(PTR)])
    free_module = bind(kernel, "FreeLibrary", BOOL, [PTR])
    directory = C.create_unicode_buffer(32768)
    length = system_dir(directory, len(directory))
    if not 0 < length < len(directory):
        raise RuntimeError(f"GetSystemDirectoryW failed: {C.get_last_error()}")
    directory = Path(directory.value)
    version = C.WinDLL(str(directory / "version.dll"), use_last_error=True, winmode=0x800)
    version_size = bind(version, "GetFileVersionInfoSizeW", U32, [C.c_wchar_p, C.POINTER(U32)])
    version_data = bind(version, "GetFileVersionInfoW", BOOL, [C.c_wchar_p, U32, U32, PTR])
    version_value = bind(version, "VerQueryValueW", BOOL, [PTR, C.c_wchar_p, C.POINTER(PTR), C.POINTER(U32)])

    def file_version(path):
        unused = U32()
        size = version_size(str(path), C.byref(unused))
        if not size:
            return f"unavailable ({C.get_last_error()})"
        data = C.create_string_buffer(size)
        if not version_data(str(path), 0, size, data):
            return f"unavailable ({C.get_last_error()})"
        fixed, count = PTR(), U32()
        if not version_value(data, "\\", C.byref(fixed), C.byref(count)) or count.value < 52:
            return "VS_FIXEDFILEINFO unavailable"
        signature, _, high, low = struct.unpack_from("<IIII", C.string_at(fixed, 16))
        if signature != 0xFEEF04BD:
            return "invalid VS_FIXEDFILEINFO signature"
        return ".".join(str(value) for value in (high >> 16, high & 0xFFFF, low >> 16, low & 0xFFFF))

    for name in ("advapi32.dll", "cryptbase.dll", "bcryptprimitives.dll"):
        path = directory / name
        try:
            metadata = inspect(path)
            exports = [row for row in metadata["named_exports"]
                       if row["name"] in ("SystemFunction036", "ProcessPrng")]
            log(f"PE {path}: version={file_version(path)} machine={metadata['machine']} "
                f"sha256={metadata['sha256']} RNG_exports={json.dumps(exports, sort_keys=True)}")
        except (OSError, ValueError) as error:
            log(f"PE/version inspection failed for {path}: {error}")

    def loaded_path(module):
        path = C.create_unicode_buffer(32768)
        size = module_path(module, path, len(path))
        return path.value if 0 < size < len(path) else f"unavailable ({C.get_last_error()})"

    results = []
    for name, symbol in (("advapi32.dll", "SystemFunction036"),
                         ("api-ms-win-security-systemfunctions-l1-1-0", "SystemFunction036"),
                         ("cryptbase.dll", "SystemFunction036"),
                         ("bcryptprimitives.dll", "ProcessPrng")):
        C.set_last_error(0)
        module = load_module(name, None, 0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
        row = {"module": name, "symbol": symbol, "load_error": 0 if module else C.get_last_error(),
               "resolved": False, "generated": None}
        try:
            if module:
                row["loaded_path"] = loaded_path(module)
                C.set_last_error(0)
                address = get_proc(module, symbol.encode("ascii"))
                row["export_error"] = 0 if address else C.get_last_error()
                row["resolved"] = bool(address)
                if address:
                    owner = PTR()
                    # FROM_ADDRESS | UNCHANGED_REFCOUNT: the returned handle is borrowed.
                    if module_at(0x6, address, C.byref(owner)):
                        row["function_module"] = loaded_path(owner)
                    row["address"] = f"0x{address:016X}"
                    if symbol == "SystemFunction036":
                        function = C.WINFUNCTYPE(C.c_ubyte, PTR, U32, use_last_error=True)(address)
                        buffer = (C.c_ubyte * 4)()
                        C.set_last_error(0)
                        try:
                            row["generated"] = bool(function(buffer, len(buffer)))
                            row["call_last_error"] = C.get_last_error()
                        finally:
                            C.memset(buffer, 0, len(buffer))
        except (OSError, ValueError) as error:
            row["probe_error"] = str(error)
        finally:
            if module and not free_module(module):
                row["free_error"] = C.get_last_error()
        results.append(row)
        log("RNG loader probe: " + json.dumps(row, sort_keys=True))
    log("RNG probe summary: documented_advapi32_rng=" + str(bool(results[0]["generated"]))
        + "; diagnostic mode collected evidence only; native self-test remains required")


def run(arguments, timeout=120):
    if sys.platform != "win32" or C.sizeof(PTR) != 8:
        raise RuntimeError("This self-test runner requires Windows x64 and 64-bit Python")
    validate_layouts()
    kernel = C.WinDLL("kernel32", use_last_error=True)
    create = bind(kernel, "CreateProcessW", BOOL, [C.c_wchar_p, C.c_wchar_p, PTR, PTR,
                  BOOL, U32, PTR, C.c_wchar_p, C.POINTER(STARTUPINFO), C.POINTER(PROCESS_INFORMATION)])
    wait = bind(kernel, "WaitForDebugEvent", BOOL, [C.POINTER(DEBUG_EVENT), U32])
    resume = bind(kernel, "ContinueDebugEvent", BOOL, [U32, U32, U32])
    close = bind(kernel, "CloseHandle", BOOL, [PTR])
    terminate = bind(kernel, "TerminateProcess", BOOL, [PTR, U32])
    read = bind(kernel, "ReadProcessMemory", BOOL, [PTR, PTR, PTR, C.c_size_t, C.POINTER(C.c_size_t)])
    path_from_handle = bind(kernel, "GetFinalPathNameByHandleW", U32, [PTR, C.c_wchar_p, U32, U32])
    std_handle = bind(kernel, "GetStdHandle", PTR, [U32])
    open_thread = bind(kernel, "OpenThread", PTR, [U32, BOOL, U32])
    get_context = bind(kernel, "GetThreadContext", BOOL, [PTR, PTR])
    pi, startup = PROCESS_INFORMATION(), STARTUPINFO()
    startup.cb, startup.flags = C.sizeof(startup), 0x100  # STARTF_USESTDHANDLES
    startup.stdin, startup.stdout, startup.stderr = [std_handle(U32(v)) for v in (-10, -11, -12)]
    command = C.create_unicode_buffer(subprocess.list2cmdline(arguments))
    inheritance = []
    try:
        for handle in {startup.stdin, startup.stdout, startup.stderr}:
            if handle and handle != C.c_void_p(-1).value:
                old = os.get_handle_inheritable(handle)
                inheritance.append((handle, old))
                os.set_handle_inheritable(handle, True)
        created = create(None, command, None, None, True, 0x2, None, None, C.byref(startup), C.byref(pi))
        creation_error = C.get_last_error()
    finally:
        for handle, old in inheritance:
            os.set_handle_inheritable(handle, old)
    if not created:
        raise C.WinError(creation_error)
    modules, exited, initial_breakpoint = {}, False, False

    def hard_timeout():
        terminate(pi.process, 124)
        # This also ends a blocked diagnostic API. Windows kills a debuggee when
        # its debugger exits; the only debuggee here is the process we created.
        log(f"Self-test exceeded {timeout}s; debugger watchdog terminated it")
        os._exit(124)

    watchdog = threading.Timer(timeout, hard_timeout)
    watchdog.daemon = True
    watchdog.start()

    def image_info(base, handle, fallback):
        name = fallback
        if handle:
            buffer = C.create_unicode_buffer(32768)
            length = path_from_handle(handle, buffer, len(buffer), 0)
            if 0 < length < len(buffer):
                name = buffer.value
            close(handle)
        header, count = C.create_string_buffer(4096), C.c_size_t()
        size = 0
        if read(pi.process, base, header, len(header), C.byref(count)) and count.value >= 64:
            data = header.raw[:count.value]
            if data[:2] == b"MZ":
                pe = struct.unpack_from("<I", data, 60)[0]
                if pe + 84 <= len(data) and data[pe:pe + 4] == b"PE\0\0":
                    size = struct.unpack_from("<I", data, pe + 24 + 56)[0]
        modules[int(base or 0)] = (size, name)

    def location(address):
        for base, (size, name) in modules.items():
            if base <= address < base + size:
                return f"{name}+0x{address - base:X}"
        return f"unmapped/unknown address 0x{address:016X}"

    def stack_trace(thread_id):
        thread = open_thread(0x48, False, thread_id)  # GET_CONTEXT | QUERY_INFORMATION
        if not thread:
            log(f"OpenThread for stack failed: {C.get_last_error()}")
            return
        symbols, dbg = False, None
        try:
            backing = C.create_string_buffer(C.sizeof(CONTEXT64) + 15)
            context = CONTEXT64.from_address((C.addressof(backing) + 15) & ~15)
            context.flags = 0x10000B  # CONTEXT_AMD64 | CONTEXT_FULL
            if not get_context(thread, C.byref(context)):
                log(f"GetThreadContext failed: {C.get_last_error()}")
                return
            log(f"Registers: RIP=0x{context.rip:016X} RSP=0x{context.rsp:016X} "
                f"RBP=0x{context.rbp:016X} RCX=0x{context.rcx:016X}")
            log(f"Frame 00: {location(context.rip)}")
            dbg = C.WinDLL("dbghelp", use_last_error=True)
            options = bind(dbg, "SymSetOptions", U32, [U32])
            initialize = bind(dbg, "SymInitializeW", BOOL, [PTR, C.c_wchar_p, BOOL])
            bind(dbg, "SymCleanup", BOOL, [PTR])
            # Only local images/symbols; never prompt or download symbol packages.
            options(0x2 | 0x4 | 0x200 | 0x1000 | 0x80000)
            symbols = bool(initialize(pi.process, "", True))
            if not symbols:
                log(f"SymInitializeW failed: {C.get_last_error()}")
                return
            walk = bind(dbg, "StackWalk64", BOOL, [U32, PTR, PTR, C.POINTER(STACKFRAME64),
                        PTR, PTR, PTR, PTR, PTR])
            frame = STACKFRAME64()
            frame.pc.offset, frame.frame.offset, frame.stack.offset = context.rip, context.rbp, context.rsp
            frame.pc.mode = frame.frame.mode = frame.stack.mode = 3  # AddrModeFlat
            seen = {(context.rip, context.rsp)}
            for index in range(1, 33):
                if not walk(0x8664, pi.process, thread, C.byref(frame), C.byref(context), None,
                            C.cast(dbg.SymFunctionTableAccess64, PTR),
                            C.cast(dbg.SymGetModuleBase64, PTR), None):
                    break
                key = (frame.pc.offset, frame.stack.offset)
                if not key[0]:
                    break
                if key in seen:
                    # StackWalk64 may return the initialized frame on its first call.
                    if index == 1:
                        continue
                    break
                seen.add(key)
                log(f"Frame {index:02}: {location(key[0])}")
        except Exception as error:
            log(f"Stack capture unavailable: {error}")
        finally:
            if symbols and dbg:
                dbg.SymCleanup(pi.process)
            close(thread)

    deadline = time.monotonic() + timeout
    try:
        while True:
            if time.monotonic() >= deadline:
                log(f"Self-test exceeded {timeout}s; terminating process")
                terminate(pi.process, 124)
                return 124
            event = DEBUG_EVENT()
            if not wait(C.byref(event), 1000):
                error = C.get_last_error()
                if error == 121:  # ERROR_SEM_TIMEOUT
                    continue
                raise C.WinError(error)
            status, exit_code = 0x10002, None  # DBG_CONTINUE
            if event.code == 3:
                image_info(event.data.create.base, event.data.create.file, arguments[0])
            elif event.code == 6:
                image_info(event.data.load.base, event.data.load.file, "unknown DLL")
            elif event.code == 7:
                modules.pop(int(event.data.unload_base or 0), None)
            elif event.code == 1:
                info, record = event.data.exception, event.data.exception.record
                status = 0x80010001  # DBG_EXCEPTION_NOT_HANDLED: preserve normal SEH behavior.
                if record.code == 0x80000003 and not initial_breakpoint:
                    initial_breakpoint, status = True, 0x10002
                elif not info.first_chance or record.code == 0xC0000409:
                    parameters = list(record.parameters)[:min(record.count, 15)]
                    log(f"Exception 0x{record.code:08X}, first_chance={info.first_chance}, "
                        f"flags=0x{record.flags:X}, thread={event.tid}")
                    log(f"Fault: {location(int(record.address or 0))}")
                    log("Exception parameters: " + ", ".join(f"0x{x:X}" for x in parameters))
                    if record.code == 0xC0000409 and parameters:
                        log(f"FAST_FAIL subcode: {parameters[0]} (0x{parameters[0]:X})")
                    stack_trace(event.tid)
            elif event.code == 5:
                exited, exit_code = True, int(event.data.exit_code)
            if not resume(event.pid, event.tid, status):
                raise C.WinError(C.get_last_error())
            if exit_code is not None:
                log(f"Process exit: {exit_code} (0x{exit_code:08X})")
                return exit_code
    finally:
        watchdog.cancel()
        if not exited:
            terminate(pi.process, 124)
        close(pi.thread)
        close(pi.process)


def main():
    if len(sys.argv) < 2:
        print("Usage: run_windows_self_test.py EXE [ARG ...] | --probe-rng", file=sys.stderr)
        return 2
    try:
        if sys.argv[1:] == ["--probe-rng"]:
            probe_rng()
            return 0
        # Signed conversion preserves all 32 exit-code bits through Python's exit API.
        return C.c_int32(run(sys.argv[1:])).value
    except (OSError, RuntimeError) as error:
        log(str(error))
        return 2


if __name__ == "__main__":
    sys.exit(main())
