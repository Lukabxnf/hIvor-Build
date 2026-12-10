"""Read-only PE32+ dependency inventory, including delay imports and forwarders.

Format: https://learn.microsoft.com/windows/win32/debug/pe-format
No image is loaded or executed. Requires Python 3; no extra packages.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path


def inspect(path):
    return inspect_bytes(Path(path).read_bytes(), Path(path).name)


def inspect_bytes(data, filename="memory.exe"):
    """Parse only bounded, file-backed tables; reject incomplete inventories."""
    if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
        raise ValueError("Git LFS pointer, not the original PE binary")

    def unpack(fmt, off):
        size = struct.calcsize("<" + fmt)
        if off < 0 or off + size > len(data):
            raise ValueError("PE field outside file")
        return struct.unpack_from("<" + fmt, data, off)

    if data[:2] != b"MZ":
        raise ValueError("Missing DOS signature")
    pe, = unpack("I", 0x3c)
    if pe < 64 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    machine, count, stamp, _, _, opt_size, flags = unpack("HHIIIHH", pe + 4)
    opt = pe + 24
    if unpack("H", opt)[0] != 0x20b or opt_size < 112:
        raise ValueError("Expected PE32+")
    if opt + opt_size + count * 40 > len(data):
        raise ValueError("Truncated PE section table")
    entry, = unpack("I", opt + 16)
    base, = unpack("Q", opt + 24)
    align, file_align = unpack("II", opt + 32)
    image_size, header_size = unpack("II", opt + 56)
    subsystem, dll_flags = unpack("HH", opt + 68)
    if header_size < opt + opt_size + count * 40 or header_size > len(data):
        raise ValueError("Invalid SizeOfHeaders")
    if not image_size or header_size > image_size or entry >= image_size:
        raise ValueError("Invalid image size or entry RVA")
    directory_count, = unpack("I", opt + 108)
    if directory_count > (opt_size - 112) // 8:
        raise ValueError("Data directories exceed optional header")
    dirs = [unpack("II", opt + 112 + i * 8) for i in range(directory_count)]
    sections = []
    for i in range(count):
        off = opt + opt_size + i * 40
        name, vs, va, rs, ro, _, _, _, _, ch = unpack("8sIIIIIIHHI", off)
        if rs and (ro < header_size or ro + rs > len(data)):
            raise ValueError("Section outside file or overlaps headers")
        if va + max(vs, rs) > image_size:
            raise ValueError("Section outside image")
        sections.append(dict(name=name.split(b"\0")[0].decode("ascii", "replace"),
                             virtual_size=vs, rva=va, raw_size=rs, raw_offset=ro,
                             characteristics=ch))

    def rva_span(rva):
        if 0 <= rva < header_size:
            return rva, header_size - rva
        for section in sections:
            rel = rva - section["rva"]
            if 0 <= rel < section["raw_size"]:
                return section["raw_offset"] + rel, section["raw_size"] - rel
        raise ValueError(f"RVA 0x{rva:x} has no file bytes")

    def rva_offset(rva, size=1):
        off, remaining = rva_span(rva)
        if size < 0 or size > remaining:
            raise ValueError(f"Table at RVA 0x{rva:x} exceeds its mapped file bytes")
        return off

    def at_rva(fmt, rva):
        return unpack(fmt, rva_offset(rva, struct.calcsize("<" + fmt)))

    def name_at(rva, limit=None):
        off, remaining = rva_span(rva)
        if limit is not None:
            remaining = min(remaining, limit)
        end = data.find(b"\0", off, off + remaining)
        if end < 0:
            raise ValueError("Unterminated PE name in its mapped section")
        try:
            value = data[off:end].decode("ascii")
        except UnicodeDecodeError as error:
            raise ValueError("Non-ASCII PE symbol name") from error
        if not value:
            raise ValueError("Empty PE symbol name")
        return value

    def thunks(table):
        if not table:
            raise ValueError("Missing import thunk table")
        _, remaining = rva_span(table)
        result = []
        for index in range(remaining // 8):
            thunk, = at_rva("Q", table + 8 * index)
            if not thunk:
                return result
            if thunk & (1 << 63):
                if thunk & 0x7fffffffffff0000:
                    raise ValueError("Reserved bits set in ordinal import")
                result.append({"ordinal": thunk & 0xffff})
            else:
                if thunk > 0xffffffff:
                    raise ValueError("Import name RVA exceeds 32 bits")
                at_rva("H", thunk)
                result.append({"name": name_at(thunk + 2)})
        raise ValueError("Unterminated thunk table")

    def imports_at(directory, delayed=False):
        if len(dirs) <= directory or not dirs[directory][0]:
            return []
        table, size = dirs[directory]
        stride = 32 if delayed else 20
        if size < stride or size > len(data):
            raise ValueError("Invalid import directory size")
        result = []
        for index in range(size // stride):
            fields = at_rva("I" * (stride // 4), table + index * stride)
            if not any(fields):
                return result
            if delayed:
                attrs, name, _, iat, lookup, _, _, _ = fields
                if attrs & ~1:
                    raise ValueError("Unsupported delay-import attributes")
                if not attrs & 1:
                    if any(address < base for address in (name, iat, lookup)):
                        raise ValueError("Invalid VA-based delay-import descriptor")
                    name, iat, lookup = name - base, iat - base, lookup - base
            else:
                lookup, _, _, name, iat = fields
            result.append({"dll": name_at(name), "symbols": thunks(lookup or iat)})
        raise ValueError("Unterminated delay import directory" if delayed
                         else "Unterminated import directory")

    imports = imports_at(1)
    delay_imports = imports_at(13, delayed=True)
    exports = []
    if dirs and dirs[0][0]:
        export_rva, export_size = dirs[0]
        if export_size < 40 or export_size > len(data):
            raise ValueError("Invalid export directory size")
        fields = at_rva("IIHHIIIIIII", export_rva)
        _, _, _, _, _, ordinal_base, n_functions, n_names, functions, names, ordinals = fields
        if n_names > len(data) // 4 or n_functions > len(data) // 4:
            raise ValueError("Invalid export table count")
        if n_functions:
            rva_offset(functions, 4 * n_functions)
        if n_names:
            rva_offset(names, 4 * n_names)
            rva_offset(ordinals, 2 * n_names)
        for index in range(n_names):
            nrva, = at_rva("I", names + index * 4)
            ordinal, = at_rva("H", ordinals + index * 2)
            if ordinal >= n_functions:
                raise ValueError("Export ordinal outside address table")
            target, = at_rva("I", functions + ordinal * 4)
            if target >= image_size:
                raise ValueError("Export target outside image")
            row = {"name": name_at(nrva), "ordinal": ordinal_base + ordinal, "rva": target}
            if export_rva <= target < export_rva + export_size:
                row["forwarder"] = name_at(target, export_rva + export_size - target)
            exports.append(row)
    return {
        "schema": 2,
        "provenance": "Static PE headers and symbol tables only; no implementation or ABI inferred.",
        "source_filename": filename,
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_bytes": len(data),
        "machine": f"0x{machine:04x}",
        "format": "PE32+",
        "timestamp": stamp,
        "image_base": base,
        "entry_rva": entry,
        "image_size": image_size,
        "header_size": header_size,
        "section_alignment": align,
        "file_alignment": file_align,
        "subsystem": subsystem,
        "characteristics": flags,
        "dll_characteristics": dll_flags,
        "sections": sections,
        "import_module_count": len(imports),
        "import_symbol_count": sum(len(module["symbols"]) for module in imports),
        "imports": imports,
        "delay_imports": delay_imports,
        "named_exports": exports,
        "limitations": [
            "Static and delay imports are not a complete runtime dependency inventory.",
            "Symbol names do not establish signatures, calling conventions, layouts, or behavior.",
            "No instruction bytes, resources, game assets, or proprietary implementation are included."
        ]
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--compact", action="store_true")
    args = parser.parse_args()
    try:
        result = inspect(args.exe)
    except (OSError, ValueError) as error:
        parser.exit(1, f"PE inspection failed: {error}\n")
    print(json.dumps(result, ensure_ascii=True,
                     indent=None if args.compact else 2,
                     separators=(",", ":") if args.compact else None))
