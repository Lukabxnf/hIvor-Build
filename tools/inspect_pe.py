"""Read-only PE32+ dependency inventory. Requires Python 3; no extra packages."""
import argparse
import hashlib
import json
import struct
from pathlib import Path


def inspect(path):
    data = Path(path).read_bytes()

    def unpack(fmt, off):
        size = struct.calcsize("<" + fmt)
        if off < 0 or off + size > len(data):
            raise ValueError("PE field outside file")
        return struct.unpack_from("<" + fmt, data, off)

    if data[:2] != b"MZ":
        raise ValueError("Missing DOS signature")
    pe, = unpack("I", 0x3c)
    if data[pe:pe+4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    machine, count, stamp, _, _, opt_size, flags = unpack("HHIIIHH", pe+4)
    opt = pe + 24
    if unpack("H", opt)[0] != 0x20b or opt_size < 112:
        raise ValueError("Expected PE32+")
    entry, = unpack("I", opt+16)
    base, = unpack("Q", opt+24)
    align, file_align = unpack("II", opt+32)
    image_size, header_size = unpack("II", opt+56)
    subsystem, dll_flags = unpack("HH", opt+68)
    directory_count, = unpack("I", opt+108)
    directory_count = min(directory_count, (opt_size-112)//8, 16)
    dirs = [unpack("II", opt+112+i*8) for i in range(directory_count)]
    sections = []
    for i in range(count):
        off = opt + opt_size + i*40
        name, vs, va, rs, ro, _, _, _, _, ch = unpack("8sIIIIIIHHI", off)
        if rs and ro + rs > len(data):
            raise ValueError("Section outside file")
        sections.append(dict(name=name.split(b"\0")[0].decode("ascii", "replace"),
                             virtual_size=vs, rva=va, raw_size=rs, raw_offset=ro,
                             characteristics=ch))

    def rva_offset(rva, size=1):
        if 0 <= rva < header_size and rva+size <= min(header_size, len(data)):
            return rva
        for s in sections:
            rel = rva - s["rva"]
            if 0 <= rel and rel+size <= s["raw_size"]:
                return s["raw_offset"]+rel
        raise ValueError(f"RVA 0x{rva:x} has no file bytes")

    def at_rva(fmt, rva):
        return unpack(fmt, rva_offset(rva, struct.calcsize("<"+fmt)))

    def name_at(rva):
        off = rva_offset(rva)
        end = data.find(b"\0", off, min(off+8192, len(data)))
        if end < 0:
            raise ValueError("Unterminated PE name")
        return data[off:end].decode("ascii", "replace")

    imports = []
    if len(dirs) > 1 and dirs[1][0]:
        imp_rva, imp_size = dirs[1]
        terminated = False
        for i in range(imp_size//20):
            oft, ts, fw, nrva, ft = at_rva("IIIII", imp_rva+i*20)
            if not any((oft, ts, fw, nrva, ft)):
                terminated = True
                break
            dll = name_at(nrva)
            symbols = []
            for j in range(65536):
                thunk, = at_rva("Q", (oft or ft)+8*j)
                if not thunk:
                    break
                if thunk & (1<<63):
                    symbols.append({"ordinal": thunk & 0xffff})
                else:
                    symbols.append({"name": name_at(thunk+2)})
            else:
                raise ValueError("Unterminated thunk table")
            imports.append({"dll": dll, "symbols": symbols})
        if not terminated:
            raise ValueError("Unterminated import directory")
    exports = []
    if dirs and dirs[0][0]:
        fields = at_rva("IIHHIIIIIII", dirs[0][0])
        _, _, _, _, _, ordinal_base, _, n_names, _, names, ordinals = fields
        for i in range(n_names):
            nrva, = at_rva("I", names+i*4)
            ordinal, = at_rva("H", ordinals+i*2)
            exports.append({"name": name_at(nrva), "ordinal": ordinal_base+ordinal})
    return {
        "schema": 1,
        "provenance": "Static PE headers and symbol tables only; no implementation or ABI inferred.",
        "source_filename": Path(path).name,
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
        "import_symbol_count": sum(len(m["symbols"]) for m in imports),
        "imports": imports,
        "named_exports": exports,
        "limitations": [
            "Static imports are not a complete runtime dependency inventory.",
            "Symbol names do not establish signatures, calling conventions, layouts, or behavior.",
            "No instruction bytes, resources, game assets, or proprietary implementation are included."
        ]
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("exe", type=Path)
    p.add_argument("--compact", action="store_true")
    args = p.parse_args()
    result = inspect(args.exe)
    print(json.dumps(result, ensure_ascii=True,
                     indent=None if args.compact else 2,
                     separators=(",", ":") if args.compact else None))
