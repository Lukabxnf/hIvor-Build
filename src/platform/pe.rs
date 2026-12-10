//! Independent PE32+ (Windows x64) parser, SHA-256 verifier, and relocation engine.
//!
//! Operates strictly on documented PE/COFF structures without executing target images.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const PE32_PLUS_MAGIC: u16 = 0x20b;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const ORIGINAL_SCARLETT_SHA256: &str =
    "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    Io(String),
    Truncated(&'static str),
    InvalidSignature(&'static str),
    UnsupportedFormat(String),
    InvalidRva(u32),
    InvalidStructure(String),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Truncated(field) => write!(f, "PE data truncated while reading {field}"),
            Self::InvalidSignature(sig) => write!(f, "invalid PE signature: {sig}"),
            Self::UnsupportedFormat(msg) => write!(f, "unsupported PE format: {msg}"),
            Self::InvalidRva(rva) => write!(f, "RVA 0x{rva:08X} does not map into image file"),
            Self::InvalidStructure(msg) => write!(f, "malformed PE structure: {msg}"),
        }
    }
}

impl std::error::Error for PeError {}

impl From<io::Error> for PeError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub rva: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

impl SectionHeader {
    pub fn is_executable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
    }

    pub fn is_readable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_READ) != 0
    }

    pub fn is_writable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0
    }

    pub fn mapped_size(&self) -> u32 {
        self.virtual_size.max(self.raw_size)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSymbol {
    Named { name: String, iat_rva: u32 },
    Ordinal { ordinal: u16, iat_rva: u32 },
}

impl ImportSymbol {
    pub fn iat_rva(&self) -> u32 {
        match self {
            Self::Named { iat_rva, .. } | Self::Ordinal { iat_rva, .. } => *iat_rva,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Self::Named { name, .. } => name.clone(),
            Self::Ordinal { ordinal, .. } => format!("#{ordinal}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportModule {
    pub dll: String,
    pub symbols: Vec<ImportSymbol>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSymbol {
    pub name: String,
    pub ordinal: u32,
    pub rva: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationKind {
    Absolute,
    HighLow,
    Dir64,
    Unknown(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationEntry {
    pub rva: u32,
    pub kind: RelocationKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsDirectory {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImage {
    pub sha256: String,
    pub file_bytes: usize,
    pub machine: u16,
    pub timestamp: u32,
    pub image_base: u64,
    pub entry_rva: u32,
    pub image_size: u32,
    pub header_size: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub subsystem: u16,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub directories: [DataDirectory; 16],
    pub sections: Vec<SectionHeader>,
    pub imports: Vec<ImportModule>,
    pub exports: Vec<ExportSymbol>,
    pub relocations: Vec<RelocationEntry>,
    pub exception_entry_count: usize,
    pub tls: Option<TlsDirectory>,
}

impl PeImage {
    pub fn from_file(path: &Path) -> Result<(Self, Vec<u8>), PeError> {
        let mut file = File::open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let parsed = Self::parse(&bytes)?;
        Ok((parsed, bytes))
    }

    pub fn parse(data: &[u8]) -> Result<Self, PeError> {
        if data.len() < 0x40 {
            return Err(PeError::Truncated("DOS header"));
        }
        if &data[0..2] != b"MZ" {
            // Helpful message when a Git LFS pointer file is accidentally passed.
            if data.starts_with(b"version https://git-lfs.github.com/spec/v1") {
                return Err(PeError::InvalidSignature(
                    "Git LFS pointer detected instead of real PE binary (run git lfs pull)",
                ));
            }
            return Err(PeError::InvalidSignature("missing MZ DOS header"));
        }

        let pe_off = read_u32(data, 0x3c)? as usize;
        if pe_off + 24 > data.len() {
            return Err(PeError::Truncated("PE/COFF header"));
        }
        if &data[pe_off..pe_off + 4] != b"PE\0\0" {
            return Err(PeError::InvalidSignature("missing PE\\0\\0 signature"));
        }

        let coff = pe_off + 4;
        let machine = read_u16(data, coff)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PeError::UnsupportedFormat(format!(
                "expected AMD64 (0x8664), found 0x{machine:04X}"
            )));
        }
        let section_count = read_u16(data, coff + 2)? as usize;
        let timestamp = read_u32(data, coff + 4)?;
        let opt_size = read_u16(data, coff + 16)? as usize;
        let characteristics = read_u16(data, coff + 18)?;

        let opt = coff + 20;
        if opt_size < 112 || opt + opt_size > data.len() {
            return Err(PeError::Truncated("optional header"));
        }
        let magic = read_u16(data, opt)?;
        if magic != PE32_PLUS_MAGIC {
            return Err(PeError::UnsupportedFormat(format!(
                "expected PE32+ (0x20B), found 0x{magic:04X}"
            )));
        }

        let entry_rva = read_u32(data, opt + 16)?;
        let image_base = read_u64(data, opt + 24)?;
        let section_alignment = read_u32(data, opt + 32)?;
        let file_alignment = read_u32(data, opt + 36)?;
        let image_size = read_u32(data, opt + 56)?;
        let header_size = read_u32(data, opt + 60)?;
        let subsystem = read_u16(data, opt + 68)?;
        let dll_characteristics = read_u16(data, opt + 70)?;
        let dir_count_raw = read_u32(data, opt + 108)? as usize;
        let dir_count = dir_count_raw.min((opt_size - 112) / 8).min(16);

        let mut directories = [DataDirectory::default(); 16];
        for (i, dir) in directories.iter_mut().enumerate().take(dir_count) {
            let off = opt + 112 + i * 8;
            dir.rva = read_u32(data, off)?;
            dir.size = read_u32(data, off + 4)?;
        }

        let sec_table = opt + opt_size;
        if sec_table + section_count * 40 > data.len() {
            return Err(PeError::Truncated("section table"));
        }
        let mut sections = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let off = sec_table + i * 40;
            let raw_name = &data[off..off + 8];
            let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            let virtual_size = read_u32(data, off + 8)?;
            let rva = read_u32(data, off + 12)?;
            let raw_size = read_u32(data, off + 16)?;
            let raw_offset = read_u32(data, off + 20)?;
            let sec_chars = read_u32(data, off + 36)?;
            if raw_size > 0 && (raw_offset as usize).saturating_add(raw_size as usize) > data.len() {
                return Err(PeError::InvalidStructure(format!(
                    "section '{name}' extends past EOF"
                )));
            }
            sections.push(SectionHeader {
                name,
                virtual_size,
                rva,
                raw_size,
                raw_offset,
                characteristics: sec_chars,
            });
        }

        let imports = parse_imports(data, header_size, &sections, directories[1])?;
        let exports = parse_exports(data, header_size, &sections, directories[0])?;
        let relocations = parse_relocations(data, header_size, &sections, directories[5])?;
        let exception_entry_count = if directories[3].rva != 0 {
            (directories[3].size as usize) / 12
        } else {
            0
        };
        let tls = parse_tls(data, header_size, &sections, directories[9])?;
        let sha256 = sha256_hex(data);

        Ok(Self {
            sha256,
            file_bytes: data.len(),
            machine,
            timestamp,
            image_base,
            entry_rva,
            image_size,
            header_size,
            section_alignment,
            file_alignment,
            subsystem,
            characteristics,
            dll_characteristics,
            directories,
            sections,
            imports,
            exports,
            relocations,
            exception_entry_count,
            tls,
        })
    }

    pub fn import_symbol_count(&self) -> usize {
        self.imports.iter().map(|m| m.symbols.len()).sum()
    }

    pub fn matches_original_scarlett_hash(&self) -> bool {
        self.sha256.eq_ignore_ascii_case(ORIGINAL_SCARLETT_SHA256)
    }

    pub fn rva_to_file_offset(&self, rva: u32, size: usize) -> Result<usize, PeError> {
        rva_to_offset(self.header_size, &self.sections, rva, size, self.file_bytes)
    }
}

/// Apply base relocations in-place to a virtually mapped PE image buffer.
pub fn apply_relocations_in_buffer(
    image: &mut [u8],
    relocations: &[RelocationEntry],
    delta: i64,
) -> Result<usize, PeError> {
    if delta == 0 {
        return Ok(0);
    }
    let mut applied = 0usize;
    for entry in relocations {
        let offset = entry.rva as usize;
        match entry.kind {
            RelocationKind::Absolute => {}
            RelocationKind::Dir64 => {
                if offset + 8 > image.len() {
                    return Err(PeError::InvalidStructure(format!(
                        "DIR64 relocation at RVA 0x{:08X} out of bounds",
                        entry.rva
                    )));
                }
                let val = u64::from_le_bytes(image[offset..offset + 8].try_into().unwrap());
                let patched = (val as i64).wrapping_add(delta) as u64;
                image[offset..offset + 8].copy_from_slice(&patched.to_le_bytes());
                applied += 1;
            }
            RelocationKind::HighLow => {
                if offset + 4 > image.len() {
                    return Err(PeError::InvalidStructure(format!(
                        "HIGHLOW relocation at RVA 0x{:08X} out of bounds",
                        entry.rva
                    )));
                }
                let val = u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap());
                let patched = (val as i32).wrapping_add(delta as i32) as u32;
                image[offset..offset + 4].copy_from_slice(&patched.to_le_bytes());
                applied += 1;
            }
            RelocationKind::Unknown(kind) => {
                return Err(PeError::UnsupportedFormat(format!(
                    "unsupported relocation type {kind} at RVA 0x{:08X}",
                    entry.rva
                )));
            }
        }
    }
    Ok(applied)
}

fn rva_to_offset(
    header_size: u32,
    sections: &[SectionHeader],
    rva: u32,
    size: usize,
    file_len: usize,
) -> Result<usize, PeError> {
    let rva_usize = rva as usize;
    if rva < header_size && rva_usize.saturating_add(size) <= (header_size as usize).min(file_len) {
        return Ok(rva_usize);
    }
    for s in sections {
        if rva >= s.rva {
            let rel = (rva - s.rva) as usize;
            if rel.saturating_add(size) <= s.raw_size as usize {
                let off = (s.raw_offset as usize).saturating_add(rel);
                if off.saturating_add(size) <= file_len {
                    return Ok(off);
                }
            }
        }
    }
    Err(PeError::InvalidRva(rva))
}

fn read_cstr_at_rva(
    data: &[u8],
    header_size: u32,
    sections: &[SectionHeader],
    rva: u32,
) -> Result<String, PeError> {
    let off = rva_to_offset(header_size, sections, rva, 1, data.len())?;
    let max_end = (off + 8192).min(data.len());
    let slice = &data[off..max_end];
    let nul = slice
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| PeError::InvalidStructure(format!("unterminated string at RVA 0x{rva:X}")))?;
    Ok(String::from_utf8_lossy(&slice[..nul]).into_owned())
}

fn parse_imports(
    data: &[u8],
    header_size: u32,
    sections: &[SectionHeader],
    dir: DataDirectory,
) -> Result<Vec<ImportModule>, PeError> {
    if dir.rva == 0 || dir.size < 20 {
        return Ok(Vec::new());
    }
    let mut modules = Vec::new();
    let max_desc = (dir.size / 20) as usize;
    let mut terminated = false;
    for i in 0..max_desc {
        let desc_rva = dir.rva + (i as u32) * 20;
        let off = rva_to_offset(header_size, sections, desc_rva, 20, data.len())?;
        let oft = read_u32(data, off)?;
        let ts = read_u32(data, off + 4)?;
        let fw = read_u32(data, off + 8)?;
        let name_rva = read_u32(data, off + 12)?;
        let ft = read_u32(data, off + 16)?;
        if oft == 0 && ts == 0 && fw == 0 && name_rva == 0 && ft == 0 {
            terminated = true;
            break;
        }
        let dll = read_cstr_at_rva(data, header_size, sections, name_rva)?;
        let lookup_base = if oft != 0 { oft } else { ft };
        let iat_base = ft;
        let mut symbols = Vec::new();
        for j in 0..65536u32 {
            let thunk_rva = lookup_base + j * 8;
            let thunk_off = rva_to_offset(header_size, sections, thunk_rva, 8, data.len())?;
            let thunk = read_u64(data, thunk_off)?;
            if thunk == 0 {
                break;
            }
            let iat_rva = iat_base + j * 8;
            if (thunk & (1u64 << 63)) != 0 {
                symbols.push(ImportSymbol::Ordinal {
                    ordinal: (thunk & 0xFFFF) as u16,
                    iat_rva,
                });
            } else {
                let name = read_cstr_at_rva(data, header_size, sections, (thunk as u32) + 2)?;
                symbols.push(ImportSymbol::Named { name, iat_rva });
            }
        }
        modules.push(ImportModule { dll, symbols });
    }
    if !terminated && !modules.is_empty() {
        return Err(PeError::InvalidStructure(
            "import descriptor table was not null-terminated".to_string(),
        ));
    }
    Ok(modules)
}

fn parse_exports(
    data: &[u8],
    header_size: u32,
    sections: &[SectionHeader],
    dir: DataDirectory,
) -> Result<Vec<ExportSymbol>, PeError> {
    if dir.rva == 0 || dir.size < 40 {
        return Ok(Vec::new());
    }
    let off = rva_to_offset(header_size, sections, dir.rva, 40, data.len())?;
    let ordinal_base = read_u32(data, off + 16)?;
    let num_functions = read_u32(data, off + 20)?;
    let num_names = read_u32(data, off + 24)?;
    let funcs_rva = read_u32(data, off + 28)?;
    let names_rva = read_u32(data, off + 32)?;
    let ords_rva = read_u32(data, off + 36)?;

    let mut exports = Vec::with_capacity(num_names as usize);
    for i in 0..num_names {
        let name_ptr_off = rva_to_offset(header_size, sections, names_rva + i * 4, 4, data.len())?;
        let name_rva = read_u32(data, name_ptr_off)?;
        let ord_off = rva_to_offset(header_size, sections, ords_rva + i * 2, 2, data.len())?;
        let ord_index = read_u16(data, ord_off)? as u32;
        if ord_index >= num_functions {
            return Err(PeError::InvalidStructure(format!(
                "export ordinal index {ord_index} out of range ({num_functions})"
            )));
        }
        let func_off =
            rva_to_offset(header_size, sections, funcs_rva + ord_index * 4, 4, data.len())?;
        let func_rva = read_u32(data, func_off)?;
        let name = read_cstr_at_rva(data, header_size, sections, name_rva)?;
        exports.push(ExportSymbol {
            name,
            ordinal: ordinal_base + ord_index,
            rva: func_rva,
        });
    }
    Ok(exports)
}

fn parse_relocations(
    data: &[u8],
    header_size: u32,
    sections: &[SectionHeader],
    dir: DataDirectory,
) -> Result<Vec<RelocationEntry>, PeError> {
    if dir.rva == 0 || dir.size < 8 {
        return Ok(Vec::new());
    }
    let mut relocs = Vec::new();
    let mut cursor = 0u32;
    while cursor + 8 <= dir.size {
        let block_off = rva_to_offset(header_size, sections, dir.rva + cursor, 8, data.len())?;
        let page_rva = read_u32(data, block_off)?;
        let block_size = read_u32(data, block_off + 4)?;
        if block_size < 8 || cursor + block_size > dir.size {
            break;
        }
        let count = (block_size - 8) / 2;
        for i in 0..count {
            let entry_off = rva_to_offset(
                header_size,
                sections,
                dir.rva + cursor + 8 + i * 2,
                2,
                data.len(),
            )?;
            let raw = read_u16(data, entry_off)?;
            let kind = match (raw >> 12) as u8 {
                0 => RelocationKind::Absolute,
                3 => RelocationKind::HighLow,
                10 => RelocationKind::Dir64,
                other => RelocationKind::Unknown(other),
            };
            if kind != RelocationKind::Absolute {
                relocs.push(RelocationEntry {
                    rva: page_rva + u32::from(raw & 0x0FFF),
                    kind,
                });
            }
        }
        cursor += block_size;
    }
    Ok(relocs)
}

fn parse_tls(
    data: &[u8],
    header_size: u32,
    sections: &[SectionHeader],
    dir: DataDirectory,
) -> Result<Option<TlsDirectory>, PeError> {
    if dir.rva == 0 || dir.size < 40 {
        return Ok(None);
    }
    let off = rva_to_offset(header_size, sections, dir.rva, 40, data.len())?;
    Ok(Some(TlsDirectory {
        start_address_of_raw_data: read_u64(data, off)?,
        end_address_of_raw_data: read_u64(data, off + 8)?,
        address_of_index: read_u64(data, off + 16)?,
        address_of_callbacks: read_u64(data, off + 24)?,
        size_of_zero_fill: read_u32(data, off + 32)?,
        characteristics: read_u32(data, off + 36)?,
    }))
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, PeError> {
    let slice = data.get(off..off + 2).ok_or(PeError::Truncated("u16"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, PeError> {
    let slice = data.get(off..off + 4).ok_or(PeError::Truncated("u32"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64, PeError> {
    let slice = data.get(off..off + 8).ok_or(PeError::Truncated("u64"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let process_block = |h: &mut [u32; 8], block: &[u8]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let mut chunks = data.chunks_exact(64);
    for block in &mut chunks {
        process_block(&mut h, block);
    }
    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let bit_len = (data.len() as u64) * 8;
    let total_tail = if rem.len() + 9 <= 64 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    process_block(&mut h, &tail[..64]);
    if total_tail == 128 {
        process_block(&mut h, &tail[64..128]);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Synthesizes a minimal valid PE32+ image with .text, .rdata (imports), and .reloc.
    pub(crate) fn build_synthetic_pe32_plus() -> Vec<u8> {
        let mut buf = vec![0u8; 0x1000];
        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // PE signature + COFF header at 0x80
        let pe = 0x80usize;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 4..pe + 6].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        buf[pe + 6..pe + 8].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
        buf[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // opt header size
        buf[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes());

        // Optional header at 0x98
        let opt = pe + 24;
        buf[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes()); // image base
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
        buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
        buf[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes()); // image size
        buf[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // header size
        buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // Windows GUI
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // 16 directories

        // Import directory (dir 1) at RVA 0x2000, size 40
        let dir_base = opt + 112;
        buf[dir_base + 8..dir_base + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[dir_base + 12..dir_base + 16].copy_from_slice(&40u32.to_le_bytes());
        // Base relocation directory (dir 5) at RVA 0x3000, size 12
        buf[dir_base + 40..dir_base + 44].copy_from_slice(&0x3000u32.to_le_bytes());
        buf[dir_base + 44..dir_base + 48].copy_from_slice(&12u32.to_le_bytes());

        // Section headers at opt + 240
        let sec = opt + 240;
        let write_sec = |b: &mut [u8], idx: usize, name: &[u8; 8], vs: u32, rva: u32, rs: u32, ro: u32, ch: u32| {
            let o = sec + idx * 40;
            b[o..o + 8].copy_from_slice(name);
            b[o + 8..o + 12].copy_from_slice(&vs.to_le_bytes());
            b[o + 12..o + 16].copy_from_slice(&rva.to_le_bytes());
            b[o + 16..o + 20].copy_from_slice(&rs.to_le_bytes());
            b[o + 20..o + 24].copy_from_slice(&ro.to_le_bytes());
            b[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
        };
        write_sec(
            &mut buf,
            0,
            b".text\0\0\0",
            0x200,
            0x1000,
            0x200,
            0x400,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        );
        write_sec(
            &mut buf,
            1,
            b".rdata\0\0",
            0x200,
            0x2000,
            0x200,
            0x600,
            IMAGE_SCN_MEM_READ,
        );
        write_sec(
            &mut buf,
            2,
            b".reloc\0\0",
            0x200,
            0x3000,
            0x200,
            0x800,
            IMAGE_SCN_MEM_READ,
        );

        // .text at 0x400: 64-bit absolute pointer at RVA 0x1008 pointing to 0x14000_2000
        buf[0x400] = 0xC3; // ret
        buf[0x408..0x410].copy_from_slice(&0x14000_2000u64.to_le_bytes());

        // .rdata at 0x600 (RVA 0x2000): 1 import descriptor + null terminator
        // Descriptor 0: oft=0x2030, name=0x2050 ("d3d12_xs.dll"), ft=0x2040
        buf[0x600..0x604].copy_from_slice(&0x2030u32.to_le_bytes());
        buf[0x60C..0x610].copy_from_slice(&0x2050u32.to_le_bytes());
        buf[0x610..0x614].copy_from_slice(&0x2040u32.to_le_bytes());
        // OFT at 0x630 (RVA 0x2030): Hint/Name RVA 0x2060
        buf[0x630..0x638].copy_from_slice(&0x2060u64.to_le_bytes());
        // DLL name at 0x650 (RVA 0x2050)
        buf[0x650..0x65D].copy_from_slice(b"d3d12_xs.dll\0");
        // Hint/Name at 0x660 (RVA 0x2060)
        let sym = b"D3D12SerializeVersionedRootSignature\0";
        buf[0x662..0x662 + sym.len()].copy_from_slice(sym);

        // .reloc at 0x800 (RVA 0x3000): page 0x1000, block size 12, one DIR64 at +8, one ABS pad
        buf[0x800..0x804].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x804..0x808].copy_from_slice(&12u32.to_le_bytes());
        let dir64_entry: u16 = (10 << 12) | 0x008;
        buf[0x808..0x80A].copy_from_slice(&dir64_entry.to_le_bytes());
        buf[0x80A..0x80C].copy_from_slice(&0u16.to_le_bytes());

        buf
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_synthetic_pe32_plus_and_applies_relocations() {
        let raw = build_synthetic_pe32_plus();
        let pe = PeImage::parse(&raw).expect("valid synthetic PE32+");
        assert_eq!(pe.machine, IMAGE_FILE_MACHINE_AMD64);
        assert_eq!(pe.image_base, 0x14000_0000);
        assert_eq!(pe.entry_rva, 0x1000);
        assert_eq!(pe.sections.len(), 3);
        assert_eq!(pe.imports.len(), 1);
        assert_eq!(pe.imports[0].dll, "d3d12_xs.dll");
        assert_eq!(
            pe.imports[0].symbols[0],
            ImportSymbol::Named {
                name: "D3D12SerializeVersionedRootSignature".to_string(),
                iat_rva: 0x2040,
            }
        );
        assert_eq!(pe.relocations.len(), 1);
        assert_eq!(pe.relocations[0].rva, 0x1008);
        assert_eq!(pe.relocations[0].kind, RelocationKind::Dir64);

        // Simulate mapping into a 0x4000 byte virtual image shifted by +0x20000
        let mut mapped = vec![0u8; pe.image_size as usize];
        mapped[0x1000..0x1200].copy_from_slice(&raw[0x400..0x600]);
        let count = apply_relocations_in_buffer(&mut mapped, &pe.relocations, 0x20000)
            .expect("relocation should apply cleanly");
        assert_eq!(count, 1);
        let patched = u64::from_le_bytes(mapped[0x1008..0x1010].try_into().unwrap());
        assert_eq!(patched, 0x14002_2000);
    }

    #[test]
    fn detects_git_lfs_pointer_cleanly() {
        let lfs = b"version https://git-lfs.github.com/spec/v1\noid sha256:e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993\nsize 120181760\n";
        let err = PeImage::parse(lfs).expect_err("LFS pointer must not parse as PE");
        assert!(err.to_string().contains("Git LFS pointer"));
    }
}
