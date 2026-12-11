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
    pub forwarder: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsDirectory {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
    /// Validated image-relative targets in the null-terminated callback array.
    pub callback_rvas: Vec<u32>,
}

/// Versioned public IMAGE_LOAD_CONFIG_DIRECTORY64 metadata. A field absent from
/// the structure's declared Size is None, rather than an invented zero value.
/// Layout: https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-image_load_config_directory64
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadConfigDirectory {
    pub size: u32,
    pub security_cookie: Option<u64>,
    pub guard_cf_check_function_pointer: Option<u64>,
    pub guard_cf_dispatch_function_pointer: Option<u64>,
    pub guard_cf_function_table: Option<u64>,
    pub guard_cf_function_count: Option<u64>,
    pub guard_flags: Option<u32>,
    pub guard_eh_continuation_table: Option<u64>,
    pub guard_eh_continuation_count: Option<u64>,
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
    pub delay_imports: Vec<ImportModule>,
    pub exports: Vec<ExportSymbol>,
    pub relocations: Vec<RelocationEntry>,
    pub exception_entry_count: usize,
    pub tls: Option<TlsDirectory>,
    pub load_config: Option<LoadConfigDirectory>,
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
        if dir_count_raw > (opt_size - 112) / 8 {
            return Err(PeError::InvalidStructure("data directories exceed optional header".into()));
        }
        let dir_count = dir_count_raw.min(16);
        if !section_alignment.is_power_of_two() || !file_alignment.is_power_of_two()
            || section_alignment < file_alignment
            || (section_alignment < 4096 && file_alignment != section_alignment)
            || (section_alignment >= 4096 && !(512..=65536).contains(&file_alignment))
            || image_size == 0 || image_size % section_alignment != 0
            || header_size == 0 || header_size > image_size || header_size as usize > data.len()
            || header_size % file_alignment != 0
        {
            return Err(PeError::InvalidStructure("invalid PE image/header sizes or alignments".into()));
        }

        let mut directories = [DataDirectory::default(); 16];
        for (i, dir) in directories.iter_mut().enumerate().take(dir_count) {
            let off = opt + 112 + i * 8;
            dir.rva = read_u32(data, off)?;
            dir.size = read_u32(data, off + 4)?;
        }

        let sec_table = opt + opt_size;
        if sec_table + section_count * 40 > data.len() || sec_table + section_count * 40 > header_size as usize {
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
            let mapped_size = virtual_size.max(raw_size);
            if mapped_size > 0 && (rva < header_size || rva % section_alignment != 0
                || rva.checked_add(mapped_size).is_none_or(|end| end > image_size))
            {
                return Err(PeError::InvalidStructure(format!("section '{name}' has invalid virtual extent")));
            }
            if raw_size > 0 && (raw_offset < header_size || raw_offset % file_alignment != 0) {
                return Err(PeError::InvalidStructure(format!("section '{name}' has invalid file extent")));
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

        for (i, a) in sections.iter().enumerate() {
            for b in &sections[i + 1..] {
                if a.mapped_size() > 0 && b.mapped_size() > 0
                    && (a.rva as u64) < b.rva as u64 + b.mapped_size() as u64
                    && (b.rva as u64) < a.rva as u64 + a.mapped_size() as u64
                {
                    return Err(PeError::InvalidStructure("overlapping virtual sections".into()));
                }
                if a.raw_size > 0 && b.raw_size > 0
                    && (a.raw_offset as u64) < b.raw_offset as u64 + b.raw_size as u64
                    && (b.raw_offset as u64) < a.raw_offset as u64 + a.raw_size as u64
                {
                    return Err(PeError::InvalidStructure("overlapping file sections".into()));
                }
            }
        }
        for (i, dir) in directories.iter().enumerate() {
            if dir.rva == 0 && dir.size == 0 { continue; }
            if dir.rva == 0 || (dir.size == 0 && i != 8) {
                return Err(PeError::InvalidStructure(format!("incomplete data directory {i}")));
            }
            let limit = if i == 4 { data.len() as u64 } else { image_size as u64 };
            if dir.rva as u64 + dir.size as u64 > limit {
                return Err(PeError::InvalidStructure(format!("data directory {i} exceeds image/file")));
            }
        }
        if entry_rva != 0 && !sections.iter().any(|sec| sec.is_executable()
            && entry_rva >= sec.rva && entry_rva - sec.rva < sec.mapped_size())
        {
            return Err(PeError::InvalidStructure("entry point is outside executable sections".into()));
        }
        let imports = parse_imports(data, header_size, &sections, directories[1])?;
        let delay_imports = parse_delay_imports(data, header_size, &sections, directories[13])?;
        for module in imports.iter().chain(&delay_imports) {
            if module.dll.is_empty() || module.dll.contains(['/', '\\', ':']) {
                return Err(PeError::InvalidStructure("import DLL must be a base name, not a path".into()));
            }
            for sym in &module.symbols {
                if sym.iat_rva().checked_add(8).is_none_or(|end| end > image_size)
                    || !sections.iter().any(|sec| sym.iat_rva() >= sec.rva
                        && (sym.iat_rva() as u64 + 8) <= sec.rva as u64 + sec.mapped_size() as u64)
                {
                    return Err(PeError::InvalidStructure("IAT slot is outside mapped sections".into()));
                }
            }
        }
        let exports = parse_exports(data, header_size, &sections, directories[0])?;
        let relocations = parse_relocations(data, header_size, &sections, directories[5])?;
        let exception_entry_count = if directories[3].rva != 0 {
            if directories[3].size % 12 != 0 {
                return Err(PeError::InvalidStructure("partial x64 runtime function entry".into()));
            }
            rva_to_offset(header_size, &sections, directories[3].rva, directories[3].size as usize, data.len())?;
            (directories[3].size as usize) / 12
        } else {
            0
        };
        let tls = parse_tls(data, header_size, image_base, image_size, &sections, directories[9])?;
        let load_config = parse_load_config(data, header_size, image_base, image_size, &sections, directories[10])?;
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
            delay_imports,
            exports,
            relocations,
            exception_entry_count,
            tls,
            load_config,
        })
    }

    pub fn all_imports(&self) -> impl Iterator<Item = &ImportModule> {
        self.imports.iter().chain(self.delay_imports.iter())
    }

    pub fn import_symbol_count(&self) -> usize {
        self.all_imports().map(|m| m.symbols.len()).sum()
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

fn add_rva(rva: u32, offset: u32) -> Result<u32, PeError> {
    rva.checked_add(offset).ok_or_else(|| PeError::InvalidStructure("RVA arithmetic overflow".into()))
}

fn read_cstr_at_rva(
    data: &[u8], header_size: u32, sections: &[SectionHeader], rva: u32,
) -> Result<String, PeError> {
    let off = rva_to_offset(header_size, sections, rva, 1, data.len())?;
    let remaining = if rva < header_size {
        (header_size - rva) as usize
    } else {
        sections.iter().find_map(|sec| {
            rva.checked_sub(sec.rva).filter(|&rel| rel < sec.raw_size)
                .map(|rel| (sec.raw_size - rel) as usize)
        }).ok_or(PeError::InvalidRva(rva))?
    };
    let end = off.checked_add(remaining).filter(|&end| end <= data.len()).ok_or(PeError::InvalidRva(rva))?;
    let slice = &data[off..end];
    let nul = slice.iter().position(|&b| b == 0)
        .ok_or_else(|| PeError::InvalidStructure(format!("unterminated string at RVA 0x{rva:X}")))?;
    let bytes = &slice[..nul];
    if !bytes.is_ascii() {
        return Err(PeError::InvalidStructure("non-ASCII PE import/export name".into()));
    }
    Ok(String::from_utf8(bytes.to_vec()).expect("ASCII was validated"))
}

fn parse_thunks(
    data: &[u8], header_size: u32, sections: &[SectionHeader], lookup: u32, iat: u32,
) -> Result<Vec<ImportSymbol>, PeError> {
    if lookup == 0 || iat == 0 { return Err(PeError::InvalidStructure("missing import thunk table".into())); }
    let mut symbols = Vec::new();
    // The file bounds the possible entries. Every slot is independently range checked.
    for j in 0..=data.len() / 8 {
        let displacement = u32::try_from(j.checked_mul(8).ok_or(PeError::InvalidRva(lookup))?)
            .map_err(|_| PeError::InvalidRva(lookup))?;
        let off = rva_to_offset(header_size, sections, add_rva(lookup, displacement)?, 8, data.len())?;
        let thunk = read_u64(data, off)?;
        if thunk == 0 { return Ok(symbols); }
        let iat_rva = add_rva(iat, displacement)?;
        if thunk & (1u64 << 63) != 0 {
            if thunk & 0x7fff_ffff_ffff_0000 != 0 {
                return Err(PeError::InvalidStructure("invalid ordinal thunk reserved bits".into()));
            }
            symbols.push(ImportSymbol::Ordinal { ordinal: thunk as u16, iat_rva });
        } else {
            let name_rva = u32::try_from(thunk).map_err(|_| PeError::InvalidStructure("invalid import name RVA".into()))?;
            rva_to_offset(header_size, sections, name_rva, 2, data.len())?;
            let name = read_cstr_at_rva(data, header_size, sections, add_rva(name_rva, 2)?)?;
            if name.is_empty() { return Err(PeError::InvalidStructure("empty import name".into())); }
            symbols.push(ImportSymbol::Named { name, iat_rva });
        }
    }
    Err(PeError::InvalidStructure("unterminated import thunk table".into()))
}

fn parse_imports(
    data: &[u8], header_size: u32, sections: &[SectionHeader], dir: DataDirectory,
) -> Result<Vec<ImportModule>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(Vec::new()); }
    if dir.size < 20 { return Err(PeError::InvalidStructure("partial import descriptor".into())); }
    rva_to_offset(header_size, sections, dir.rva, dir.size as usize, data.len())?;
    let mut modules = Vec::new();
    for i in 0..dir.size / 20 {
        let off = rva_to_offset(header_size, sections, add_rva(dir.rva, i * 20)?, 20, data.len())?;
        if data[off..off + 20].iter().all(|&b| b == 0) { return Ok(modules); }
        let oft = read_u32(data, off)?;
        let ft = read_u32(data, off + 16)?;
        let dll = read_cstr_at_rva(data, header_size, sections, read_u32(data, off + 12)?)?;
        let symbols = parse_thunks(data, header_size, sections, if oft == 0 { ft } else { oft }, ft)?;
        modules.push(ImportModule { dll, symbols });
    }
    Err(PeError::InvalidStructure("unterminated import descriptor table".into()))
}

fn parse_delay_imports(
    data: &[u8], header_size: u32, sections: &[SectionHeader], dir: DataDirectory,
) -> Result<Vec<ImportModule>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(Vec::new()); }
    if dir.size < 32 { return Err(PeError::InvalidStructure("partial delay import descriptor".into())); }
    rva_to_offset(header_size, sections, dir.rva, dir.size as usize, data.len())?;
    let mut modules = Vec::new();
    for i in 0..dir.size / 32 {
        let off = rva_to_offset(header_size, sections, add_rva(dir.rva, i * 32)?, 32, data.len())?;
        if data[off..off + 32].iter().all(|&b| b == 0) { return Ok(modules); }
        if read_u32(data, off)? != 1 {
            return Err(PeError::UnsupportedFormat("PE32+ delay imports require RVA attributes (dlattrRva)".into()));
        }
        let dll = read_cstr_at_rva(data, header_size, sections, read_u32(data, off + 4)?)?;
        let symbols = parse_thunks(data, header_size, sections, read_u32(data, off + 16)?, read_u32(data, off + 12)?)?;
        modules.push(ImportModule { dll, symbols });
    }
    Err(PeError::InvalidStructure("unterminated delay import descriptor table".into()))
}

fn parse_exports(
    data: &[u8], header_size: u32, sections: &[SectionHeader], dir: DataDirectory,
) -> Result<Vec<ExportSymbol>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(Vec::new()); }
    if dir.size < 40 { return Err(PeError::InvalidStructure("partial export directory".into())); }
    let off = rva_to_offset(header_size, sections, dir.rva, 40, data.len())?;
    let ordinal_base = read_u32(data, off + 16)?;
    let num_functions = read_u32(data, off + 20)?;
    let num_names = read_u32(data, off + 24)?;
    let funcs_rva = read_u32(data, off + 28)?;
    let names_rva = read_u32(data, off + 32)?;
    let ords_rva = read_u32(data, off + 36)?;
    if num_names as usize > data.len() / 2 || num_functions as usize > data.len() / 4 {
        return Err(PeError::InvalidStructure("export counts exceed function table/file".into()));
    }
    let mut names = std::collections::BTreeMap::new();
    for i in 0..num_names {
        let n = rva_to_offset(header_size, sections, add_rva(names_rva, i * 4)?, 4, data.len())?;
        let o = rva_to_offset(header_size, sections, add_rva(ords_rva, i * 2)?, 2, data.len())?;
        let ordinal_index = read_u16(data, o)? as u32;
        if ordinal_index >= num_functions { return Err(PeError::InvalidStructure("export ordinal index out of range".into())); }
        let name = read_cstr_at_rva(data, header_size, sections, read_u32(data, n)?)?;
        names.entry(ordinal_index).or_insert_with(Vec::new).push(name);
    }
    let mut exports = Vec::new();
    let dir_end = add_rva(dir.rva, dir.size)?;
    for i in 0..num_functions {
        let f = rva_to_offset(header_size, sections, add_rva(funcs_rva, i * 4)?, 4, data.len())?;
        let rva = read_u32(data, f)?;
        if rva == 0 { continue; }
        let ordinal = ordinal_base.checked_add(i).ok_or_else(|| PeError::InvalidStructure("export ordinal overflow".into()))?;
        let forwarder = if rva >= dir.rva && rva < dir_end {
            let name = read_cstr_at_rva(data, header_size, sections, rva)?;
            if rva as u64 + name.len() as u64 + 1 > dir_end as u64 || !name.contains('.') {
                return Err(PeError::InvalidStructure("invalid export forwarder".into()));
            }
            Some(name)
        } else { None };
        let export_names = names.remove(&i).unwrap_or_else(|| vec![String::new()]);
        for name in export_names { exports.push(ExportSymbol { name, ordinal, rva, forwarder: forwarder.clone() }); }
    }
    Ok(exports)
}

fn parse_relocations(
    data: &[u8], header_size: u32, sections: &[SectionHeader], dir: DataDirectory,
) -> Result<Vec<RelocationEntry>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(Vec::new()); }
    let mut relocs = Vec::new();
    let mut cursor = 0u32;
    while cursor < dir.size {
        if dir.size - cursor < 8 { return Err(PeError::InvalidStructure("partial relocation header".into())); }
        let block = add_rva(dir.rva, cursor)?;
        let off = rva_to_offset(header_size, sections, block, 8, data.len())?;
        let page_rva = read_u32(data, off)?;
        let size = read_u32(data, off + 4)?;
        if size < 8 || size % 2 != 0 || size > dir.size - cursor {
            return Err(PeError::InvalidStructure("invalid relocation block size".into()));
        }
        for i in 0..(size - 8) / 2 {
            let off = rva_to_offset(header_size, sections, add_rva(block, 8 + i * 2)?, 2, data.len())?;
            let raw = read_u16(data, off)?;
            let kind = match raw >> 12 { 0 => RelocationKind::Absolute, 3 => RelocationKind::HighLow, 10 => RelocationKind::Dir64, other => RelocationKind::Unknown(other as u8) };
            if kind != RelocationKind::Absolute { relocs.push(RelocationEntry { rva: add_rva(page_rva, u32::from(raw & 0xfff))?, kind }); }
        }
        cursor += size;
    }
    Ok(relocs)
}

fn parse_tls(
    data: &[u8],
    header_size: u32,
    image_base: u64,
    image_size: u32,
    sections: &[SectionHeader],
    dir: DataDirectory,
) -> Result<Option<TlsDirectory>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(None); }
    if dir.size < 40 { return Err(PeError::InvalidStructure("partial TLS directory".into())); }
    let off = rva_to_offset(header_size, sections, dir.rva, 40, data.len())?;
    let mut tls = TlsDirectory {
        start_address_of_raw_data: read_u64(data, off)?,
        end_address_of_raw_data: read_u64(data, off + 8)?,
        address_of_index: read_u64(data, off + 16)?,
        address_of_callbacks: read_u64(data, off + 24)?,
        size_of_zero_fill: read_u32(data, off + 32)?,
        characteristics: read_u32(data, off + 36)?,
        callback_rvas: Vec::new(),
    };
    if tls.end_address_of_raw_data < tls.start_address_of_raw_data {
        return Err(PeError::InvalidStructure("TLS template has a reversed VA range".into()));
    }
    let template_size = tls.end_address_of_raw_data - tls.start_address_of_raw_data;
    if tls.start_address_of_raw_data != 0 || tls.end_address_of_raw_data != 0 {
        let start = image_va_to_rva(tls.start_address_of_raw_data, template_size, image_base, image_size, "TLS template")?;
        if template_size != 0 {
            rva_to_offset(header_size, sections, start, template_size as usize, data.len())?;
        }
    }
    template_size.checked_add(tls.size_of_zero_fill as u64)
        .filter(|size| *size <= u32::MAX as u64)
        .ok_or_else(|| PeError::InvalidStructure("TLS template plus zero-fill exceeds the PE address space".into()))?;
    if tls.address_of_index != 0 {
        let index = image_va_to_rva(tls.address_of_index, 4, image_base, image_size, "TLS index")?;
        if !sections.iter().any(|section| section.is_writable() && index >= section.rva
            && index as u64 + 4 <= section.rva as u64 + section.mapped_size() as u64)
        {
            return Err(PeError::InvalidStructure("TLS index is outside writable image data".into()));
        }
    } else if template_size != 0 || tls.size_of_zero_fill != 0 {
        return Err(PeError::InvalidStructure("TLS data has no address for its loader-assigned index".into()));
    }
    if tls.address_of_callbacks != 0 {
        let mut cursor = image_va_to_rva(tls.address_of_callbacks, 8, image_base, image_size, "TLS callback array")?;
        loop {
            // Each read is limited to file-backed image bytes. Missing terminators
            // therefore fail at the section boundary without an unbounded walk.
            let entry = rva_to_offset(header_size, sections, cursor, 8, data.len())?;
            let callback = read_u64(data, entry)?;
            if callback == 0 { break; }
            let target = image_va_to_rva(callback, 1, image_base, image_size, "TLS callback")?;
            if !sections.iter().any(|section| section.is_executable() && target >= section.rva
                && (target as u64) < section.rva as u64 + section.mapped_size() as u64)
            {
                return Err(PeError::InvalidStructure("TLS callback is outside executable image data".into()));
            }
            tls.callback_rvas.push(target);
            cursor = cursor.checked_add(8).ok_or_else(|| PeError::InvalidStructure("TLS callback array overflows RVA".into()))?;
        }
    }
    Ok(Some(tls))
}

fn image_va_to_rva(va: u64, size: u64, image_base: u64, image_size: u32, label: &str) -> Result<u32, PeError> {
    let rva = va.checked_sub(image_base)
        .filter(|rva| rva.checked_add(size).is_some_and(|end| end <= image_size as u64))
        .ok_or_else(|| PeError::InvalidStructure(format!("{label} VA range is outside the image")))?;
    u32::try_from(rva).map_err(|_| PeError::InvalidStructure(format!("{label} exceeds the PE RVA range")))
}

fn parse_load_config(
    data: &[u8], header_size: u32, image_base: u64, image_size: u32,
    sections: &[SectionHeader], dir: DataDirectory,
) -> Result<Option<LoadConfigDirectory>, PeError> {
    if dir.rva == 0 && dir.size == 0 { return Ok(None); }
    if dir.size < 4 { return Err(PeError::InvalidStructure("partial load configuration header".into())); }
    let off = rva_to_offset(header_size, sections, dir.rva, dir.size as usize, data.len())?;
    let size = read_u32(data, off)?;
    if size < 4 || size > dir.size {
        return Err(PeError::InvalidStructure("load configuration Size exceeds its data directory or omits the header".into()));
    }
    let field_u64 = |offset: usize| -> Result<Option<u64>, PeError> {
        if offset + 8 <= size as usize { Ok(Some(read_u64(data, off + offset)?)) } else { Ok(None) }
    };
    let config = LoadConfigDirectory {
        size,
        security_cookie: field_u64(88)?,
        guard_cf_check_function_pointer: field_u64(112)?,
        guard_cf_dispatch_function_pointer: field_u64(120)?,
        guard_cf_function_table: field_u64(128)?,
        guard_cf_function_count: field_u64(136)?,
        guard_flags: if size >= 148 { Some(read_u32(data, off + 144)?) } else { None },
        guard_eh_continuation_table: field_u64(264)?,
        guard_eh_continuation_count: field_u64(272)?,
    };
    // These are addresses of image data slots, not direct function addresses.
    for (label, pointer) in [
        ("security cookie", config.security_cookie),
        ("CFG check pointer", config.guard_cf_check_function_pointer),
        ("CFG dispatch pointer", config.guard_cf_dispatch_function_pointer),
    ] {
        if let Some(pointer) = pointer.filter(|value| *value != 0) {
            let rva = image_va_to_rva(pointer, 8, image_base, image_size, label)?;
            if !sections.iter().any(|section| rva >= section.rva
                && rva as u64 + 8 <= section.rva as u64 + section.mapped_size() as u64)
            {
                return Err(PeError::InvalidStructure(format!("{label} is outside mapped image sections")));
            }
        }
    }
    for (label, table, count, stride) in [
        ("CFG function table", config.guard_cf_function_table, config.guard_cf_function_count,
            4 + ((config.guard_flags.unwrap_or(0) >> 28) & 0xF) as u64),
        ("EH continuation table", config.guard_eh_continuation_table, config.guard_eh_continuation_count, 4),
    ] {
        if let (Some(table), Some(count)) = (table, count) {
            if count != 0 {
                let bytes = count.checked_mul(stride).ok_or_else(|| PeError::InvalidStructure(format!("{label} size overflows")))?;
                let rva = image_va_to_rva(table, bytes, image_base, image_size, label)?;
                rva_to_offset(header_size, sections, rva, bytes as usize, data.len())?;
            } else if table != 0 {
                image_va_to_rva(table, 0, image_base, image_size, label)?;
            }
        }
    }
    Ok(Some(config))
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

    fn with_tls_metadata() -> Vec<u8> {
        let mut raw = build_synthetic_pe32_plus();
        let tls_dir = 0x98 + 112 + 9 * 8;
        raw[tls_dir..tls_dir + 4].copy_from_slice(&0x20A0u32.to_le_bytes());
        raw[tls_dir + 4..tls_dir + 8].copy_from_slice(&40u32.to_le_bytes());
        // TLS index is writable; the initialized template and callback array are
        // in this same synthetic section. Callback targets are in .text.
        let data_characteristics = 0x98 + 240 + 40 + 36;
        raw[data_characteristics..data_characteristics + 4]
            .copy_from_slice(&(IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE).to_le_bytes());
        for (offset, value) in [(0, 0x14000_20D0u64), (8, 0x14000_20D8), (16, 0x14000_20D8), (24, 0x14000_20E0)] {
            raw[0x6A0 + offset..0x6A8 + offset].copy_from_slice(&value.to_le_bytes());
        }
        raw[0x6C0..0x6C4].copy_from_slice(&16u32.to_le_bytes());
        raw[0x6D0..0x6D8].copy_from_slice(&0x0123_4567_89AB_CDEFu64.to_le_bytes());
        raw[0x6E0..0x6E8].copy_from_slice(&0x14000_1000u64.to_le_bytes());
        raw[0x6E8..0x6F0].copy_from_slice(&0x14000_1010u64.to_le_bytes());
        raw
    }

    #[test]
    fn tls_inspection_counts_callbacks_without_executing_them() {
        let pe = PeImage::parse(&with_tls_metadata()).unwrap();
        let tls = pe.tls.unwrap();
        assert_eq!(tls.callback_rvas, [0x1000, 0x1010]);
        assert_eq!(tls.end_address_of_raw_data - tls.start_address_of_raw_data, 8);
        assert_eq!(tls.size_of_zero_fill, 16);
    }

    #[test]
    fn tls_rejects_out_of_image_callbacks_and_unterminated_tables() {
        let mut raw = with_tls_metadata();
        raw[0x6E0..0x6E8].copy_from_slice(&0x14000_5000u64.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());

        let mut raw = with_tls_metadata();
        raw[0x6B8..0x6C0].copy_from_slice(&0x14000_21F8u64.to_le_bytes());
        raw[0x7F8..0x800].copy_from_slice(&0x14000_1000u64.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());

        let mut raw = with_tls_metadata();
        raw[0x6A8..0x6B0].copy_from_slice(&0x14000_20C0u64.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());
    }

    fn with_load_configuration(size: u32) -> Vec<u8> {
        let mut raw = build_synthetic_pe32_plus();
        let dir = 0x98 + 112 + 10 * 8;
        raw[dir..dir + 4].copy_from_slice(&0x20A0u32.to_le_bytes());
        raw[dir + 4..dir + 8].copy_from_slice(&size.to_le_bytes());
        raw[0x6A0..0x6A4].copy_from_slice(&size.to_le_bytes());
        raw
    }

    #[test]
    fn load_configuration_distinguishes_cookie_from_cfg_and_absent_fields() {
        let mut raw = with_load_configuration(312);
        raw[0x6F8..0x700].copy_from_slice(&0x14000_21E0u64.to_le_bytes());
        raw[0x710..0x718].copy_from_slice(&0x14000_21E8u64.to_le_bytes());
        raw[0x718..0x720].copy_from_slice(&0x14000_21F0u64.to_le_bytes());
        let pe = PeImage::parse(&raw).unwrap();
        let config = pe.load_config.unwrap();
        assert_eq!(config.security_cookie, Some(0x14000_21E0));
        assert_eq!(config.guard_cf_check_function_pointer, Some(0x14000_21E8));
        assert_eq!(config.guard_flags, Some(0));
        assert_eq!(config.guard_cf_function_count, Some(0));
        assert_eq!(config.guard_eh_continuation_count, Some(0));
        assert_eq!(pe.dll_characteristics & 0x4000, 0);

        let config = PeImage::parse(&with_load_configuration(96)).unwrap().load_config.unwrap();
        assert_eq!(config.security_cookie, Some(0));
        assert_eq!(config.guard_cf_check_function_pointer, None);
        assert_eq!(config.guard_flags, None);
    }

    #[test]
    fn load_configuration_checks_declared_size_and_cfg_table_stride() {
        let mut raw = with_load_configuration(312);
        raw[0x6A0..0x6A4].copy_from_slice(&320u32.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());

        let mut raw = with_load_configuration(312);
        raw[0x720..0x728].copy_from_slice(&0x14000_21F8u64.to_le_bytes());
        raw[0x728..0x730].copy_from_slice(&2u64.to_le_bytes());
        // Two entries need ten bytes (four-byte RVA plus one extra byte each),
        // while the fixture has only eight bytes before its section boundary.
        raw[0x730..0x734].copy_from_slice(&0x1000_0400u32.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());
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
    #[test]
    fn rejects_malformed_extents_without_integer_wrap_or_partial_parse() {
        let mut raw = build_synthetic_pe32_plus();
        raw[0x604..0x608].copy_from_slice(&1u32.to_le_bytes());
        raw[0x600..0x604].copy_from_slice(&0xffff_fffcu32.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());
        let mut raw = build_synthetic_pe32_plus();
        raw[0x804..0x808].copy_from_slice(&14u32.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());
        let mut raw = build_synthetic_pe32_plus();
        let second_section_rva = 0x98 + 240 + 40 + 12;
        raw[second_section_rva..second_section_rva + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        assert!(PeImage::parse(&raw).is_err());
    }

    #[test]
    fn parses_delay_imports_for_dependency_and_contract_checks() {
        let mut raw = build_synthetic_pe32_plus();
        let dir = 0x98 + 112 + 13 * 8;
        raw[dir..dir + 4].copy_from_slice(&0x2100u32.to_le_bytes());
        raw[dir + 4..dir + 8].copy_from_slice(&64u32.to_le_bytes());
        for (off, value) in [(0x700, 1u32), (0x704, 0x2180), (0x70c, 0x2160), (0x710, 0x2140)] {
            raw[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[0x740..0x748].copy_from_slice(&0x21a0u64.to_le_bytes());
        let dll = b"gta6_runtime.dll\0";
        raw[0x780..0x780 + dll.len()].copy_from_slice(dll);
        raw[0x7a2..0x7a9].copy_from_slice(b"Hidden\0");
        let pe = PeImage::parse(&raw).unwrap();
        assert_eq!(pe.delay_imports[0].dll, "gta6_runtime.dll");
        assert_eq!(pe.import_symbol_count(), 2);
        let report = crate::platform::contracts::audit_pe_imports(&pe);
        assert_eq!(report.total_modules, 2);
        assert!(crate::platform::contracts::validate_execution_contracts(&report).is_err());
    }

    #[test]
    fn retains_export_forwarder_dependencies() {
        let mut raw = build_synthetic_pe32_plus();
        let dir = 0x98 + 112;
        raw[dir..dir + 4].copy_from_slice(&0x2100u32.to_le_bytes());
        raw[dir + 4..dir + 8].copy_from_slice(&0xd0u32.to_le_bytes());
        for (off, value) in [(0x710, 1u32), (0x714, 1), (0x718, 1), (0x71c, 0x2130), (0x720, 0x2140), (0x724, 0x2150), (0x730, 0x2180), (0x740, 0x2160)] {
            raw[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[0x760..0x768].copy_from_slice(b"Forward\0");
        let target = b"gta6_runtime.Hidden\0";
        raw[0x780..0x780 + target.len()].copy_from_slice(target);
        let pe = PeImage::parse(&raw).unwrap();
        assert_eq!(pe.exports[0].forwarder.as_deref(), Some("gta6_runtime.Hidden"));
    }

    #[test]
    fn every_truncated_fixture_returns_without_panicking() {
        let raw = build_synthetic_pe32_plus();
        for end in 0..raw.len() {
            assert!(std::panic::catch_unwind(|| PeImage::parse(&raw[..end])).is_ok(), "panic at truncation {end}");
        }
    }

}
