//! Xbox DirectStorage (`XCRDAPI.dll` -> `DStorageGetFactory`) & Official DirectStorage 1.4.0
//! (`reference/sdk/DirectStorage/include/dstorage.h` & `dstorageerr.h`) interface.
//!
//! Aligns enum sizes and constants strictly with Microsoft DirectStorage 1.4.0 (`DSTORAGE_SDK_VERSION = 400`):
//! - `DSTORAGE_REQUEST_SOURCE_TYPE` (`u64`) and `DSTORAGE_REQUEST_DESTINATION_TYPE` (`u64`)
//! - `DSTORAGE_COMPRESSION_FORMAT` (`None`, `GDeflate`, `Zstd`, custom Xbox `0x80+`)
//! - `DSTORAGE_GACL_SHUFFLE_TRANSFORM_TYPE` (`None`, `Bc1`, `Bc3`, `Bc4`, `Bc5`, `Bc7`)
//! - Full `dstorageerr.h` HRESULT decoding
//! - Real `XCRDAPI.dll!DStorageGetFactory` COM IID-inspecting bridge that loads verified official
//!   `dstoragecore.dll` + `dstorage.dll` and reports exact COM IID diagnostics when the Scarlett
//!   engine requests console-specific `IDStorageFactoryX*` vs desktop `IDStorageFactory`/`IDStorageFactory1`.

use crate::streaming::{ReadRequest, StreamError, StreamPriority, StreamTicket, StreamingEngine};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

pub const DSTORAGE_SDK_VERSION: u32 = 400;
pub const DSTORAGE_MIN_QUEUE_CAPACITY: u16 = 0x80;
pub const DSTORAGE_MAX_QUEUE_CAPACITY: u16 = 0x2000;

/// Official desktop `IDStorageFactory` IID (`dstorage.h`).
pub const IID_IDSTORAGE_FACTORY: [u8; 16] = [
    0x0c, 0xea, 0x24, 0x69, 0xcd, 0xc3, 0x26, 0x48, 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1,
];

/// Official desktop `IDStorageFactory1` IID (`dstorage.h`, DirectStorage 1.4.0).
pub const IID_IDSTORAGE_FACTORY1: [u8; 16] = [
    0x7e, 0xa1, 0x0d, 0x1e, 0xd9, 0xb6, 0x17, 0x4c, 0x91, 0xb0, 0xe5, 0x7a, 0xe9, 0xbd, 0xa1, 0x2e,
];

/// Official desktop `IDStorageCustomDecompressionQueue` IID (`dstorage.h`).
pub const IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE: [u8; 16] = [
    0x2f, 0x9b, 0x17, 0x97, 0x21, 0x2c, 0xca, 0x49, 0x82, 0x91, 0x4e, 0x1b, 0xf4, 0xa1, 0x60, 0xdf,
];

/// Official desktop `IDStorageCustomDecompressionQueue1` IID (`dstorage.h`).
pub const IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE1: [u8; 16] = [
    0x69, 0x14, 0xd7, 0x0d, 0x5f, 0x56, 0x2d, 0x48, 0xa9, 0x04, 0x9b, 0x40, 0x41, 0xbd, 0x95, 0xbe,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i8)]
pub enum DStoragePriority {
    Low = -1,
    Normal = 0,
    High = 1,
    Realtime = 2,
}

impl From<DStoragePriority> for StreamPriority {
    fn from(value: DStoragePriority) -> Self {
        match value {
            DStoragePriority::Low => StreamPriority::Background,
            DStoragePriority::Normal => StreamPriority::Normal,
            DStoragePriority::High => StreamPriority::High,
            DStoragePriority::Realtime => StreamPriority::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DStorageCompressionFormat {
    None = 0,
    GDeflate = 1,
    Zstd = 2,
    Custom0 = 0x80,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DStorageGaclShuffleTransform {
    None = 0,
    Bc1 = 1,
    Bc3 = 2,
    Bc4 = 3,
    Bc5 = 4,
    Bc7 = 5,
}

/// Official `DSTORAGE_REQUEST_SOURCE_TYPE : UINT64` (`dstorage.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DStorageRequestSourceType {
    File = 0,
    Memory = 1,
}

/// Official `DSTORAGE_REQUEST_DESTINATION_TYPE : UINT64` (`dstorage.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DStorageRequestDestinationType {
    Memory = 0,
    Buffer = 1,
    TextureRegion = 2,
    MultipleSubresources = 3,
    Tiles = 4,
    MultipleSubresourcesRange = 5,
}

/// Decode official Microsoft DirectStorage `dstorageerr.h` and common Win32/COM HRESULTs.
pub fn decode_dstorage_hresult(hr: u32) -> &'static str {
    match hr {
        0x0000_0000 => "S_OK",
        0x8000_4001 => "E_NOTIMPL (check dstoragecore.dll presence or BypassIO/OS support)",
        0x8000_4002 => "E_NOINTERFACE (requested COM IID not exposed by desktop dstorage.dll)",
        0x8007_0057 => "E_INVALIDARG",
        0x8924_0001 => "E_DSTORAGE_ALREADYRUNNING",
        0x8924_0002 => "E_DSTORAGE_NOTRUNNING",
        0x8924_0003 => "E_DSTORAGE_INVALIDCLUSTERFACTOR",
        0x8924_0004 => "E_DSTORAGE_NTSTATUS_ERROR",
        0x8924_0005 => "E_DSTORAGE_INVALIDSWIZZLEMODE",
        0x8924_0006 => "E_DSTORAGE_INVALIDREQUESTSIZE",
        0x8924_0007 => "E_DSTORAGE_INVALIDPRIORITY",
        0x8924_0008 => "E_DSTORAGE_INVALIDQUEUECAPACITY",
        0x8924_0009 => "E_DSTORAGE_XVDNOTREGISTERED",
        0x8924_000A => "E_DSTORAGE_UNSUPPORTEDFILE",
        0x8924_000B => "E_DSTORAGE_INVALIDBCPACKMODE",
        0x8924_000C => "E_DSTORAGE_INVALIDINTERMEDIATESIZE",
        0x8924_000D => "E_DSTORAGE_SYSTEMNOTSUPPORTED",
        0x8924_0010 => "E_DSTORAGE_STAGING_BUFFER_LOCKED",
        0x8924_0011 => "E_DSTORAGE_INVALID_STAGING_BUFFER_SIZE",
        0x8924_0012 => "E_DSTORAGE_STAGING_BUFFER_TOO_SMALL",
        0x8924_0013 => "E_DSTORAGE_INVALID_FENCE",
        0x8924_0014 => "E_DSTORAGE_INVALID_STATUS_ARRAY",
        0x8924_0015 => "E_DSTORAGE_INVALID_MEMORY_QUEUE_PRIORITY",
        0x8924_0020 => "E_DSTORAGE_DECOMPRESSION_ERROR",
        0x8924_0021 => "E_DSTORAGE_ZLIB_BADHEADER",
        0x8924_0022 => "E_DSTORAGE_ZLIB_BADDATA",
        0x8924_0023 => "E_DSTORAGE_ZLIB_PARITY_FAIL",
        0x8924_0024 => "E_DSTORAGE_BCPACK_BADHEADER",
        0x8924_0025 => "E_DSTORAGE_BCPACK_BADDATA",
        0x8924_0026 => "E_DSTORAGE_DECRYPTION_ERROR",
        0x8924_0027 => "E_DSTORAGE_PASSTHROUGH_ERROR",
        0x8924_0028 => "E_DSTORAGE_FILE_TOO_FRAGMENTED",
        0x8924_0029 => "E_DSTORAGE_COMPRESSED_DATA_TOO_LARGE",
        0x8924_0030 => "E_DSTORAGE_INVALID_DESTINATION_TYPE",
        0x8924_0031 => "E_DSTORAGE_INVALID_SOURCE_TYPE",
        0x8924_0032 => "E_DSTORAGE_INVALID_COMPRESSION_FORMAT",
        0x8924_0039 => "E_DSTORAGE_END_OF_FILE",
        0x8924_003A => "E_DSTORAGE_REQUEST_TOO_LARGE",
        0x8924_003B => "E_DSTORAGE_ACCESS_VIOLATION",
        0x8924_003C => "E_DSTORAGE_UNSUPPORTED_FILE",
        0x8924_003D => "E_DSTORAGE_FILE_NOT_OPEN",
        0x8924_003E => "E_DSTORAGE_RESERVED_FIELDS",
        0x8924_003F => "E_DSTORAGE_INVALID_BCPACK_MODE",
        0x8924_0040 => "E_DSTORAGE_INVALID_SWIZZLE_MODE",
        0x8924_0041 => "E_DSTORAGE_INCOMPLETE_DESTINATION",
        0x8924_0042 => "E_DSTORAGE_ZSTD_ERROR",
        _ => "UNKNOWN_DSTORAGE_HRESULT",
    }
}

/// Format a 16-byte Windows COM GUID in canonical `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` form.
pub fn format_guid(bytes: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let d2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let d3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        d1, d2, d3, bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Classify a requested DirectStorage COM IID.
pub fn identify_dstorage_iid(guid_bytes: &[u8; 16]) -> &'static str {
    if guid_bytes == &IID_IDSTORAGE_FACTORY {
        "IDStorageFactory (Desktop)"
    } else if guid_bytes == &IID_IDSTORAGE_FACTORY1 {
        "IDStorageFactory1 (Desktop 1.4.0)"
    } else if guid_bytes == &IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE {
        "IDStorageCustomDecompressionQueue (Desktop)"
    } else if guid_bytes == &IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE1 {
        "IDStorageCustomDecompressionQueue1 (Desktop)"
    } else {
        "Unknown/Scarlett IDStorageFactoryX* IID"
    }
}

static DSTORAGE_SEARCH_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

pub fn set_dstorage_search_dir(dir: Option<PathBuf>) {
    let lock = DSTORAGE_SEARCH_DIR.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = lock.lock() {
        *g = dir;
    }
}

#[derive(Debug, Clone)]
pub struct DStorageQueueDesc {
    pub source_type: DStorageRequestSourceType,
    pub capacity: u16,
    pub priority: DStoragePriority,
    pub compression_format: DStorageCompressionFormat,
    pub uses_gacl_shuffle: bool,
    pub name: String,
}

#[derive(Debug, Clone)]
pub enum DStorageSource {
    File { path: PathBuf, offset: u64, size: u32 },
    Memory(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct DStorageRequest {
    pub source: DStorageSource,
    pub compression: DStorageCompressionFormat,
    pub gacl_transform: DStorageGaclShuffleTransform,
    pub uncompressed_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DStorageError {
    QueueFull,
    UnsupportedCompression(DStorageCompressionFormat),
    Stream(StreamError),
}

impl fmt::Display for DStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => write!(f, "DirectStorage queue capacity exceeded"),
            Self::UnsupportedCompression(fmt) => {
                write!(
                    f,
                    "compression format {fmt:?} requires official desktop DirectStorage decompression backend"
                )
            }
            Self::Stream(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DStorageError {}

pub enum DStorageCompletion {
    Immediate(Vec<u8>),
    Async(StreamTicket),
}

impl DStorageCompletion {
    pub fn wait(self) -> Result<Vec<u8>, DStorageError> {
        match self {
            Self::Immediate(v) => Ok(v),
            Self::Async(t) => t.wait().map_err(DStorageError::Stream),
        }
    }
}

/// Independent DirectStorage-compatible software submission queue backed by `StreamingEngine`.
pub struct SoftwareDStorageQueue {
    desc: DStorageQueueDesc,
    pending: Vec<DStorageRequest>,
    submitted_count: u64,
}

impl SoftwareDStorageQueue {
    pub fn create(desc: DStorageQueueDesc) -> Self {
        Self {
            desc,
            pending: Vec::new(),
            submitted_count: 0,
        }
    }

    pub fn desc(&self) -> &DStorageQueueDesc {
        &self.desc
    }

    pub fn enqueue_request(&mut self, req: DStorageRequest) -> Result<(), DStorageError> {
        if self.pending.len() >= usize::from(self.desc.capacity.max(1)) {
            return Err(DStorageError::QueueFull);
        }
        if req.compression != DStorageCompressionFormat::None {
            return Err(DStorageError::UnsupportedCompression(req.compression));
        }
        self.pending.push(req);
        Ok(())
    }

    /// Submit all queued requests to the multi-threaded streaming engine.
    pub fn submit(
        &mut self,
        engine: &StreamingEngine,
    ) -> Result<Vec<DStorageCompletion>, DStorageError> {
        let mut completions = Vec::with_capacity(self.pending.len());
        let prio: StreamPriority = self.desc.priority.into();
        for req in self.pending.drain(..) {
            match req.source {
                DStorageSource::File { path, offset, size } => {
                    let ticket = engine
                        .submit(ReadRequest {
                            path,
                            offset,
                            length: size as usize,
                            priority: prio,
                        })
                        .map_err(DStorageError::Stream)?;
                    completions.push(DStorageCompletion::Async(ticket));
                }
                DStorageSource::Memory(bytes) => {
                    completions.push(DStorageCompletion::Immediate(bytes));
                }
            }
            self.submitted_count += 1;
        }
        Ok(completions)
    }

    pub fn submitted_count(&self) -> u64 {
        self.submitted_count
    }
}

/// C ABI bridge for `XCRDAPI.dll!DStorageGetFactory`.
pub mod abi {
    use super::*;
    use std::ffi::c_void;

    const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
    const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;

    /// Intercept `XCRDAPI.dll!DStorageGetFactory(REFIID riid, void** ppv)`:
    /// - Logs the exact requested IID (`IDStorageFactory` / `IDStorageFactory1` vs Xbox `IDStorageFactoryX*`).
    /// - Forwards desktop IIDs directly to official verified `dstoragecore.dll` + `dstorage.dll`.
    /// - Returns `E_NOINTERFACE` honestly (with exact GUID diagnostic) if an unverified Scarlett-only
    ///   COM vtable IID is requested instead of handing back an incompatible desktop vtable pointer.
    pub unsafe extern "system" fn dstorage_get_factory(
        riid: *const [u8; 16],
        ppv: *mut *mut c_void,
    ) -> i32 {
        if riid.is_null() || ppv.is_null() {
            return E_INVALIDARG;
        }
        unsafe { *ppv = std::ptr::null_mut() };

        let guid = unsafe { *riid };
        let label = identify_dstorage_iid(&guid);
        let guid_str = format_guid(&guid);

        let is_known_desktop = guid == IID_IDSTORAGE_FACTORY
            || guid == IID_IDSTORAGE_FACTORY1
            || guid == IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE
            || guid == IID_IDSTORAGE_CUSTOM_DECOMPRESSION_QUEUE1;

        if !is_known_desktop {
            eprintln!(
                "[gta-vi-native][XCRDAPI] DStorageGetFactory requested non-desktop IID {guid_str} ({label}) -> returning E_NOINTERFACE (0x80004002)"
            );
            return E_NOINTERFACE;
        }

        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use crate::streaming::verify_dll_independence;
            use windows::Win32::System::LibraryLoader::{
                AddDllDirectory, GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LoadLibraryExW, SetDllDirectoryW,
            };
            use windows::core::{PCSTR, PCWSTR};

            let search_dir = DSTORAGE_SEARCH_DIR
                .get_or_init(|| Mutex::new(None))
                .lock()
                .ok()
                .and_then(|g| g.clone());

            let load_verified = |name: &str| -> Option<windows::Win32::Foundation::HMODULE> {
                if let Some(ref dir) = search_dir {
                    let dir_w: Vec<u16> = dir
                        .to_string_lossy()
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    unsafe {
                        let _ = AddDllDirectory(PCWSTR(dir_w.as_ptr()));
                        let _ = SetDllDirectoryW(PCWSTR(dir_w.as_ptr()));
                    }
                    let full = dir.join(name);
                    if full.is_file() {
                        if verify_dll_independence(&full).is_err() {
                            return None;
                        }
                        let w: Vec<u16> = full
                            .to_string_lossy()
                            .encode_utf16()
                            .chain(std::iter::once(0))
                            .collect();
                        if let Ok(h) = unsafe {
                            LoadLibraryExW(
                                PCWSTR(w.as_ptr()),
                                None,
                                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                            )
                        } {
                            return Some(h);
                        }
                    }
                }
                let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe { LoadLibraryExW(PCWSTR(w.as_ptr()), None, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) }
                    .ok()
            };

            let _core = load_verified("dstoragecore.dll");
            let Some(ds_mod) = load_verified("dstorage.dll") else {
                eprintln!(
                    "[gta-vi-native][XCRDAPI] DStorageGetFactory({guid_str}): dstorage.dll unavailable"
                );
                return 0x8000_4001u32 as i32;
            };
            let Some(proc) =
                (unsafe { GetProcAddress(ds_mod, PCSTR(c"DStorageGetFactory".as_ptr().cast())) })
            else {
                return E_NOINTERFACE;
            };
            type PfnGetFactory = unsafe extern "system" fn(*const [u8; 16], *mut *mut c_void) -> i32;
            let get_factory: PfnGetFactory = unsafe { std::mem::transmute(proc) };
            let hr = unsafe { get_factory(riid, ppv) };
            eprintln!(
                "[gta-vi-native][XCRDAPI] DStorageGetFactory({guid_str}, {label}) -> 0x{:08X} ({})",
                hr as u32,
                decode_dstorage_hresult(hr as u32)
            );
            hr
        }

        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = (label, guid_str);
            E_NOTIMPL
        }
    }

    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "DStorageGetFactory" => Some(dstorage_get_factory as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;

    #[test]
    fn dstorage_1_4_abi_sizes_and_iid_helpers_match_official_header() {
        assert_eq!(std::mem::size_of::<DStorageRequestSourceType>(), 8);
        assert_eq!(std::mem::size_of::<DStorageRequestDestinationType>(), 8);
        assert_eq!(
            format_guid(&IID_IDSTORAGE_FACTORY),
            "{6924EA0C-C3CD-4826-B10A-F64F4ED927C1}"
        );
        assert_eq!(
            format_guid(&IID_IDSTORAGE_FACTORY1),
            "{1E0DA17E-B6D9-4C17-91B0-E57AE9BDA12E}"
        );
        assert_eq!(
            identify_dstorage_iid(&IID_IDSTORAGE_FACTORY1),
            "IDStorageFactory1 (Desktop 1.4.0)"
        );
        assert_eq!(decode_dstorage_hresult(0x8924_0042), "E_DSTORAGE_ZSTD_ERROR");
        assert!(abi::resolve_symbol("DStorageGetFactory").is_some());
    }

    #[test]
    fn dstorage_queue_submits_file_and_memory_requests_and_rejects_unimplemented_compression() {
        let mut path = std::env::temp_dir();
        path.push(format!("gta_vi_dstorage_test_{}.bin", std::process::id()));
        {
            let mut f = File::create(&path).unwrap();
            f.write_all(b"DIRECTSTORAGE_CHUNK_PAYLOAD").unwrap();
        }

        let engine = StreamingEngine::new(2);
        let mut queue = SoftwareDStorageQueue::create(DStorageQueueDesc {
            source_type: DStorageRequestSourceType::File,
            capacity: 8,
            priority: DStoragePriority::High,
            compression_format: DStorageCompressionFormat::None,
            uses_gacl_shuffle: false,
            name: "test-queue".into(),
        });

        queue
            .enqueue_request(DStorageRequest {
                source: DStorageSource::File {
                    path: path.clone(),
                    offset: 14,
                    size: 5,
                },
                compression: DStorageCompressionFormat::None,
                gacl_transform: DStorageGaclShuffleTransform::None,
                uncompressed_size: 5,
            })
            .unwrap();
        queue
            .enqueue_request(DStorageRequest {
                source: DStorageSource::Memory(b"MEM_OK".to_vec()),
                compression: DStorageCompressionFormat::None,
                gacl_transform: DStorageGaclShuffleTransform::None,
                uncompressed_size: 6,
            })
            .unwrap();

        let err = queue
            .enqueue_request(DStorageRequest {
                source: DStorageSource::Memory(vec![0; 16]),
                compression: DStorageCompressionFormat::Custom0,
                gacl_transform: DStorageGaclShuffleTransform::None,
                uncompressed_size: 16,
            })
            .expect_err("console custom compression must be explicitly rejected by software fallback");
        assert!(matches!(
            err,
            DStorageError::UnsupportedCompression(DStorageCompressionFormat::Custom0)
        ));

        let mut results = queue.submit(&engine).unwrap();
        assert_eq!(results.remove(0).wait().unwrap(), b"CHUNK");
        assert_eq!(results.remove(0).wait().unwrap(), b"MEM_OK");
        assert_eq!(queue.submitted_count(), 2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn xcrdapi_factory_rejects_unknown_scarlett_iid_with_e_nointerface() {
        let fake_scarlett_iid = [0xAAu8; 16];
        let mut out: *mut std::ffi::c_void = std::ptr::null_mut();
        let hr = unsafe { abi::dstorage_get_factory(&fake_scarlett_iid, &mut out) };
        assert_eq!(hr as u32, 0x8000_4002);
        assert!(out.is_null());
    }
}
