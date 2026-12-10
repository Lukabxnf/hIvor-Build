//! Streaming subsystem: multi-threaded priority async I/O scheduler, read-only local
//! package (`9FPR` RPF / `RDS5` TTPF) container inspector, and native Windows DirectStorage
//! (`dstoragecore.dll` + `dstorage.dll`) loader with provenance verification.

use crate::platform::pe::PeImage;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

pub const MAGIC_RPF_9FPR: [u8; 4] = *b"9FPR";
pub const MAGIC_TTPF_RDS5: [u8; 4] = *b"RDS5";

/// Forbidden third-party port runtime DLLs that must never be loaded or depended upon.
const FORBIDDEN_PORT_DLLS: &[&str] = &["gta6_runtime.dll", "gta6_native.exe", "larp.dll"];

/// Inspect a local PE DLL on disk without executing it to verify it has zero imports
/// from forbidden third-party port runtimes (such as `gta6_runtime.dll`).
pub fn verify_dll_independence(path: &Path) -> Result<(), String> {
    let (pe, _) = PeImage::from_file(path)
        .map_err(|e| format!("unable to parse PE header of '{}': {e}", path.display()))?;
    for module in &pe.imports {
        let lower = module.dll.to_ascii_lowercase();
        if FORBIDDEN_PORT_DLLS.iter().any(|&f| lower == f) {
            return Err(format!(
                "rejected tainted DLL '{}': imports forbidden runtime '{}' ({} symbols)",
                path.display(),
                module.dll,
                module.symbols.len()
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerFormat {
    Rpf9Fpr,
    TtpfRds5,
    Unknown([u8; 4]),
}

impl ContainerFormat {
    pub fn from_magic(magic: [u8; 4]) -> Self {
        match magic {
            MAGIC_RPF_9FPR => Self::Rpf9Fpr,
            MAGIC_TTPF_RDS5 => Self::TtpfRds5,
            other => Self::Unknown(other),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Rpf9Fpr => "9FPR (RPF9)".to_string(),
            Self::TtpfRds5 => "RDS5 (TTPF)".to_string(),
            Self::Unknown(m) => {
                let ascii: String = m
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                format!(
                    "Unknown('{ascii}' / {:02X} {:02X} {:02X} {:02X})",
                    m[0], m[1], m[2], m[3]
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StreamPriority {
    Background = 0,
    Normal = 1,
    High = 2,
    Critical = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    Io(String),
    QueueShutdown,
    InvalidRange,
    DirectStorageUnavailable(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "streaming I/O error: {e}"),
            Self::QueueShutdown => write!(f, "streaming engine has shut down"),
            Self::InvalidRange => write!(f, "invalid read range"),
            Self::DirectStorageUnavailable(msg) => {
                write!(f, "DirectStorage unavailable: {msg}")
            }
        }
    }
}

impl std::error::Error for StreamError {}

#[derive(Debug, Clone)]
pub struct ReadRequest {
    pub path: PathBuf,
    pub offset: u64,
    pub length: usize,
    pub priority: StreamPriority,
}

pub struct StreamTicket {
    state: Arc<(Mutex<Option<Result<Vec<u8>, StreamError>>>, Condvar)>,
}

impl StreamTicket {
    pub fn try_take(&self) -> Option<Result<Vec<u8>, StreamError>> {
        self.state.0.lock().ok()?.take()
    }

    pub fn wait(self) -> Result<Vec<u8>, StreamError> {
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().map_err(|_| StreamError::QueueShutdown)?;
        while guard.is_none() {
            guard = cv.wait(guard).map_err(|_| StreamError::QueueShutdown)?;
        }
        guard.take().unwrap_or(Err(StreamError::QueueShutdown))
    }
}

struct QueuedJob {
    seq: u64,
    req: ReadRequest,
    out: Arc<(Mutex<Option<Result<Vec<u8>, StreamError>>>, Condvar)>,
}

impl PartialEq for QueuedJob {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq && self.req.priority == other.req.priority
    }
}
impl Eq for QueuedJob {}

impl PartialOrd for QueuedJob {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueuedJob {
    fn cmp(&self, other: &Self) -> Ordering {
        self.req
            .priority
            .cmp(&other.req.priority)
            .then_with(|| other.seq.cmp(&self.seq)) // FIFO within same priority
    }
}

struct QueueShared {
    heap: BinaryHeap<QueuedJob>,
    shutdown: bool,
    next_seq: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StreamMetrics {
    pub completed_jobs: u64,
    pub bytes_read: u64,
    pub failed_jobs: u64,
}

/// Multi-threaded asynchronous streaming queue for game asset chunks.
pub struct StreamingEngine {
    shared: Arc<(Mutex<QueueShared>, Condvar)>,
    completed_jobs: Arc<AtomicU64>,
    bytes_read: Arc<AtomicU64>,
    failed_jobs: Arc<AtomicU64>,
    workers: Vec<JoinHandle<()>>,
}

impl StreamingEngine {
    pub fn new(worker_count: usize) -> Self {
        let count = worker_count.clamp(1, 16);
        let shared = Arc::new((
            Mutex::new(QueueShared {
                heap: BinaryHeap::new(),
                shutdown: false,
                next_seq: 0,
            }),
            Condvar::new(),
        ));
        let completed_jobs = Arc::new(AtomicU64::new(0));
        let bytes_read = Arc::new(AtomicU64::new(0));
        let failed_jobs = Arc::new(AtomicU64::new(0));

        let mut workers = Vec::with_capacity(count);
        for idx in 0..count {
            let shared_c = Arc::clone(&shared);
            let done_c = Arc::clone(&completed_jobs);
            let bytes_c = Arc::clone(&bytes_read);
            let fail_c = Arc::clone(&failed_jobs);
            let handle = thread::Builder::new()
                .name(format!("stream-io-{idx}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let (lock, cv) = &*shared_c;
                            let mut guard = match lock.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            while guard.heap.is_empty() && !guard.shutdown {
                                guard = match cv.wait(guard) {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                            }
                            match guard.heap.pop() {
                                Some(j) => j,
                                None => break,
                            }
                        };

                        let res = execute_read(&job.req);
                        match &res {
                            Ok(buf) => {
                                done_c.fetch_add(1, AtomicOrdering::Relaxed);
                                bytes_c.fetch_add(buf.len() as u64, AtomicOrdering::Relaxed);
                            }
                            Err(_) => {
                                fail_c.fetch_add(1, AtomicOrdering::Relaxed);
                            }
                        }
                        let (out_lock, out_cv) = &*job.out;
                        if let Ok(mut out_g) = out_lock.lock() {
                            *out_g = Some(res);
                            out_cv.notify_all();
                        }
                    }
                })
                .expect("failed to spawn streaming worker thread");
            workers.push(handle);
        }

        Self {
            shared,
            completed_jobs,
            bytes_read,
            failed_jobs,
            workers,
        }
    }

    pub fn submit(&self, req: ReadRequest) -> Result<StreamTicket, StreamError> {
        let out = Arc::new((Mutex::new(None), Condvar::new()));
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().map_err(|_| StreamError::QueueShutdown)?;
        if guard.shutdown {
            return Err(StreamError::QueueShutdown);
        }
        let seq = guard.next_seq;
        guard.next_seq += 1;
        guard.heap.push(QueuedJob {
            seq,
            req,
            out: Arc::clone(&out),
        });
        cv.notify_one();
        Ok(StreamTicket { state: out })
    }

    pub fn metrics(&self) -> StreamMetrics {
        StreamMetrics {
            completed_jobs: self.completed_jobs.load(AtomicOrdering::Relaxed),
            bytes_read: self.bytes_read.load(AtomicOrdering::Relaxed),
            failed_jobs: self.failed_jobs.load(AtomicOrdering::Relaxed),
        }
    }
}

impl Drop for StreamingEngine {
    fn drop(&mut self) {
        let (lock, cv) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            cv.notify_all();
        }
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn execute_read(req: &ReadRequest) -> Result<Vec<u8>, StreamError> {
    if req.length == 0 {
        return Err(StreamError::InvalidRange);
    }
    let mut f = File::open(&req.path).map_err(|e| StreamError::Io(e.to_string()))?;
    f.seek(SeekFrom::Start(req.offset))
        .map_err(|e| StreamError::Io(e.to_string()))?;
    let mut buf = vec![0u8; req.length];
    f.read_exact(&mut buf)
        .map_err(|e| StreamError::Io(e.to_string()))?;
    Ok(buf)
}

#[derive(Debug, Clone)]
pub struct ArchiveEntrySummary {
    pub relative_path: String,
    pub bytes: u64,
    pub header_magic: [u8; 4],
    pub format: ContainerFormat,
}

#[derive(Debug, Default, Clone)]
pub struct GameDataInventory {
    pub rpf_count: usize,
    pub rpf_9fpr_count: usize,
    pub ttpf_count: usize,
    pub ttpf_rds5_count: usize,
    pub unexpected_header_count: usize,
    pub has_data_dir: bool,
    pub has_pack_dir: bool,
    pub total_data_bytes: u64,
    pub sample_archives: Vec<ArchiveEntrySummary>,
}

/// Read-only inspection of a local game installation directory (paths, sizes, and 4-byte `9FPR` / `RDS5` headers).
pub fn inspect_local_game_dir(root: &Path) -> Result<GameDataInventory, StreamError> {
    let mut inv = GameDataInventory {
        has_data_dir: root.join("data").is_dir(),
        has_pack_dir: root.join("pack").is_dir(),
        ..Default::default()
    };
    walk_dir(root, root, &mut inv)?;
    Ok(inv)
}

fn walk_dir(root: &Path, current: &Path, inv: &mut GameDataInventory) -> Result<(), StreamError> {
    let entries = fs::read_dir(current).map_err(|e| StreamError::Io(e.to_string()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "shader-replace" {
            continue;
        }
        if path.is_dir() {
            walk_dir(root, &path, inv)?;
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            match ext.as_deref() {
                Some("rpf") | Some("ttpf") => {
                    let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    let mut magic = [0u8; 4];
                    if let Ok(mut f) = File::open(&path) {
                        let _ = f.read_exact(&mut magic);
                    }
                    let format = ContainerFormat::from_magic(magic);

                    if ext.as_deref() == Some("rpf") {
                        inv.rpf_count += 1;
                        if format == ContainerFormat::Rpf9Fpr {
                            inv.rpf_9fpr_count += 1;
                        } else {
                            inv.unexpected_header_count += 1;
                        }
                    } else {
                        inv.ttpf_count += 1;
                        if format == ContainerFormat::TtpfRds5 {
                            inv.ttpf_rds5_count += 1;
                        } else {
                            inv.unexpected_header_count += 1;
                        }
                    }

                    inv.total_data_bytes = inv.total_data_bytes.saturating_add(bytes);
                    if inv.sample_archives.len() < 16 {
                        let rel = path
                            .strip_prefix(root)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        inv.sample_archives.push(ArchiveEntrySummary {
                            relative_path: rel,
                            bytes,
                            header_magic: magic,
                            format,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct DirectStorageProbe {
    pub available: bool,
    pub factory1_available: bool,
    pub core_loaded: bool,
    pub used_fallback_config: bool,
    pub gdeflate_codec: bool,
    pub zstd_codec: bool,
    pub live_queue_verified: bool,
    pub staging_buffer_mb: u32,
    pub source: String,
    pub detail: String,
}

#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
#[repr(C)]
#[derive(Default)]
struct GtaDirectStorageReportFfi {
    available: u32,
    factory1_available: u32,
    core_loaded: u32,
    used_fallback_config: u32,
    gdeflate_codec_available: u32,
    zstd_codec_available: u32,
    live_queue_verified: u32,
    staging_buffer_mb: u32,
    factory_hresult: i32,
    queue_hresult: i32,
}

#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
unsafe extern "C" {
    fn gta_ds_probe_and_self_test(
        game_dir_w: *const u16,
        device_ptr: *mut std::ffi::c_void,
        staging_mb: u32,
        out_report: *mut GtaDirectStorageReportFfi,
    ) -> i32;
}

/// Probe desktop DirectStorage 1.4.0 (`dstoragecore.dll` + `dstorage.dll`) with default 32 MiB staging budget.
pub fn probe_direct_storage(game_dir: Option<&Path>) -> DirectStorageProbe {
    probe_direct_storage_with_device(game_dir, std::ptr::null_mut(), 32)
}

/// Probe desktop DirectStorage 1.4.0 (`dstoragecore.dll` + `dstorage.dll`), configure conservative
/// staging buffer budget, inspect `IDStorageFactory1` + `GDeflate`/`Zstd` codecs, and verify a live
/// `Memory -> Memory` `IDStorageQueue` + `IDStorageStatusArray` submission round-trip.
///
/// Always validates provenance (`verify_dll_independence`) before loading any local DLL.
pub fn probe_direct_storage_with_device(
    game_dir: Option<&Path>,
    device_ptr: *mut std::ffi::c_void,
    staging_mb: u32,
) -> DirectStorageProbe {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use crate::xbox::dstorage::decode_dstorage_hresult;
        use std::ptr;

        let mut search_dirs: Vec<PathBuf> = Vec::new();
        if let Some(dir) = game_dir {
            search_dirs.push(dir.to_path_buf());
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                if !search_dirs.iter().any(|d| d == parent) {
                    search_dirs.push(parent.to_path_buf());
                }
            }
        }

        let mut dstorage_path: Option<PathBuf> = None;
        let mut dstorage_dir: Option<PathBuf> = None;
        for dir in &search_dirs {
            let candidate = dir.join("dstorage.dll");
            if candidate.is_file() {
                dstorage_path = Some(candidate);
                dstorage_dir = Some(dir.clone());
                break;
            }
        }

        // Always enforce DLL independence before executing any code inside local DLLs.
        if let Some(ref dir) = dstorage_dir {
            let core_candidate = dir.join("dstoragecore.dll");
            if core_candidate.is_file() {
                if let Err(reason) = verify_dll_independence(&core_candidate) {
                    return DirectStorageProbe {
                        available: false,
                        factory1_available: false,
                        core_loaded: false,
                        used_fallback_config: false,
                        gdeflate_codec: false,
                        zstd_codec: false,
                        live_queue_verified: false,
                        staging_buffer_mb: 0,
                        source: core_candidate.to_string_lossy().into_owned(),
                        detail: reason,
                    };
                }
            }
        }
        if let Some(ref ds_path) = dstorage_path {
            if let Err(reason) = verify_dll_independence(ds_path) {
                return DirectStorageProbe {
                    available: false,
                    factory1_available: false,
                    core_loaded: false,
                    used_fallback_config: false,
                    gdeflate_codec: false,
                    zstd_codec: false,
                    live_queue_verified: false,
                    staging_buffer_mb: 0,
                    source: ds_path.to_string_lossy().into_owned(),
                    detail: reason,
                };
            }
        }

        // Preferred path on Windows MSVC builds: official DirectStorage 1.4.0 C++20 bridge
        // compiled directly against `reference/sdk/DirectStorage/include/dstorage.h`.
        #[cfg(has_native_sdk_bridge)]
        {
            let chosen_dir = dstorage_dir
                .as_deref()
                .or(game_dir)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let dir_w: Vec<u16> = chosen_dir.encode_utf16().chain(std::iter::once(0)).collect();
            let mut rep = GtaDirectStorageReportFfi::default();
            let _hr = unsafe {
                gta_ds_probe_and_self_test(
                    if chosen_dir.is_empty() {
                        ptr::null()
                    } else {
                        dir_w.as_ptr()
                    },
                    device_ptr,
                    staging_mb,
                    &mut rep,
                )
            };
            let source = dstorage_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "System32\\dstorage.dll".to_string());
            let detail = if rep.available != 0 {
                let q_note = if rep.live_queue_verified != 0 {
                    "live 64B queue round-trip OK".to_string()
                } else {
                    format!(
                        "queue test HRESULT 0x{:08X} ({})",
                        rep.queue_hresult as u32,
                        decode_dstorage_hresult(rep.queue_hresult as u32)
                    )
                };
                format!(
                    "DS 1.4.0 bridge OK (Factory1={}, staging={}MiB, GDeflate={}, Zstd={}, fallback_cfg={}, {})",
                    rep.factory1_available != 0,
                    rep.staging_buffer_mb,
                    rep.gdeflate_codec_available != 0,
                    rep.zstd_codec_available != 0,
                    rep.used_fallback_config != 0,
                    q_note
                )
            } else {
                let fhr = rep.factory_hresult as u32;
                format!(
                    "DStorageGetFactory failed with HRESULT 0x{fhr:08X} ({})",
                    decode_dstorage_hresult(fhr)
                )
            };
            return DirectStorageProbe {
                available: rep.available != 0,
                factory1_available: rep.factory1_available != 0,
                core_loaded: rep.core_loaded != 0,
                used_fallback_config: rep.used_fallback_config != 0,
                gdeflate_codec: rep.gdeflate_codec_available != 0,
                zstd_codec: rep.zstd_codec_available != 0,
                live_queue_verified: rep.live_queue_verified != 0,
                staging_buffer_mb: rep.staging_buffer_mb,
                source,
                detail,
            };
        }

        // Pure-Rust fallback probe if built without the C++20 SDK bridge.
        #[cfg(not(has_native_sdk_bridge))]
        {
            use std::ffi::c_void;
            use windows::Win32::Foundation::{FreeLibrary, HMODULE};
            use windows::Win32::System::LibraryLoader::{
                AddDllDirectory, GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
                SetDllDirectoryW,
            };
            use windows::core::{GUID, PCSTR, PCWSTR};
            let _ = (device_ptr, staging_mb);
            const IID_IDSTORAGE_FACTORY: GUID =
                GUID::from_u128(0x6924_ea0c_c3cd_4826_b10a_f64f4ed9_27c1);
            const E_NOTIMPL_U32: u32 = 0x8000_4001;

            #[repr(C)]
            struct DStorageConfiguration {
                num_submit_threads: u32,
                num_builtin_cpu_decompression_threads: i32,
                force_mapping_layer: i32,
                disable_bypass_io: i32,
                disable_telemetry: i32,
                disable_gpu_decompression_metacommand: i32,
                disable_gpu_decompression: i32,
            }

            #[repr(C)]
            struct IUnknownVt {
                qi: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
                add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
                release: unsafe extern "system" fn(*mut c_void) -> u32,
            }

            let load_lib = |path_str: &str, flags| -> Option<HMODULE> {
                let wide: Vec<u16> = path_str.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None, flags) }.ok()
            };

            let mut core_mod: Option<HMODULE> = None;
            if let Some(ref dir) = dstorage_dir {
                let dir_w: Vec<u16> = dir
                    .to_string_lossy()
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                unsafe {
                    let _ = AddDllDirectory(PCWSTR(dir_w.as_ptr()));
                    let _ = SetDllDirectoryW(PCWSTR(dir_w.as_ptr()));
                }
                let core_candidate = dir.join("dstoragecore.dll");
                if core_candidate.is_file() {
                    core_mod = load_lib(
                        &core_candidate.to_string_lossy(),
                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                    );
                }
            }

            let (hmod_opt, source) = if let Some(ref ds_path) = dstorage_path {
                let s = ds_path.to_string_lossy().into_owned();
                (
                    load_lib(
                        &s,
                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                    ),
                    s,
                )
            } else {
                (
                    load_lib("dstorage.dll", LOAD_LIBRARY_SEARCH_SYSTEM32),
                    "System32\\dstorage.dll".to_string(),
                )
            };

            let Some(hmod) = hmod_opt else {
                if let Some(cm) = core_mod {
                    unsafe {
                        let _ = FreeLibrary(cm);
                    }
                }
                return DirectStorageProbe {
                    available: false,
                    factory1_available: false,
                    core_loaded: core_mod.is_some(),
                    used_fallback_config: false,
                    gdeflate_codec: false,
                    zstd_codec: false,
                    live_queue_verified: false,
                    staging_buffer_mb: 0,
                    source,
                    detail: "dstorage.dll not found in game/exe directory or System32".into(),
                };
            };

            type GetFactoryFn = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> i32;
            type SetConfigFn = unsafe extern "system" fn(*const DStorageConfiguration) -> i32;

            let proc = unsafe { GetProcAddress(hmod, PCSTR(c"DStorageGetFactory".as_ptr().cast())) };
            let res = match proc {
                Some(func) => {
                    let get_factory: GetFactoryFn = unsafe { std::mem::transmute(func) };
                    let mut factory: *mut c_void = ptr::null_mut();
                    let mut hr = unsafe { get_factory(&IID_IDSTORAGE_FACTORY, &mut factory) };
                    let mut used_fallback_config = false;

                    if (hr as u32) == E_NOTIMPL_U32 {
                        if let Some(set_cfg_proc) = unsafe {
                            GetProcAddress(hmod, PCSTR(c"DStorageSetConfiguration".as_ptr().cast()))
                        } {
                            let set_cfg: SetConfigFn = unsafe { std::mem::transmute(set_cfg_proc) };
                            let cfg = DStorageConfiguration {
                                num_submit_threads: 0,
                                num_builtin_cpu_decompression_threads: 0,
                                force_mapping_layer: 1,
                                disable_bypass_io: 1,
                                disable_telemetry: 1,
                                disable_gpu_decompression_metacommand: 0,
                                disable_gpu_decompression: 0,
                            };
                            let _ = unsafe { set_cfg(&cfg) };
                            used_fallback_config = true;
                            factory = ptr::null_mut();
                            hr = unsafe { get_factory(&IID_IDSTORAGE_FACTORY, &mut factory) };
                        }
                    }

                    if hr >= 0 && !factory.is_null() {
                        unsafe {
                            let vt = *factory.cast::<*const IUnknownVt>();
                            ((*vt).release)(factory);
                        }
                        DirectStorageProbe {
                            available: true,
                            factory1_available: false,
                            core_loaded: core_mod.is_some(),
                            used_fallback_config,
                            gdeflate_codec: false,
                            zstd_codec: false,
                            live_queue_verified: false,
                            staging_buffer_mb: 0,
                            source,
                            detail: "DStorageGetFactory(IID_IDStorageFactory) succeeded".into(),
                        }
                    } else {
                        let fhr = hr as u32;
                        DirectStorageProbe {
                            available: false,
                            factory1_available: false,
                            core_loaded: core_mod.is_some(),
                            used_fallback_config,
                            gdeflate_codec: false,
                            zstd_codec: false,
                            live_queue_verified: false,
                            staging_buffer_mb: 0,
                            source,
                            detail: format!(
                                "DStorageGetFactory returned HRESULT 0x{fhr:08X} ({})",
                                decode_dstorage_hresult(fhr)
                            ),
                        }
                    }
                }
                None => DirectStorageProbe {
                    available: false,
                    factory1_available: false,
                    core_loaded: core_mod.is_some(),
                    used_fallback_config: false,
                    gdeflate_codec: false,
                    zstd_codec: false,
                    live_queue_verified: false,
                    staging_buffer_mb: 0,
                    source,
                    detail: "dstorage.dll loaded but missing DStorageGetFactory export".into(),
                },
            };

            unsafe {
                let _ = FreeLibrary(hmod);
                if let Some(cm) = core_mod {
                    let _ = FreeLibrary(cm);
                }
            }
            res
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (game_dir, device_ptr, staging_mb);
        DirectStorageProbe {
            available: false,
            factory1_available: false,
            core_loaded: false,
            used_fallback_config: false,
            gdeflate_codec: false,
            zstd_codec: false,
            live_queue_verified: false,
            staging_buffer_mb: 0,
            source: "non-windows".into(),
            detail: "DirectStorage requires Windows x64".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn async_streaming_engine_reads_exact_9fpr_and_rds5_ranges() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("gta_vi_stream_dir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::create_dir_all(dir.join("pack")).unwrap();

        let rpf_path = dir.join("pack").join("world0.rpf");
        let ttpf_path = dir.join("data").join("textures0.ttpf");
        {
            let mut f = File::create(&rpf_path).unwrap();
            f.write_all(b"9FPR_ARCHIVE_0123456789_PAYLOAD").unwrap();
        }
        {
            let mut f = File::create(&ttpf_path).unwrap();
            f.write_all(b"RDS5_STREAM_TEX_9876543210").unwrap();
        }

        let inv = inspect_local_game_dir(&dir).unwrap();
        assert!(inv.has_data_dir);
        assert!(inv.has_pack_dir);
        assert_eq!(inv.rpf_count, 1);
        assert_eq!(inv.rpf_9fpr_count, 1);
        assert_eq!(inv.ttpf_count, 1);
        assert_eq!(inv.ttpf_rds5_count, 1);
        assert_eq!(inv.unexpected_header_count, 0);

        let engine = StreamingEngine::new(2);
        let t1 = engine
            .submit(ReadRequest {
                path: rpf_path.clone(),
                offset: 0,
                length: 4,
                priority: StreamPriority::High,
            })
            .unwrap();
        let t2 = engine
            .submit(ReadRequest {
                path: ttpf_path.clone(),
                offset: 0,
                length: 4,
                priority: StreamPriority::Critical,
            })
            .unwrap();

        assert_eq!(t1.wait().unwrap(), b"9FPR");
        assert_eq!(t2.wait().unwrap(), b"RDS5");
        let metrics = engine.metrics();
        assert_eq!(metrics.completed_jobs, 2);
        assert_eq!(metrics.bytes_read, 8);
        assert_eq!(metrics.failed_jobs, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
