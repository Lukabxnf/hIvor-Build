//! Streaming subsystem: multi-threaded priority async I/O scheduler, read-only local
//! package (`9FPR` RPF / `RDS5` TTPF) container inspector, and native Windows DirectStorage
//! (`dstoragecore.dll` + `dstorage.dll`) loader with provenance verification.

pub mod directstorage;

use crate::platform::pe::PeImage;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

pub const MAGIC_RPF_9FPR: [u8; 4] = *b"9FPR";
pub const MAGIC_TTPF_RDS5: [u8; 4] = *b"RDS5";

/// Forbidden third-party port runtime DLLs that must never be loaded or depended upon.
const FORBIDDEN_PORT_DLLS: &[&str] = &["gta6_runtime.dll", "gta6_native.exe", "larp.dll"];

/// Check an AMD64 PE DLL's imports, delay imports and export forwarders without
/// executing it. This detects named forbidden dependencies; it does not establish
/// publisher identity, license status or semantic compatibility by itself.
pub fn verify_dll_independence(path: &Path) -> Result<(), String> {
    inspect_independent_dll(path).map(|_| ())
}

fn inspect_independent_dll(path: &Path) -> Result<PeImage, String> {
    let (pe, _) = PeImage::from_file(path)
        .map_err(|e| format!("unable to parse PE header of '{}': {e}", path.display()))?;
    if pe.characteristics & 0x2000 == 0 {
        return Err(format!("'{}' is not a PE DLL", path.display()));
    }
    let forbidden = |module: &str| {
        let lower = module.to_ascii_lowercase();
        let name = if lower.ends_with(".dll") || lower.ends_with(".exe") { lower } else { format!("{lower}.dll") };
        module.contains(['/', '\\', ':']) || FORBIDDEN_PORT_DLLS.contains(&name.as_str())
    };
    for module in pe.all_imports() {
        if forbidden(&module.dll) {
            return Err(format!("rejected DLL '{}': forbidden import or delay import '{}'", path.display(), module.dll));
        }
    }
    for export in &pe.exports {
        if let Some(forwarder) = &export.forwarder {
            let module = forwarder.rsplit_once('.').map(|(module, _)| module).unwrap_or(forwarder);
            if forbidden(module) {
                return Err(format!("rejected DLL '{}': forbidden export forwarder '{forwarder}'", path.display()));
            }
        }
    }
    Ok(pe)
}

/// Validate the pinned Microsoft.Direct3D.DirectStorage 1.4.0 x64 pair. These
/// exact vendor package hashes are recorded in AGENTS.md and the build manifest.
pub(crate) fn verified_directstorage_directory(directory: &Path) -> Result<PathBuf, String> {
    let directory = directory.canonicalize().map_err(|e| e.to_string())?;
    for (name, expected) in [
        ("dstorage.dll", "7f8d110fff4aaba15ba50135daf0584faa098942dc24f5853abfc66bd617e19d"),
        ("dstoragecore.dll", "7a5d3c9b5dee9ac9ac10af6761f5bb46b498f57c45b87bfa50aaf95210490cd8"),
    ] {
        let pe = inspect_independent_dll(&directory.join(name))?;
        if !pe.sha256.eq_ignore_ascii_case(expected) {
            return Err(format!("{name} does not match the pinned official DirectStorage 1.4.0 SHA-256"));
        }
    }
    Ok(directory)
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
    QueueFull,
    Cancelled,
    TimedOut,
    ResultConsumed,
    OutOfMemory,
    InvalidLimits,
    InvalidRange,
    DirectStorageUnavailable(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "streaming I/O error: {e}"),
            Self::QueueShutdown => write!(f, "streaming engine has shut down"),
            Self::QueueFull => write!(f, "streaming request or memory budget exceeded"),
            Self::Cancelled => write!(f, "streaming read was cancelled"),
            Self::TimedOut => write!(f, "streaming completion timed out"),
            Self::ResultConsumed => write!(f, "streaming result has already been consumed"),
            Self::OutOfMemory => write!(f, "unable to allocate streaming buffer"),
            Self::InvalidLimits => write!(f, "streaming limits must be nonzero"),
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

/// Limits cover queued reads, active reads, and completed buffers held by tickets.
/// Taking a result transfers its memory to the caller and releases this reservation.
#[derive(Debug, Clone, Copy)]
pub struct StreamingLimits {
    pub max_in_flight_bytes: usize,
    pub max_in_flight_requests: usize,
}

impl Default for StreamingLimits {
    fn default() -> Self {
        Self { max_in_flight_bytes: 256 * 1024 * 1024, max_in_flight_requests: 4096 }
    }
}

#[derive(Default)]
struct StreamBudget {
    bytes: AtomicUsize,
    requests: AtomicUsize,
}

struct Reservation {
    budget: Arc<StreamBudget>,
    bytes: usize,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.bytes.fetch_sub(self.bytes, AtomicOrdering::AcqRel);
        self.budget.requests.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

enum TicketStatus {
    Pending,
    Ready(Result<Vec<u8>, StreamError>),
    Consumed,
}
struct TicketState {
    status: TicketStatus,
    reservation: Option<Reservation>,
}
struct TicketShared {
    state: Mutex<TicketState>,
    ready: Condvar,
    cancelled: AtomicBool,
}

pub struct StreamTicket {
    shared: Arc<TicketShared>,
}

impl StreamTicket {
    /// Request cooperative cancellation. Buffers stay reserved until the worker
    /// stops touching them and the result is taken or the ticket is dropped.
    pub fn cancel(&self) {
        self.shared.cancelled.store(true, AtomicOrdering::Release);
    }

    pub fn try_take(&self) -> Option<Result<Vec<u8>, StreamError>> {
        let mut state = self.shared.state.lock().ok()?;
        take_ticket_result(&mut state)
    }

    pub fn wait(self) -> Result<Vec<u8>, StreamError> {
        let mut state = self.shared.state.lock().map_err(|_| StreamError::QueueShutdown)?;
        loop {
            if let Some(result) = take_ticket_result(&mut state) {
                return result;
            }
            state = self.shared.ready.wait(state).map_err(|_| StreamError::QueueShutdown)?;
        }
    }
}

impl Drop for StreamTicket {
    fn drop(&mut self) {
        self.cancel();
        // The worker owns another Arc while pending. Its completion/drop is the
        // lifetime boundary, so a disappearing consumer cannot free an active buffer.
    }
}

fn take_ticket_result(state: &mut TicketState) -> Option<Result<Vec<u8>, StreamError>> {
    if matches!(state.status, TicketStatus::Pending) {
        return None;
    }
    let previous = std::mem::replace(&mut state.status, TicketStatus::Consumed);
    state.reservation.take();
    Some(match previous {
        TicketStatus::Ready(result) => result,
        TicketStatus::Consumed => Err(StreamError::ResultConsumed),
        TicketStatus::Pending => unreachable!(),
    })
}

struct QueuedJob {
    seq: u64,
    req: ReadRequest,
    out: Arc<TicketShared>,
}
impl PartialEq for QueuedJob {
    fn eq(&self, other: &Self) -> bool {
        self.seq == other.seq && self.req.priority == other.req.priority
    }
}
impl Eq for QueuedJob {}
impl PartialOrd for QueuedJob {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}
impl Ord for QueuedJob {
    fn cmp(&self, other: &Self) -> Ordering {
        self.req.priority.cmp(&other.req.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}
struct QueueShared {
    heap: BinaryHeap<QueuedJob>,
    next_seq: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StreamMetrics {
    pub completed_jobs: u64,
    pub bytes_read: u64,
    pub failed_jobs: u64,
    pub in_flight_bytes: usize,
    pub in_flight_requests: usize,
}

/// Bounded asynchronous desktop file reads. This reads byte ranges; it does not
/// claim to decode proprietary RPF/TTPF containers or share CPU memory with VRAM.
pub struct StreamingEngine {
    shared: Arc<(Mutex<QueueShared>, Condvar)>,
    shutdown_signal: Arc<AtomicBool>,
    budget: Arc<StreamBudget>,
    limits: StreamingLimits,
    completed_jobs: Arc<AtomicU64>,
    bytes_read: Arc<AtomicU64>,
    failed_jobs: Arc<AtomicU64>,
    workers: Vec<JoinHandle<()>>,
}

impl StreamingEngine {
    /// Convenience constructor; use `with_limits` when thread-creation failures
    /// must be reported to the caller instead of panicking.
    pub fn new(worker_count: usize) -> Self {
        Self::with_limits(worker_count, StreamingLimits::default())
            .expect("unable to create streaming workers")
    }

    pub fn with_limits(worker_count: usize, limits: StreamingLimits) -> Result<Self, StreamError> {
        if limits.max_in_flight_bytes == 0 || limits.max_in_flight_requests == 0 {
            return Err(StreamError::InvalidLimits);
        }
        let shared = Arc::new((Mutex::new(QueueShared {
            heap: BinaryHeap::new(), next_seq: 0,
        }), Condvar::new()));
        let shutdown_signal = Arc::new(AtomicBool::new(false));
        let budget = Arc::new(StreamBudget::default());
        let completed_jobs = Arc::new(AtomicU64::new(0));
        let bytes_read = Arc::new(AtomicU64::new(0));
        let failed_jobs = Arc::new(AtomicU64::new(0));
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        for idx in 0..worker_count.clamp(1, 16) {
            let shared_c = Arc::clone(&shared);
            let stop_c = Arc::clone(&shutdown_signal);
            let done_c = Arc::clone(&completed_jobs);
            let bytes_c = Arc::clone(&bytes_read);
            let fail_c = Arc::clone(&failed_jobs);
            let spawned = thread::Builder::new().name(format!("stream-io-{idx}")).spawn(move || {
                loop {
                    let job = {
                        let (lock, cv) = &*shared_c;
                        let mut guard = match lock.lock() { Ok(g) => g, Err(_) => break };
                        while guard.heap.is_empty() && !stop_c.load(AtomicOrdering::Acquire) {
                            guard = match cv.wait(guard) { Ok(g) => g, Err(_) => return };
                        }
                        if stop_c.load(AtomicOrdering::Acquire) { break; }
                        match guard.heap.pop() { Some(job) => job, None => break }
                    };
                    let result = execute_read(&job.req, &job.out.cancelled, &stop_c);
                    match &result {
                        Ok(buffer) => {
                            done_c.fetch_add(1, AtomicOrdering::Relaxed);
                            bytes_c.fetch_add(buffer.len() as u64, AtomicOrdering::Relaxed);
                        }
                        Err(_) => { fail_c.fetch_add(1, AtomicOrdering::Relaxed); }
                    }
                    complete_ticket(&job.out, result);
                }
            });
            match spawned {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    // Synchronize with the condition-variable predicate to avoid
                    // a missed wakeup while tearing down partially created workers.
                    if let Ok(_guard) = shared.0.lock() {
                        shutdown_signal.store(true, AtomicOrdering::Release);
                        shared.1.notify_all();
                    }
                    for worker in workers { let _ = worker.join(); }
                    return Err(StreamError::Io(format!("worker creation failed: {error}")));
                }
            }
        }
        Ok(Self { shared, shutdown_signal, budget, limits, completed_jobs, bytes_read, failed_jobs, workers })
    }

    pub fn submit(&self, req: ReadRequest) -> Result<StreamTicket, StreamError> {
        Ok(self.submit_batch(vec![req])?.remove(0))
    }

    /// Admit the complete batch or none of it. Failure creates no partial work or
    /// unreachable completion handles. Callers that retry keep their own request
    /// descriptions; this method consumes the supplied Vec on either outcome.
    pub fn submit_batch(&self, requests: Vec<ReadRequest>) -> Result<Vec<StreamTicket>, StreamError> {
        let mut total_bytes = 0usize;
        for req in &requests {
            validate_read_range(req)?;
            total_bytes = total_bytes.checked_add(req.length).ok_or(StreamError::InvalidRange)?;
        }
        let (lock, cv) = &*self.shared;
        let mut queue = lock.lock().map_err(|_| StreamError::QueueShutdown)?;
        if self.shutdown_signal.load(AtomicOrdering::Acquire) { return Err(StreamError::QueueShutdown); }
        if self.budget.bytes.load(AtomicOrdering::Acquire).checked_add(total_bytes)
            .is_none_or(|bytes| bytes > self.limits.max_in_flight_bytes)
            || self.budget.requests.load(AtomicOrdering::Acquire).checked_add(requests.len())
                .is_none_or(|count| count > self.limits.max_in_flight_requests)
        { return Err(StreamError::QueueFull); }
        queue.next_seq.checked_add(requests.len() as u64).ok_or(StreamError::QueueFull)?;
        queue.heap.try_reserve(requests.len()).map_err(|_| StreamError::OutOfMemory)?;
        let mut tickets = Vec::new();
        tickets.try_reserve_exact(requests.len()).map_err(|_| StreamError::OutOfMemory)?;
        self.budget.bytes.fetch_add(total_bytes, AtomicOrdering::AcqRel);
        self.budget.requests.fetch_add(requests.len(), AtomicOrdering::AcqRel);
        for req in requests {
            let shared = Arc::new(TicketShared {
                state: Mutex::new(TicketState {
                    status: TicketStatus::Pending,
                    reservation: Some(Reservation { budget: Arc::clone(&self.budget), bytes: req.length }),
                }),
                ready: Condvar::new(), cancelled: AtomicBool::new(false),
            });
            let seq = queue.next_seq;
            queue.next_seq += 1;
            queue.heap.push(QueuedJob { seq, req, out: Arc::clone(&shared) });
            tickets.push(StreamTicket { shared });
        }
        cv.notify_all();
        Ok(tickets)
    }

    pub fn metrics(&self) -> StreamMetrics {
        StreamMetrics {
            completed_jobs: self.completed_jobs.load(AtomicOrdering::Relaxed),
            bytes_read: self.bytes_read.load(AtomicOrdering::Relaxed),
            failed_jobs: self.failed_jobs.load(AtomicOrdering::Relaxed),
            in_flight_bytes: self.budget.bytes.load(AtomicOrdering::Acquire),
            in_flight_requests: self.budget.requests.load(AtomicOrdering::Acquire),
        }
    }

    /// Cancel queued work, cooperatively stop active reads, and join every worker.
    /// Every retained ticket reaches a terminal state; shutdown never abandons a waiter.
    pub fn shutdown(&mut self) {
        let (lock, cv) = &*self.shared;
        if let Ok(mut queue) = lock.lock() {
            self.shutdown_signal.store(true, AtomicOrdering::Release);
            for job in queue.heap.drain() {
                self.failed_jobs.fetch_add(1, AtomicOrdering::Relaxed);
                complete_ticket(&job.out, Err(StreamError::Cancelled));
            }
            cv.notify_all();
        }
        for worker in self.workers.drain(..) { let _ = worker.join(); }
    }
}
impl Drop for StreamingEngine { fn drop(&mut self) { self.shutdown(); } }

fn complete_ticket(ticket: &TicketShared, result: Result<Vec<u8>, StreamError>) {
    let mut state = ticket.state.lock().unwrap_or_else(|poison| poison.into_inner());
    state.status = TicketStatus::Ready(result);
    ticket.ready.notify_all();
}

fn validate_read_range(req: &ReadRequest) -> Result<(), StreamError> {
    if req.length == 0 || req.length > isize::MAX as usize
        || req.offset.checked_add(req.length as u64).is_none()
    { return Err(StreamError::InvalidRange); }
    Ok(())
}

fn execute_read(req: &ReadRequest, cancelled: &AtomicBool, shutdown: &AtomicBool) -> Result<Vec<u8>, StreamError> {
    validate_read_range(req)?;
    let check_cancelled = || {
        if cancelled.load(AtomicOrdering::Acquire) || shutdown.load(AtomicOrdering::Acquire) {
            Err(StreamError::Cancelled)
        } else { Ok(()) }
    };
    check_cancelled()?;
    let mut file = File::open(&req.path).map_err(|error| StreamError::Io(error.to_string()))?;
    let metadata = file.metadata().map_err(|error| StreamError::Io(error.to_string()))?;
    if !metadata.is_file() || req.offset + req.length as u64 > metadata.len() {
        return Err(StreamError::InvalidRange);
    }
    file.seek(SeekFrom::Start(req.offset)).map_err(|error| StreamError::Io(error.to_string()))?;
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(req.length).map_err(|_| StreamError::OutOfMemory)?;
    buffer.resize(req.length, 0u8);
    for chunk in buffer.chunks_mut(1024 * 1024) {
        check_cancelled()?;
        file.read_exact(chunk).map_err(|error| StreamError::Io(error.to_string()))?;
    }
    check_cancelled()?;
    Ok(buffer)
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
    for entry in entries {
        let entry = entry.map_err(|error| StreamError::Io(error.to_string()))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| StreamError::Io(error.to_string()))?;
        // Do not recurse into directory junctions/symlinks or inspect files outside the root.
        if kind.is_symlink() { continue; }
        let name = entry.file_name();
        if name == ".git" || name == "shader-replace" {
            continue;
        }
        if kind.is_dir() {
            walk_dir(root, &path, inv)?;
        } else if kind.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            match ext.as_deref() {
                Some("rpf") | Some("ttpf") => {
                    let bytes = entry.metadata().map_err(|error| StreamError::Io(error.to_string()))?.len();
                    let mut magic = [0u8; 4];
                    let mut file = File::open(&path).map_err(|error| StreamError::Io(error.to_string()))?;
                    file.read_exact(&mut magic).map_err(|error| StreamError::Io(format!("{}: {error}", path.display())))?;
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
    game_dir: Option<&Path>, device_ptr: *mut std::ffi::c_void, staging_mb: u32,
) -> DirectStorageProbe {
    let unavailable = |detail: String| DirectStorageProbe {
        available: false, factory1_available: false, core_loaded: false,
        used_fallback_config: false, gdeflate_codec: false, zstd_codec: false,
        live_queue_verified: false, staging_buffer_mb: 0, source: String::new(), detail,
    };
    #[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut directories = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() { directories.push(parent.to_path_buf()); }
        }
        if let Some(directory) = game_dir {
            if !directories.iter().any(|d| d == directory) { directories.push(directory.to_path_buf()); }
        }
        let Some(directory) = directories.into_iter().find(|d| d.join("dstorage.dll").is_file()) else {
            return unavailable("official DirectStorage DLL pair is absent from executable/dependency directory".into());
        };
        let trace = std::env::var_os("GTA_NATIVE_TRACE").as_deref() == Some(std::ffi::OsStr::new("1"));
        if trace { eprintln!("[DirectStorage/Rust] DLL/hash/PE validation begin: {}", directory.display()); }
        let directory = match verified_directstorage_directory(&directory) {
            Ok(directory) => directory,
            Err(reason) => {
                if trace { eprintln!("[DirectStorage/Rust] DLL/hash/PE validation failed: {reason}"); }
                return unavailable(reason);
            }
        };
        if trace { eprintln!("[DirectStorage/Rust] DLL/hash/PE validation succeeded"); }
        let wide: Vec<u16> = directory.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut report = GtaDirectStorageReportFfi::default();
        if trace { eprintln!("[DirectStorage/Rust] probe FFI begin; staging_mb={staging_mb}"); }
        let hr = unsafe { gta_ds_probe_and_self_test(wide.as_ptr(), device_ptr, staging_mb, &mut report) };
        if trace { eprintln!("[DirectStorage/Rust] probe FFI returned HRESULT=0x{:08X}", hr as u32); }
        if hr as u32 == 0x800700A1 {
            return unavailable("Place dstorage.dll and dstoragecore.dll beside the executable; a custom DStorageSDKPath is not configured (HRESULT 0x800700A1)".into());
        }
        DirectStorageProbe {
            available: report.available != 0, factory1_available: report.factory1_available != 0,
            core_loaded: report.core_loaded != 0, used_fallback_config: report.used_fallback_config != 0,
            gdeflate_codec: report.gdeflate_codec_available != 0, zstd_codec: report.zstd_codec_available != 0,
            live_queue_verified: hr >= 0 && report.live_queue_verified != 0,
            staging_buffer_mb: report.staging_buffer_mb,
            source: directory.join("dstorage.dll").display().to_string(),
            detail: format!("official DS 1.4.0: factory=0x{:08X}, queue=0x{:08X}, probe=0x{:08X}",
                report.factory_hresult as u32, report.queue_hresult as u32, hr as u32),
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64", has_native_sdk_bridge)))]
    {
        let _ = (game_dir, device_ptr, staging_mb);
        unavailable("DirectStorage requires the Windows x64 official C++ SDK bridge".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sample_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("gta-native-stream-{}-{name}.bin", std::process::id()));
        fs::write(&path, b"0123456789ABCDEF").unwrap();
        path
    }
    fn request(path: &Path, offset: u64, length: usize) -> ReadRequest {
        ReadRequest { path: path.to_path_buf(), offset, length, priority: StreamPriority::Normal }
    }

    #[test]
    fn consumed_ticket_returns_error_instead_of_waiting_forever() {
        let path = sample_file("consumed");
        let engine = StreamingEngine::new(1);
        let ticket = engine.submit(request(&path, 0, 8)).unwrap();
        // Deterministic wait on the same completion primitive; no timing sleeps.
        {
            let mut state = ticket.shared.state.lock().unwrap();
            while matches!(state.status, TicketStatus::Pending) { state = ticket.shared.ready.wait(state).unwrap(); }
        }
        assert_eq!(ticket.try_take().unwrap().unwrap(), b"01234567");
        assert_eq!(ticket.wait(), Err(StreamError::ResultConsumed));
        assert_eq!(engine.metrics().in_flight_bytes, 0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn batch_backpressure_preserves_budget_until_results_are_taken() {
        let path = sample_file("budget");
        let engine = StreamingEngine::with_limits(1, StreamingLimits { max_in_flight_bytes: 8, max_in_flight_requests: 2 }).unwrap();
        assert!(matches!(engine.submit_batch(vec![request(&path, 0, 6), request(&path, 6, 6)]), Err(StreamError::QueueFull)));
        assert_eq!(engine.metrics().in_flight_requests, 0);
        let first = engine.submit(request(&path, 0, 8)).unwrap();
        assert!(matches!(engine.submit(request(&path, 0, 1)), Err(StreamError::QueueFull)));
        assert_eq!(first.wait().unwrap(), b"01234567");
        assert_eq!(engine.submit(request(&path, 8, 8)).unwrap().wait().unwrap(), b"89ABCDEF");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_ranges_and_shutdown_always_finish_tickets() {
        let path = sample_file("shutdown");
        let mut engine = StreamingEngine::new(1);
        assert!(matches!(engine.submit(request(&path, u64::MAX, 2)), Err(StreamError::InvalidRange)));
        assert_eq!(engine.submit(request(&path, 15, 2)).unwrap().wait(), Err(StreamError::InvalidRange));
        let tickets = engine.submit_batch((0..32).map(|_| request(&path, 0, 16)).collect()).unwrap();
        engine.shutdown();
        for ticket in tickets {
            match ticket.wait() {
                Ok(bytes) => assert_eq!(bytes, b"0123456789ABCDEF"),
                Err(error) => assert_eq!(error, StreamError::Cancelled),
            }
        }
        assert!(matches!(engine.submit(request(&path, 0, 1)), Err(StreamError::QueueShutdown)));
        assert_eq!(engine.metrics().in_flight_requests, 0);
        fs::remove_file(path).unwrap();
    }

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
