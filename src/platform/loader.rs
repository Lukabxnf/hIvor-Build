//! Windows x64 PE32+ diagnostic mapper, base relocator, static TLS metadata inspector,
//! SEH `.pdata` registrar, provenance-checked IAT binder, `__XMemAllocationHooks__`
//! discovery, and per-symbol executable x64 diagnostic trap thunks.
//!
//! Never loads tainted local DLLs referencing forbidden third-party runtimes
//! (`gta6_runtime.dll`, `gta6_native.exe`, `larp.dll`). Unresolved Scarlett symbols
//! remain non-executable: contract validation stops before TLS/entry dispatch.
//! Diagnostic trap addresses abort if accidentally invoked; their return ABI is unknown.

use super::contracts::{ImportAuditReport, audit_pe_imports};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use super::contracts::validate_execution_contracts;
use super::pe::{PeError, PeImage};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub allow_clean_redistributables: bool,
    pub game_dir: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LoadReport {
    pub base_address: usize,
    pub preferred_base: u64,
    pub relocation_delta: i64,
    pub relocations_applied: usize,
    pub pdata_registered: bool,
    pub tls_present: bool,
    pub tls_index_allocated: Option<u32>,
    pub tls_callback_count: usize,
    pub xmem_hooks_detected: bool,
    pub resolved_native: usize,
    pub resolved_bridges: usize,
    pub resolved_provisional: usize,
    pub resolved_clean_redist: usize,
    pub bound_to_traps: usize,
    pub rejected_tainted_dlls: Vec<String>,
    pub audit: ImportAuditReport,
    pub warnings: Vec<String>,
    pub execution_restrictions: Vec<String>,
}

/// Pure-Rust dry-run loader validation that works on every platform for unit tests and inspection.
pub fn plan_image_load(pe: &PeImage) -> Result<ImportAuditReport, PeError> {
    if pe.image_size == 0 || pe.section_alignment == 0 {
        return Err(PeError::InvalidStructure(
            "image_size and section_alignment must be non-zero".into(),
        ));
    }
    if pe.entry_rva >= pe.image_size {
        return Err(PeError::InvalidStructure(format!(
            "entry RVA 0x{:08X} exceeds image_size 0x{:08X}",
            pe.entry_rva, pe.image_size
        )));
    }
    for sec in &pe.sections {
        let end = sec.rva.checked_add(sec.mapped_size()).ok_or_else(|| PeError::InvalidStructure("section virtual extent overflows RVA".into()))?;
        if end > pe.image_size {
            return Err(PeError::InvalidStructure(format!(
                "section '{}' (0x{:X}..0x{:X}) exceeds image_size 0x{:X}",
                sec.name, sec.rva, end, pe.image_size
            )));
        }
    }
    let pdata = pe.directories[3];
    if pdata.rva != 0 && (pdata.rva % 4 != 0 || pdata.size % 12 != 0
        || !pe.sections.iter().any(|sec| sec.is_readable() && pdata.rva >= sec.rva
            && (pdata.rva as u64 + pdata.size as u64) <= sec.rva as u64 + sec.mapped_size() as u64))
    {
        return Err(PeError::InvalidStructure("runtime function table must be DWORD-aligned and contained in a readable section".into()));
    }
    Ok(audit_pe_imports(pe))
}

/// Encode a 32-byte-aligned x86-64 executable diagnostic trap thunk:
///   mov ecx, <sym_id>       ; B9 xx xx xx xx
///   mov rax, <dispatcher>   ; 48 B8 xx xx xx xx xx xx xx xx
///   jmp rax                 ; FF E0
///   int3 padding ...        ; CC ...
pub fn encode_x64_trap_thunk(sym_id: u32, dispatcher_va: usize) -> [u8; 32] {
    let mut code = [0xCCu8; 32];
    code[0] = 0xB9;
    code[1..5].copy_from_slice(&sym_id.to_le_bytes());
    code[5] = 0x48;
    code[6] = 0xB8;
    code[7..15].copy_from_slice(&(dispatcher_va as u64).to_le_bytes());
    code[15] = 0xFF;
    code[16] = 0xE0;
    code
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod win64 {
    use super::*;
    use crate::platform::contracts::ContractStatus;
    use crate::platform::pe::{ImportSymbol, apply_relocations_in_buffer};
    use crate::streaming::verify_dll_independence;
    use crate::xbox;
    use std::collections::HashMap;
    use std::ffi::{CString, c_void};
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use windows::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_POINTERS, FlushInstructionCache,
        IMAGE_RUNTIME_FUNCTION_ENTRY, RemoveVectoredExceptionHandler, RtlAddFunctionTable,
        RtlDeleteFunctionTable,
    };
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
        PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;
    use windows::core::{PCSTR, PCWSTR};


    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

    static TRAP_HIT_COUNT: AtomicU64 = AtomicU64::new(0);
    static ACTIVE_IMAGE_BASE: AtomicUsize = AtomicUsize::new(0);
    static ACTIVE_IMAGE_END: AtomicUsize = AtomicUsize::new(0);

    static TRAP_LABELS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    static LOG_FILE_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    static LAST_TRAP_EVENTS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

    fn trap_labels() -> &'static Mutex<Vec<String>> {
        TRAP_LABELS.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn log_file_path() -> &'static Mutex<Option<PathBuf>> {
        LOG_FILE_PATH.get_or_init(|| Mutex::new(None))
    }

    fn last_trap_events() -> &'static Mutex<Vec<String>> {
        LAST_TRAP_EVENTS.get_or_init(|| Mutex::new(Vec::new()))
    }

    fn append_diagnostic_log(line: &str) {
        eprintln!("{line}");
        if let Ok(guard) = log_file_path().lock() {
            if let Some(ref p) = *guard {
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                    let _ = writeln!(f, "{line}");
                }
            }
        }
    }

    unsafe extern "system" fn trap_dispatcher(sym_id: u32) -> ! {
        let count = TRAP_HIT_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        let label = trap_labels()
            .lock()
            .ok()
            .and_then(|v| v.get(sym_id as usize).cloned())
            .unwrap_or_else(|| format!("unknown_sym#{sym_id}"));
        let msg = format!(
            "[HivorBuild][ABI-TRAP #{count}] Attempted unresolved symbol '{label}'; no return type is known, terminating instead of fabricating a result"
        );
        if let Ok(mut hist) = last_trap_events().lock() {
            if hist.len() >= 32 {
                hist.remove(0);
            }
            hist.push(label);
        }
        if count <= 64 || count % 100 == 0 {
            append_diagnostic_log(&msg);
        }
        std::process::abort()
    }

    unsafe extern "system" fn vectored_exception_logger(info: *mut EXCEPTION_POINTERS) -> i32 {
        if info.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let rec = unsafe { (*info).ExceptionRecord };
        if rec.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let code = unsafe { (*rec).ExceptionCode.0 as u32 };
        // Ignore harmless debugger / C++ EH / thread-naming notifications (0x406D1388, 0xE06D7363, 0x80000003).
        if code == 0x406D_1388 || code == 0xE06D_7363 || code == 0x8000_0003 || code == 0x4001_0006 {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let fault_va = unsafe { (*rec).ExceptionAddress as usize };
        let base = ACTIVE_IMAGE_BASE.load(Ordering::Acquire);
        let end = ACTIVE_IMAGE_END.load(Ordering::Acquire);
        let rva_note = if base != 0 && fault_va >= base && fault_va < end {
            format!("engine+0x{:08X}", fault_va - base)
        } else {
            format!("external VA 0x{fault_va:016X}")
        };
        let access_detail = if code == 0xC000_0005 {
            let op = unsafe { (*rec).ExceptionInformation[0] };
            let target = unsafe { (*rec).ExceptionInformation[1] };
            let op_str = match op {
                0 => "READ",
                1 => "WRITE",
                8 => "DEP_EXEC",
                _ => "ACCESS",
            };
            format!(" ({op_str} at 0x{target:016X})")
        } else {
            String::new()
        };
        append_diagnostic_log(&format!(
            "[HivorBuild][VEH] Unhandled exception 0x{code:08X} at {rva_note}{access_detail}"
        ));
        if let Ok(hist) = last_trap_events().lock() {
            if !hist.is_empty() {
                append_diagnostic_log(&format!(
                    "[HivorBuild][VEH] Recent unresolved ABI trap calls: {:?}",
                    *hist
                ));
            }
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    pub struct MappedImage {
        base: *mut u8,
        image_size: usize,
        entry_rva: u32,
        pdata_ptr: Option<*mut IMAGE_RUNTIME_FUNCTION_ENTRY>,

        tls_callbacks: Vec<usize>,
        trap_page: Option<*mut u8>,
        loaded_modules: Vec<HMODULE>,
        pub report: LoadReport,
    }

    struct VirtualRegion(*mut c_void);
    impl Drop for VirtualRegion {
        fn drop(&mut self) {
            if !self.0.is_null() { unsafe { let _ = VirtualFree(self.0, 0, MEM_RELEASE); } }
        }
    }
    #[derive(Default)]
    struct ModuleHandles(Vec<HMODULE>);
    impl std::ops::Deref for ModuleHandles {
        type Target = Vec<HMODULE>;
        fn deref(&self) -> &Self::Target { &self.0 }
    }
    impl std::ops::DerefMut for ModuleHandles {
        fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
    }
    impl Drop for ModuleHandles {
        fn drop(&mut self) { for h in self.0.drain(..).rev() { unsafe { let _ = FreeLibrary(h); } } }
    }

    impl MappedImage {
        pub fn map_from_file(path: &Path, options: &LoadOptions) -> Result<Self, PeError> {
            let (pe, raw) = PeImage::from_file(path)?;
            Self::map_bytes(&pe, &raw, options)
        }

        pub fn map_bytes(pe: &PeImage, raw: &[u8], options: &LoadOptions) -> Result<Self, PeError> {
            let audit = plan_image_load(pe)?;
            let image_size = pe.image_size as usize;

            if let Ok(mut lp) = log_file_path().lock() {
                *lp = options.log_path.clone();
            }

            // Attempt preferred ImageBase first, then fall back to OS-chosen address.
            let preferred = pe.image_base as *const c_void;
            let mut base_ptr = unsafe {
                VirtualAlloc(
                    Some(preferred),
                    image_size,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if base_ptr.is_null() {
                base_ptr = unsafe {
                    VirtualAlloc(None, image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
                };
            }
            if base_ptr.is_null() {
                return Err(PeError::Io(format!(
                    "VirtualAlloc failed for {image_size} bytes"
                )));
            }

            let mut image_guard = VirtualRegion(base_ptr);
            let base = base_ptr.cast::<u8>();
            let base_addr = base as usize;
            let delta = (base_addr as u64).wrapping_sub(pe.image_base) as i64;

            if delta != 0 && pe.relocations.is_empty() {
                return Err(PeError::UnsupportedFormat("preferred image base unavailable and image has no relocations".into()));
            }
            // A public PeImage may have been paired with different bytes; validate the source extents too.
            for sec in &pe.sections {
                if sec.raw_size > 0 && (sec.raw_offset as usize).checked_add(sec.raw_size as usize).is_none_or(|end| end > raw.len()) {
                    return Err(PeError::Truncated("mapped section source"));
                }
            }
            let image_slice = unsafe { std::slice::from_raw_parts_mut(base, image_size) };
            let header_copy = (pe.header_size as usize).min(raw.len()).min(image_size);
            image_slice[..header_copy].copy_from_slice(&raw[..header_copy]);

            // Copy initialized section bytes (VirtualAlloc guarantees zero-filled BSS tail).
            for sec in &pe.sections {
                if sec.raw_size > 0 {
                    let dst_start = sec.rva as usize;
                    let copy_len = (sec.raw_size as usize).min(image_size - dst_start);
                    let src_start = sec.raw_offset as usize;
                    image_slice[dst_start..dst_start + copy_len]
                        .copy_from_slice(&raw[src_start..src_start + copy_len]);
                }
            }

            // Apply base relocations if loaded away from preferred ImageBase.
            let relocations_applied =
                apply_relocations_in_buffer(image_slice, &pe.relocations, delta)?;

            // Allocate executable per-symbol trap thunk table for any unresolved imports.
            let max_thunks = pe.import_symbol_count().max(1);
            let thunk_bytes = ((max_thunks * 32) + 4095) & !4095;
            let trap_page_ptr = unsafe {
                VirtualAlloc(None, thunk_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
            };
            let mut trap_guard = VirtualRegion(trap_page_ptr);
            if trap_page_ptr.is_null() { return Err(PeError::Io("VirtualAlloc failed for diagnostic import traps".into())); }
            let trap_page = if trap_page_ptr.is_null() {
                None
            } else {
                Some(trap_page_ptr.cast::<u8>())
            };

            let mut next_trap_slot = 0usize;
            if let Ok(mut labels) = trap_labels().lock() {
                labels.clear();
            }

            let mut alloc_trap_for = |dll: &str, sym_display: &str| -> usize {
                let label = format!("{dll}!{sym_display}");
                if let Some(tp) = trap_page {
                    let slot = next_trap_slot;
                    next_trap_slot += 1;
                    if let Ok(mut labels) = trap_labels().lock() {
                        labels.push(label);
                    }
                    let stub =
                        encode_x64_trap_thunk(slot as u32, trap_dispatcher as *const () as usize);
                    unsafe {
                        let dst = tp.add(slot * 32);
                        std::ptr::copy_nonoverlapping(stub.as_ptr(), dst, 32);
                        dst as usize
                    }
                } else {
                    trap_dispatcher as *const () as usize
                }
            };

            // Resolve IAT entries cleanly.
            let mut loaded_modules = ModuleHandles::default();
            let mut module_cache: HashMap<String, HMODULE> = HashMap::new();
            let mut resolved_native = 0usize;
            let mut resolved_bridges = 0usize;
            let resolved_provisional = 0usize;
            let mut resolved_clean_redist = 0usize;
            let mut bound_to_traps = 0usize;
            let mut rejected_tainted_dlls: Vec<String> = Vec::new();
            let mut warnings = Vec::new();

            for module in pe.all_imports() {
                let dll_lower = module.dll.to_ascii_lowercase();
                for sym in &module.symbols {
                    let status = crate::platform::contracts::classify_import(&module.dll, sym);
                    let target_fn: usize = match status {
                        ContractStatus::NativeSystem => {
                            let hmod = load_system_dll(
                                &dll_lower,
                                &module.dll,
                                &mut module_cache,
                                &mut loaded_modules,
                            );
                            match hmod.and_then(|h| {
                                if dll_lower == "gameinput.dll" &&
                                    matches!(sym, ImportSymbol::Ordinal { ordinal: 1, .. })
                                {
                                    // The official import library names this ordinal
                                    // GameInputCreate; verify the installed provider.
                                    crate::input::resolve_gameinput_v0_ordinal(h)
                                } else {
                                    resolve_proc(h, sym)
                                }
                            }) {
                                Some(addr) => {
                                    resolved_native += 1;
                                    addr
                                }
                                None => {
                                    let dn = sym.display_name();
                                    warnings.push(format!(
                                        "System import unresolved: {}!{dn}",
                                        module.dll
                                    ));
                                    bound_to_traps += 1;
                                    alloc_trap_for(&module.dll, &dn)
                                }
                            }
                        }
                        ContractStatus::ImplementedBridge { .. } => {
                            match resolve_runtime_bridge(
                                &dll_lower,
                                sym,
                                options,
                                &mut module_cache,
                                &mut loaded_modules,
                                &mut rejected_tainted_dlls,
                            ) {
                                Some(addr) => {
                                    resolved_bridges += 1;
                                    addr
                                }
                                None => {
                                    let dn = sym.display_name();
                                    warnings.push(format!(
                                        "Runtime bridge unavailable: {}!{dn}",
                                        module.dll
                                    ));
                                    bound_to_traps += 1;
                                    alloc_trap_for(&module.dll, &dn)
                                }
                            }
                        }
                        ContractStatus::ProvisionalXboxBridge { .. } => {
                            let dn = sym.display_name();
                            bound_to_traps += 1;
                            alloc_trap_for(&module.dll, &dn)
                        }
                        ContractStatus::CleanRedistributableRequired { candidate_dll, .. } => {
                            if options.allow_clean_redistributables {
                                if let Some(game_dir) = options.game_dir.as_deref() {
                                    let candidate_path = game_dir.join(candidate_dll);
                                    match load_verified_local_dll(
                                        &candidate_path,
                                        &mut module_cache,
                                        &mut loaded_modules,
                                        &mut rejected_tainted_dlls,
                                    )
                                    .and_then(|h| resolve_proc(h, sym))
                                    {
                                        Some(addr) => {
                                            resolved_clean_redist += 1;
                                            addr
                                        }
                                        None => {
                                            let dn = sym.display_name();
                                            bound_to_traps += 1;
                                            alloc_trap_for(&module.dll, &dn)
                                        }
                                    }
                                } else {
                                    let dn = sym.display_name();
                                    bound_to_traps += 1;
                                    alloc_trap_for(&module.dll, &dn)
                                }
                            } else {
                                let dn = sym.display_name();
                                bound_to_traps += 1;
                                alloc_trap_for(&module.dll, &dn)
                            }
                        }
                        ContractStatus::UnimplementedXboxAbi { .. } => {
                            let dn = sym.display_name();
                            bound_to_traps += 1;
                            alloc_trap_for(&module.dll, &dn)
                        }
                    };

                    let iat_off = sym.iat_rva() as usize;
                    let target = image_slice.get_mut(iat_off..iat_off.saturating_add(8))
                        .ok_or(PeError::InvalidRva(sym.iat_rva()))?;
                    target.copy_from_slice(&(target_fn as u64).to_le_bytes());
                }
            }

            // Flip trap thunk page to RX and flush CPU instruction cache.
            if let Some(tp) = trap_page {
                let mut old_tp = PAGE_PROTECTION_FLAGS(0);
                unsafe {
                    VirtualProtect(tp.cast::<c_void>(), thunk_bytes, PAGE_EXECUTE_READ, &mut old_tp)
                        .map_err(|e| PeError::Io(format!("trap protection: {e}")))?;
                    let _ = FlushInstructionCache(
                        GetCurrentProcess(),
                        Some(tp.cast::<c_void>()),
                        thunk_bytes,
                    );
                }
            }

            // TlsAlloc/TlsSetValue implement dynamic TLS, not the PE static TLS vector.
            // Keep a diagnostic map only until the OS loader/static-TLS contract is implemented.
            let tls_index_allocated = None;
            let tls_callbacks: Vec<usize> = pe.tls.as_ref().map(|tls| {
                tls.callback_rvas.iter().map(|rva| base_addr + *rva as usize).collect()
            }).unwrap_or_default();
            let xmem_hooks_detected = pe.exports.iter().any(|e| e.name == "__XMemAllocationHooks__");
            let mut execution_restrictions = Vec::new();
            if let Some(tls) = &pe.tls {
                execution_restrictions.push("PE static TLS requires OS loader registration and per-thread initialization; TlsSetValue is not equivalent".into());
                warnings.push(format!(
                    "Static TLS metadata: template={} bytes; zero-fill={}; index VA=0x{:016X}; callback RVAs={:X?}. No TLS initialization or callback was executed",
                    tls.end_address_of_raw_data - tls.start_address_of_raw_data,
                    tls.size_of_zero_fill, tls.address_of_index, tls.callback_rvas
                ));
            }
            if !pe.delay_imports.is_empty() {
                execution_restrictions.push("Delay imports were inspected/eagerly bound for diagnostics; delay-helper module handles and unload semantics are not implemented".into());
            }
            if let Some(config) = pe.load_config {
                let address = |value: Option<u64>| value.map(|value| format!("0x{value:016X}")).unwrap_or_else(|| "absent".into());
                let flags = config.guard_flags.map(|value| format!("0x{value:08X}")).unwrap_or_else(|| "absent".into());
                execution_restrictions.push(format!(
                    "PE load configuration requires OS loader processing: Size={}; SecurityCookie={}; DLL_GUARD_CF={}; GuardFlags={}; CF check slot={}; dispatch slot={}; function count={:?}; EH continuation count={:?}. The diagnostic mapper does not initialize these fields",
                    config.size, address(config.security_cookie), pe.dll_characteristics & 0x4000 != 0,
                    flags, address(config.guard_cf_check_function_pointer), address(config.guard_cf_dispatch_function_pointer),
                    config.guard_cf_function_count, config.guard_eh_continuation_count
                ));
            }
            if xmem_hooks_detected {
                execution_restrictions.push("__XMemAllocationHooks__ was detected but its undocumented data layout was not dereferenced or installed".into());
            }

            let pdata = pe.directories[3];
            if pdata.rva != 0 {
                let table = image_slice.get(pdata.rva as usize..pdata.rva as usize + pdata.size as usize)
                    .ok_or(PeError::InvalidRva(pdata.rva))?;
                let mut previous_begin = None;
                for row in table.chunks_exact(12) {
                    let begin = u32::from_le_bytes(row[0..4].try_into().unwrap());
                    let end = u32::from_le_bytes(row[4..8].try_into().unwrap());
                    let unwind = u32::from_le_bytes(row[8..12].try_into().unwrap());
                    if begin >= end || end > pe.image_size || unwind >= pe.image_size
                        || previous_begin.is_some_and(|previous| begin < previous)
                    { return Err(PeError::InvalidStructure("invalid/unsorted x64 runtime function table entry".into())); }
                    previous_begin = Some(begin);
                }
            }

            // Apply final per-section memory protections (W^X) and flush instruction cache.
            let mut old_prot = PAGE_PROTECTION_FLAGS(0);
            unsafe {
                VirtualProtect(base_ptr, header_copy, PAGE_READONLY, &mut old_prot).map_err(|e| PeError::Io(format!("header protection: {e}")))?;
            }
            for sec in &pe.sections {
                let prot = match (sec.is_executable(), sec.is_readable(), sec.is_writable()) {
                    (true, true, true) => PAGE_EXECUTE_READWRITE,
                    (true, true, false) => PAGE_EXECUTE_READ,
                    (true, false, false) => PAGE_EXECUTE,
                    (false, true, true) => PAGE_READWRITE,
                    (false, true, false) => PAGE_READONLY,
                    _ => PAGE_NOACCESS,
                };
                let size = sec.mapped_size() as usize;
                if size > 0 {
                    let sec_ptr = unsafe { base.add(sec.rva as usize).cast::<c_void>() };
                    unsafe {
                        VirtualProtect(sec_ptr, size, prot, &mut old_prot).map_err(|e| PeError::Io(format!("section protection: {e}")))?;
                    }
                }
            }
            unsafe {
                FlushInstructionCache(GetCurrentProcess(), Some(base_ptr), image_size).map_err(|e| PeError::Io(format!("instruction cache flush: {e}")))?;
            }

            // Register x64 SEH unwind table (.pdata) so exceptions unwind cleanly.
            let mut pdata_ptr = None;
            let pdata_dir = pe.directories[3];
            if pdata_dir.rva != 0 && pdata_dir.size >= 12 {
                if pdata_dir.rva as u64 + pdata_dir.size as u64 > image_size as u64 || pdata_dir.size % 12 != 0 {
                    return Err(PeError::InvalidStructure("invalid runtime function table extent".into()));
                }
                let entry_count = pdata_dir.size / 12;
                let table_ptr = unsafe {
                    base.add(pdata_dir.rva as usize)
                        .cast::<IMAGE_RUNTIME_FUNCTION_ENTRY>()
                };
                let table_slice =
                    unsafe { std::slice::from_raw_parts(table_ptr, entry_count as usize) };
                let ok = unsafe { RtlAddFunctionTable(table_slice, base_addr as u64) };
                if ok {
                    pdata_ptr = Some(table_ptr);
                } else {
                    execution_restrictions.push("RtlAddFunctionTable failed for .pdata section".into());
                }
            }

            rejected_tainted_dlls.sort();
            rejected_tainted_dlls.dedup();

            let report = LoadReport {
                base_address: base_addr,
                preferred_base: pe.image_base,
                relocation_delta: delta,
                relocations_applied,
                pdata_registered: pdata_ptr.is_some(),
                tls_present: pe.tls.is_some(),
                tls_index_allocated,
                tls_callback_count: tls_callbacks.len(),
                xmem_hooks_detected,
                resolved_native,
                resolved_bridges,
                resolved_provisional,
                resolved_clean_redist,
                bound_to_traps,
                rejected_tainted_dlls,
                audit,
                warnings,
                execution_restrictions,
            };

            image_guard.0 = ptr::null_mut();
            trap_guard.0 = ptr::null_mut();
            Ok(Self {
                base,
                image_size,
                entry_rva: pe.entry_rva,
                pdata_ptr,

                tls_callbacks,
                trap_page,
                loaded_modules: std::mem::take(&mut loaded_modules.0),
                report,
            })
        }

        pub fn entry_point_address(&self) -> usize {
            (self.base as usize) + (self.entry_rva as usize)
        }

        /// Only for explicitly authorized, freestanding images whose entry point has a
        /// caller-verified `extern "system" fn() -> i32` ABI. A normal EXE CRT startup
        /// is not such a function and requires OS process-loader integration.
        /// # Safety
        /// The caller must verify the entry ABI and all process/thread assumptions.
        /// Unverified contracts, static TLS and load-config requirements are rejected.
        /// Transfer control
        /// to the mapped engine's PE32+ entry point with a diagnostic Vectored Exception Handler
        /// installed to record exact faulting RVAs and unresolved ABI trap calls.
        pub unsafe fn invoke_entry_point(&self) -> Result<i32, String> {
            validate_execution_contracts(&self.report.audit)?;
            if self.report.bound_to_traps != 0 || !self.report.execution_restrictions.is_empty() {
                return Err(format!("Image remains diagnostic-only: {} unresolved imports; {}", self.report.bound_to_traps, self.report.execution_restrictions.join("; ")));
            }
            ACTIVE_IMAGE_BASE.store(self.base as usize, Ordering::Release);
            ACTIVE_IMAGE_END.store((self.base as usize) + self.image_size, Ordering::Release);

            let veh = unsafe { AddVectoredExceptionHandler(1, Some(vectored_exception_logger)) };

            // Execute PE static TLS callbacks first (DLL_PROCESS_ATTACH = 1).
            type TlsCallbackFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void);
            for &cb_va in &self.tls_callbacks {
                let cb: TlsCallbackFn = unsafe { std::mem::transmute(cb_va) };
                unsafe { cb(self.base.cast::<c_void>(), 1, ptr::null_mut()) };
            }

            // Transfer control to PE32+ entry point (`int mainCRTStartup()`).
            type EntryFn = unsafe extern "system" fn() -> i32;
            let entry: EntryFn = unsafe { std::mem::transmute(self.entry_point_address()) };
            let exit_code = unsafe { entry() };

            if !veh.is_null() {
                unsafe {
                    let _ = RemoveVectoredExceptionHandler(veh);
                }
            }
            ACTIVE_IMAGE_BASE.store(0, Ordering::Release);
            ACTIVE_IMAGE_END.store(0, Ordering::Release);
            Ok(exit_code)
        }
    }

    impl Drop for MappedImage {
        fn drop(&mut self) {
            unsafe {
                if let Some(pdata) = self.pdata_ptr.take() {
                    let _ = RtlDeleteFunctionTable(pdata);
                }
                if let Some(tp) = self.trap_page.take() {
                    let _ = VirtualFree(tp.cast::<c_void>(), 0, MEM_RELEASE);
                }
                for hmod in self.loaded_modules.drain(..) {
                    let _ = FreeLibrary(hmod);
                }
                if !self.base.is_null() {
                    let _ = VirtualFree(self.base.cast::<c_void>(), 0, MEM_RELEASE);
                    self.base = ptr::null_mut();
                }
            }
        }
    }

    fn load_system_dll(
        key: &str,
        dll_name: &str,
        cache: &mut HashMap<String, HMODULE>,
        owned: &mut Vec<HMODULE>,
    ) -> Option<HMODULE> {
        if let Some(&h) = cache.get(key) {
            return Some(h);
        }
        let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe {
            LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .ok()?;
        cache.insert(key.to_string(), h);
        owned.push(h);
        Some(h)
    }

    /// Load a local DLL after a static independence screen of its imports and forwarders.
    /// This screen is not vendor authentication or proof of a console ABI. It rejects dependencies
    /// to forbidden third-party port runtimes (`gta6_runtime.dll`, `gta6_native.exe`, `larp.dll`).
    fn load_verified_local_dll(
        path: &Path,
        cache: &mut HashMap<String, HMODULE>,
        owned: &mut Vec<HMODULE>,
        rejected_tainted: &mut Vec<String>,
    ) -> Option<HMODULE> {
        let key = path.to_string_lossy().to_ascii_lowercase();
        if let Some(&h) = cache.get(&key) {
            return Some(h);
        }
        if !path.is_file() {
            return None;
        }
        if let Err(reason) = verify_dll_independence(path) {
            rejected_tainted.push(reason);
            return None;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            LoadLibraryExW(
                PCWSTR(wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .ok()?;
        cache.insert(key, h);
        owned.push(h);
        Some(h)
    }

    fn resolve_proc(hmod: HMODULE, sym: &ImportSymbol) -> Option<usize> {
        match sym {
            ImportSymbol::Named { name, .. } => {
                let cstr = CString::new(name.as_str()).ok()?;
                let ptr = unsafe { GetProcAddress(hmod, PCSTR(cstr.as_ptr().cast::<u8>())) }?;
                Some(ptr as usize)
            }
            ImportSymbol::Ordinal { ordinal, .. } => {
                let ptr = unsafe { GetProcAddress(hmod, PCSTR((*ordinal as usize) as *const u8)) }?;
                Some(ptr as usize)
            }
        }
    }

    fn resolve_runtime_bridge(
        dll_lower: &str,
        sym: &ImportSymbol,
        options: &LoadOptions,
        cache: &mut HashMap<String, HMODULE>,
        owned: &mut Vec<HMODULE>,
        rejected_tainted: &mut Vec<String>,
    ) -> Option<usize> {
        let name = match sym {
            ImportSymbol::Named { name, .. } => name.as_str(),
            ImportSymbol::Ordinal { .. } => return None,
        };
        match (dll_lower, name) {
            ("d3d12_xs.dll", "D3D12SerializeVersionedRootSignature") => {
                let h = load_system_dll("d3d12.dll", "d3d12.dll", cache, owned)?;
                resolve_proc(h, sym)
            }
            ("xcrdapi.dll", "DStorageGetFactory") => {
                // Route through our COM IID-inspecting bridge so desktop IIDs forward to verified
                // dstoragecore.dll + dstorage.dll while Scarlett IDStorageFactoryX* IIDs log and
                // return E_NOINTERFACE instead of passing back an incompatible vtable.
                xbox::dstorage::abi::resolve_symbol(name)
            }
            ("libhttpclient.gdk.dll", _) => {
                // Prefer our clean official Microsoft `libHttpClient.dll` (compiled from
                // `reference/sdk/libHttpClient` alongside hivorbuild.exe) when present and
                // screened for independence; the shared provider resolves real upstream exports only.
                let mut candidate_dirs: Vec<PathBuf> = Vec::new();
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(parent) = exe.parent() {
                        candidate_dirs.push(parent.to_path_buf());
                    }
                }
                if let Some(gd) = options.game_dir.as_deref() {
                    if !candidate_dirs.iter().any(|d| d == gd) {
                        candidate_dirs.push(gd.to_path_buf());
                    }
                }
                for dir in candidate_dirs {
                    let official_dll = dir.join("libHttpClient.dll");
                    if let Some(h) =
                        load_verified_local_dll(&official_dll, cache, owned, rejected_tainted)
                    {
                        if let Some(addr) = resolve_proc(h, sym) {
                            return Some(addr);
                        }
                    }
                }
                xbox::http_client::abi::resolve_symbol(name)
            }
            _ => xbox::resolve_xbox_symbol(dll_lower, name),
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use win64::MappedImage;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::pe::PeImage;

    #[test]
    fn validates_synthetic_image_load_plan() {
        let raw = crate::platform::pe::tests::build_synthetic_pe32_plus();
        let pe = PeImage::parse(&raw).expect("valid PE");
        let report = plan_image_load(&pe).expect("load plan succeeds");
        assert_eq!(report.total_symbols, 1);
        assert_eq!(report.provisional_xbox_symbols, 1);
        assert!(validate_execution_contracts(&report).is_err());
    }

    #[test]
    fn encodes_valid_x64_diagnostic_trap_thunk() {
        let stub = encode_x64_trap_thunk(0x1234_5678, 0x0000_7FF7_CAFE_BABE);
        assert_eq!(stub[0], 0xB9);
        assert_eq!(&stub[1..5], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&stub[5..7], &[0x48, 0xB8]);
        assert_eq!(&stub[7..15], &0x0000_7FF7_CAFE_BABEu64.to_le_bytes());
        assert_eq!(&stub[15..17], &[0xFF, 0xE0]);
        assert!(stub[17..].iter().all(|&b| b == 0xCC));
    }
}
