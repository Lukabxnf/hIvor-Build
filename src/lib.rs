//! Independent Windows x64 native DirectX 12 runtime & engine bootstrap.
//!
//! Organized into seven clean subsystems:
//! - `platform`: CLI config, double-click discovery, QPC timer, PE32+ parser/loader, ABI contracts
//! - `graphics`: Native desktop DirectX 12 renderer, dynamic Agility SDK loader, SM 6.x probing, upload ring
//! - `memory`: Aligned virtual pools, Windows `VirtualAlloc2`+`MapViewOfFile3` shared physical aliasing, APU mapper
//! - `streaming`: Multi-threaded priority I/O scheduler, `9FPR`/`RDS5` archive validator, DirectStorage loader
//! - `audio`: PCM ring buffer, software mixer, native XAudio2.9 backend
//! - `input`: Deadzone math, live `GameInput.dll` ordinal #1 probe, XInput and keyboard polling
//! - `xbox`: Independent Scarlett compatibility bridges (XMem, D3D12.X, XG, BVH, FFX, DirectStorage, WinHTTP, Bink2 guard)

pub mod audio;
pub mod graphics;
pub mod input;
pub mod memory;
pub mod platform;
pub mod streaming;
pub mod xbox;

use platform::{RunMode, RuntimeConfig};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn run(config: &RuntimeConfig) -> Result<(), String> {
    match config.mode {
        RunMode::Launch => run_engine_launch(config),
        RunMode::Inspect => run_inspect(config),
        RunMode::ProbeLoad => run_probe_load(config),
        RunMode::SelfTest => run_self_test(config),
        RunMode::Dx12Smoke => run_dx12_smoke_loop(config),
    }
}

struct LaunchLog {
    path: PathBuf,
    buffer: Vec<String>,
}

impl LaunchLog {
    fn create(dir: &Path) -> Self {
        let path = dir.join("gta-vi-native.log");
        let _ = std::fs::write(&path, "");
        Self {
            path,
            buffer: Vec::new(),
        }
    }

    fn line(&mut self, msg: impl AsRef<str>) {
        let s = msg.as_ref();
        println!("{s}");
        self.buffer.push(s.to_string());
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{s}");
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn summary_tail(&self, max_lines: usize) -> String {
        let start = self.buffer.len().saturating_sub(max_lines);
        self.buffer[start..].join("\n")
    }
}

/// Default double-click entry path:
/// 1. Detect local game directory (`C:\Games\GTA VI\` or `--game-dir`).
/// 2. Locate and verify `game_scarlett_master.exe` + `9FPR` / `RDS5` archives.
/// 3. Initialize native Windows x64 subsystems (D3D12 + Agility SDK, DirectStorage, XAudio2.9, GameInput/XInput, WinHTTP).
/// 4. Map, relocate, initialize static TLS + SEH `.pdata`, wire `__XMemAllocationHooks__`, and bind all 587 IAT imports.
/// 5. Launch the original engine entry point with per-symbol ABI trap & Vectored Exception logging.
fn run_engine_launch(config: &RuntimeConfig) -> Result<(), String> {
    let exe_dir = platform::current_exe_dir();
    let game_dir = config.game_dir.clone().unwrap_or_else(|| exe_dir.clone());
    let mut log = LaunchLog::create(&game_dir);

    let cpu = platform::cpu::CpuProfile::detect();
    log.line("=== GTA VI Native (Windows x64 DirectX 12 Bootstrap) ===");
    log.line(format!("CPU Profile:    {}", cpu.summary_line()));
    log.line(format!("Launcher dir:   {}", exe_dir.display()));
    log.line(format!("Game directory: {}", game_dir.display()));
    log.line(format!("Diagnostic log: {}", log.path.display()));

    // 1. Inspect local archive data (9FPR / RDS5)
    match streaming::inspect_local_game_dir(&game_dir) {
        Ok(inv) => {
            log.line(format!(
                "[DATA] RPF={} (9FPR={}), TTPF={} (RDS5={}), unexpected_hdr={}, data/={}, pack/={}, total={:.2} GiB",
                inv.rpf_count,
                inv.rpf_9fpr_count,
                inv.ttpf_count,
                inv.ttpf_rds5_count,
                inv.unexpected_header_count,
                inv.has_data_dir,
                inv.has_pack_dir,
                inv.total_data_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            ));
        }
        Err(e) => {
            log.line(format!("[WARN] Could not scan game directory: {e}"));
        }
    }

    // 2. Locate game_scarlett_master.exe
    let Some(engine_exe) = platform::discover_original_engine_exe(config, &game_dir) else {
        let msg = format!(
            "Original engine binary 'game_scarlett_master.exe' was not found in '{}'.\n\
             Place hIvor.exe directly inside your game directory (e.g. C:\\Games\\GTA VI\\)\n\
             or pass --exe <path-to-game_scarlett_master.exe>.",
            game_dir.display()
        );
        log.line(format!("[ERROR] {msg}"));
        platform::show_double_click_notice("GTA VI Native — Engine Binary Missing", &msg, true);
        return Err(msg);
    };

    log.line(format!("[EXE] Discovered: {}", engine_exe.display()));
    let (pe, raw) = match platform::pe::PeImage::from_file(&engine_exe) {
        Ok(parsed) => parsed,
        Err(e) => {
            let file_len = std::fs::metadata(&engine_exe).map(|m| m.len()).unwrap_or(0);
            let extra = if file_len < 1024 {
                " (file is <1 KiB — likely an unmaterialized Git LFS pointer; pull full 120,181,760-byte binary)"
            } else {
                ""
            };
            let msg = format!(
                "Failed to parse '{}': {e}{extra}",
                engine_exe.display()
            );
            log.line(format!("[ERROR] {msg}"));
            platform::show_double_click_notice("GTA VI Native — Invalid PE Binary", &msg, true);
            return Err(msg);
        }
    };

    log.line(format!(
        "[EXE] Size={} bytes, SHA-256={}, OriginalMatch={}",
        pe.file_bytes,
        pe.sha256,
        pe.matches_original_scarlett_hash()
    ));

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        // Configure Win32 DLL search directory so native redistributables beside the exe resolve cleanly.
        {
            use windows::Win32::System::LibraryLoader::{AddDllDirectory, SetDllDirectoryW};
            use windows::core::PCWSTR;
            let w: Vec<u16> = game_dir
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let _ = AddDllDirectory(PCWSTR(w.as_ptr()));
                let _ = SetDllDirectoryW(PCWSTR(w.as_ptr()));
            }
        }

        // 3. Initialize native DirectX 12 runtime (with dynamic Agility SDK & SM 6.x probing)
        let renderer = graphics::D3D12Renderer::initialize(
            None,
            config.width,
            config.height,
            config.vsync,
            config.use_warp,
            config.debug_layer,
            Some(&game_dir),
        )?;
        let cap = &renderer.capabilities;
        let vram_policy = graphics::VramBudgetPolicy::for_adapter(
            cap.dedicated_vram_bytes,
            cap.vram_budget_bytes,
            cap.vram_current_usage_bytes,
            cap.uma,
        );
        // Wire shared D3D12 device and search directories into our Xbox compatibility bridges.
        xbox::dstorage::set_dstorage_search_dir(Some(game_dir.clone()));
        xbox::ffx::set_search_dir(Some(game_dir.clone()));
        xbox::ffx::set_shared_d3d12_device(renderer.device_raw_ptr());

        log.line(format!(
            "[D3D12] Adapter='{}', VRAM={:.2} GiB (budget={:.2} GiB, UMA={}, pressure={:?}, staging={}MiB), FL={}, SM={}, AgilitySDK={:?}, DXR={}, Mesh={}, EnhancedBarriers={}",
            cap.adapter_name,
            cap.dedicated_vram_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            cap.vram_budget_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            cap.uma,
            vram_policy.pressure,
            vram_policy.recommended_staging_mb,
            cap.feature_level,
            cap.shader_model,
            cap.agility_sdk_version,
            cap.raytracing_tier,
            cap.mesh_shader_tier,
            cap.enhanced_barriers
        ));
        if cap.extended.valid {
            let ext = &cap.extended;
            log.line(format!(
                "[D3D12-EXT] WaveOps={} ({}..{} lanes), StdSwizzle64KB={}, VRS={}, SamplerFeedback={}, ReBAR_GPUUploadHeap={}, WorkGraphs={}, TightAlign={}, MaxGPUVABits={}/{}",
                ext.wave_ops,
                ext.wave_lane_count_min,
                ext.wave_lane_count_max,
                ext.standard_swizzle_64kb,
                ext.vrs_tier,
                ext.sampler_feedback_tier,
                ext.gpu_upload_heap_supported,
                ext.work_graphs_tier,
                ext.tight_alignment_tier,
                ext.max_gpu_va_bits_per_resource,
                ext.max_gpu_va_bits_per_process
            ));
        }

        // 4. Probe DirectStorage 1.4.0, XAudio2.9, GameInput/XInput, and clean Bink2 redistributable
        let ds = streaming::probe_direct_storage_with_device(
            Some(&game_dir),
            renderer.device_raw_ptr(),
            vram_policy.recommended_staging_mb,
        );
        log.line(format!(
            "[DSTORAGE] available={}, factory1={}, core_loaded={}, live_queue={}, codecs=(GDeflate={}, Zstd={}), staging={}MiB, fallback_cfg={}, source='{}' — {}",
            ds.available,
            ds.factory1_available,
            ds.core_loaded,
            ds.live_queue_verified,
            ds.gdeflate_codec,
            ds.zstd_codec,
            ds.staging_buffer_mb,
            ds.used_fallback_config,
            ds.source,
            ds.detail
        ));

        let _audio_engine = match audio::NativeAudioEngine::initialize() {
            Ok(a) => {
                log.line(format!(
                    "[AUDIO] {} ({} Hz, {} ch, scarlett_hw_dsp={})",
                    a.info.backend, a.info.sample_rate, a.info.channels, a.info.hardware_dsp_supported
                ));
                Some(a)
            }
            Err(e) => {
                log.line(format!("[AUDIO][WARN] {e}"));
                None
            }
        };

        let mut input = input::InputSystem::initialize();
        let snap = input.poll();
        let connected_pads = snap.gamepads.iter().filter(|g| g.connected).count();
        log.line(format!(
            "[INPUT] GameInput.dll={}, GameInputServiceLive={}, hr={:?}, XInputPads={}",
            snap.gameinput_dll_available,
            snap.gameinput_service_live,
            snap.gameinput_hresult.map(|h| format!("0x{h:08X}")),
            connected_pads
        ));

        match xbox::bink2::probe_clean_bink2(&[&game_dir, &exe_dir]) {
            xbox::bink2::Bink2ProbeStatus::CleanRedistributableFound(p) => {
                log.line(format!("[BINK2] Verified clean official bink2w64.dll: {}", p.display()));
            }
            xbox::bink2::Bink2ProbeStatus::RejectedTainted { reason, .. } => {
                log.line(format!("[BINK2][BLOCKED] {reason}"));
            }
            xbox::bink2::Bink2ProbeStatus::Missing => {
                log.line("[BINK2] Clean official bink2w64.dll not present (Bink2Scarlett calls will trap cleanly)");
            }
        }

        // 5. Map, relocate, initialize TLS/SEH, and bind IAT for game_scarlett_master.exe
        let opts = platform::loader::LoadOptions {
            allow_clean_redistributables: config.allow_clean_redistributables,
            game_dir: Some(game_dir.clone()),
            log_path: Some(log.path.clone()),
        };
        let mapped = platform::loader::MappedImage::map_bytes(&pe, &raw, &opts)
            .map_err(|e| format!("Failed to map engine PE32+ image: {e}"))?;
        let r = &mapped.report;
        log.line(format!(
            "[LOADER] Base=0x{:016X} (delta=0x{:016X}, relocs={}), EntryVA=0x{:016X}, .pdata={}, TLS={:?} (callbacks={}), XMemHooks={}",
            r.base_address,
            r.relocation_delta as u64,
            r.relocations_applied,
            mapped.entry_point_address(),
            r.pdata_registered,
            r.tls_index_allocated,
            r.tls_callback_count,
            r.xmem_hooks_detected
        ));
        log.line(format!(
            "[IAT] total={} | Native={} | ImplementedBridge={} | ProvisionalXbox={} | CleanRedist={} | DiagnosticTraps={}",
            r.audit.total_symbols,
            r.resolved_native,
            r.resolved_bridges,
            r.resolved_provisional,
            r.resolved_clean_redist,
            r.bound_to_traps
        ));
        for t in &r.rejected_tainted_dlls {
            log.line(format!("[SECURITY][REJECTED] {t}"));
        }
        for w in &r.warnings {
            log.line(format!("[LOADER][WARN] {w}"));
        }

        if config.dry_run_launch {
            log.line("[LAUNCH] --dry-run specified: stopping cleanly before engine entry point jump.");
            return Ok(());
        }

        log.line("[LAUNCH] Transferring control to engine TLS callbacks and PE32+ entry point...");
        // Keep D3D12 device alive across engine execution.
        let _keep_renderer = renderer;
        let exit_code = unsafe { mapped.invoke_entry_point()? };
        log.line(format!("[LAUNCH] Engine entry point returned exit code {exit_code}."));
        if exit_code != 0 {
            let notice = format!(
                "Engine exited with code {exit_code}.\nSee full log: {}\n\nRecent diagnostics:\n{}",
                log.path.display(),
                log.summary_tail(12)
            );
            platform::show_double_click_notice("GTA VI Native — Engine Exit", &notice, true);
        }
        Ok(())
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = raw;
        let audit = platform::loader::plan_image_load(&pe)
            .map_err(|e| format!("Image load validation failed: {e}"))?;
        log.line(format!(
            "[PLAN] PE32+ valid ({} symbols: native={}, bridge={}, provisional={}, redist={}, unimplemented={})",
            audit.total_symbols,
            audit.native_system_symbols,
            audit.implemented_bridge_symbols,
            audit.provisional_xbox_symbols,
            audit.clean_redistributable_symbols,
            audit.unimplemented_xbox_symbols
        ));
        Err("Engine launch execution requires Windows x64. Use `--mode inspect --exe <path>` on non-Windows hosts.".into())
    }
}

fn run_inspect(config: &RuntimeConfig) -> Result<(), String> {
    let game_dir = config
        .game_dir
        .clone()
        .unwrap_or_else(platform::current_exe_dir);
    let exe = config
        .exe_path
        .clone()
        .or_else(|| platform::discover_original_engine_exe(config, &game_dir))
        .ok_or("--mode inspect requires --exe <path-to-pe32+> (or game_scarlett_master.exe in game dir)")?;
    let (pe, _) = platform::pe::PeImage::from_file(&exe)
        .map_err(|e| format!("Failed to parse PE '{}': {e}", exe.display()))?;
    let audit = platform::loader::plan_image_load(&pe)
        .map_err(|e| format!("Image load validation failed: {e}"))?;

    println!("=== PE32+ Static Inspection ===");
    println!("File:               {}", exe.display());
    println!("Size:               {} bytes", pe.file_bytes);
    println!("SHA-256:            {}", pe.sha256);
    println!(
        "Original match:     {}",
        if pe.matches_original_scarlett_hash() {
            "YES (game_scarlett_master.exe reference)"
        } else {
            "NO"
        }
    );
    println!(
        "ImageBase / Size:   0x{:016X} / {} bytes",
        pe.image_base, pe.image_size
    );
    println!("Entry RVA:          0x{:08X}", pe.entry_rva);
    println!("Sections:           {}", pe.sections.len());
    println!("Base Relocations:   {}", pe.relocations.len());
    println!("SEH .pdata entries: {}", pe.exception_entry_count);
    println!("Static TLS present: {}", pe.tls.is_some());
    println!("Named Exports:      {}", pe.exports.len());
    println!();
    println!("=== Import Contract Classification ===");
    println!("Total Modules:                  {}", audit.total_modules);
    println!("Total Symbols:                  {}", audit.total_symbols);
    println!("  Native Windows System:        {}", audit.native_system_symbols);
    println!(
        "  Implemented Rust Bridges:     {}",
        audit.implemented_bridge_symbols
    );
    println!(
        "  Provisional Xbox Bridges:     {} (require binary call-site verification)",
        audit.provisional_xbox_symbols
    );
    println!(
        "  Clean Redistributable Req.:   {} (tainted DLLs rejected)",
        audit.clean_redistributable_symbols
    );
    println!(
        "  Unimplemented Xbox ABI:       {} (per-symbol x64 E_NOTIMPL traps)",
        audit.unimplemented_xbox_symbols
    );

    if let Some(dir) = config.game_dir.as_deref() {
        print_game_dir_summary(dir)?;
    }
    Ok(())
}

fn print_game_dir_summary(dir: &Path) -> Result<(), String> {
    let inv = streaming::inspect_local_game_dir(dir)
        .map_err(|e| format!("Failed to inspect game directory '{}': {e}", dir.display()))?;
    let ds = streaming::probe_direct_storage(Some(dir));
    println!();
    println!("=== Local Game Data Directory ===");
    println!("Path:            {}", dir.display());
    println!("data/ & pack/:   {} / {}", inv.has_data_dir, inv.has_pack_dir);
    println!("RPF archives:    {} (valid 9FPR: {})", inv.rpf_count, inv.rpf_9fpr_count);
    println!("TTPF archives:   {} (valid RDS5: {})", inv.ttpf_count, inv.ttpf_rds5_count);
    println!("Unexpected hdrs: {}", inv.unexpected_header_count);
    println!(
        "Total data:      {:.2} GiB",
        inv.total_data_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    );
    println!(
        "DirectStorage:   {} (core_loaded={}, source={} — {})",
        if ds.available {
            "AVAILABLE"
        } else {
            "UNAVAILABLE"
        },
        ds.core_loaded,
        ds.source,
        ds.detail
    );
    Ok(())
}

fn run_probe_load(config: &RuntimeConfig) -> Result<(), String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let game_dir = config
            .game_dir
            .clone()
            .unwrap_or_else(platform::current_exe_dir);
        let exe = config
            .exe_path
            .clone()
            .or_else(|| platform::discover_original_engine_exe(config, &game_dir))
            .ok_or("--mode probe-load requires --exe <path-to-pe32+>")?;
        let opts = platform::loader::LoadOptions {
            allow_clean_redistributables: config.allow_clean_redistributables,
            game_dir: Some(game_dir),
            log_path: None,
        };
        let mapped = platform::loader::MappedImage::map_from_file(&exe, &opts)
            .map_err(|e| format!("PE mapping failed: {e}"))?;
        let r = &mapped.report;
        println!("=== PE32+ Virtual Mapping Probe (No Entry Execution) ===");
        println!("Mapped Base:        0x{:016X}", r.base_address);
        println!("Preferred Base:     0x{:016X}", r.preferred_base);
        println!("Relocation Delta:   0x{:016X}", r.relocation_delta as u64);
        println!("Relocs Applied:     {}", r.relocations_applied);
        println!("Entry Point VA:     0x{:016X}", mapped.entry_point_address());
        println!(".pdata Registered:  {}", r.pdata_registered);
        println!("Static TLS Index:   {:?} (callbacks: {})", r.tls_index_allocated, r.tls_callback_count);
        println!("XMem Hooks Wired:   {}", r.xmem_hooks_detected);
        println!("IAT Native System:  {}", r.resolved_native);
        println!("IAT Rust Bridges:   {}", r.resolved_bridges);
        println!("IAT Provisional:    {}", r.resolved_provisional);
        println!("IAT Clean Redist:   {}", r.resolved_clean_redist);
        println!("IAT Per-Sym Traps:  {}", r.bound_to_traps);
        for t in &r.rejected_tainted_dlls {
            println!("  [rejected] {t}");
        }
        for w in &r.warnings {
            println!("  [warn] {w}");
        }
        println!("Image cleanly unmapped on exit.");
        Ok(())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = config;
        Err("--mode probe-load requires Windows x64".into())
    }
}

fn run_self_test(config: &RuntimeConfig) -> Result<(), String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let search_dir = config
            .game_dir
            .clone()
            .unwrap_or_else(platform::current_exe_dir);
        let cpu = platform::cpu::CpuProfile::detect();
        println!("=== GTA VI Native — Windows x64 Runtime Self-Test ===");
        println!("[OK] CPU Profile: {}", cpu.summary_line());

        // 1. DirectX 12 Graphics Subsystem (with dynamic Agility SDK + SM 6.x + DirectX-Headers bridge)
        let mut renderer = graphics::D3D12Renderer::initialize(
            None,
            config.width,
            config.height,
            config.vsync,
            config.use_warp,
            config.debug_layer,
            Some(&search_dir),
        )?;
        let cap = &renderer.capabilities;
        let vram_policy = graphics::VramBudgetPolicy::for_adapter(
            cap.dedicated_vram_bytes,
            cap.vram_budget_bytes,
            cap.vram_current_usage_bytes,
            cap.uma,
        );
        xbox::dstorage::set_dstorage_search_dir(Some(search_dir.clone()));
        xbox::ffx::set_search_dir(Some(search_dir.clone()));
        xbox::ffx::set_shared_d3d12_device(renderer.device_raw_ptr());

        println!(
            "[OK] D3D12 Adapter: {} (VRAM: {:.2} GiB, Budget: {:.2} GiB, UMA: {}, Pressure: {:?}, Staging: {} MiB, AgilitySDK: {:?}, FL: {}, SM: {}, BindingTier: {}, DXR: {}, Mesh: {}, EnhancedBarriers: {}, Tearing: {})",
            cap.adapter_name,
            cap.dedicated_vram_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            cap.vram_budget_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            cap.uma,
            vram_policy.pressure,
            vram_policy.recommended_staging_mb,
            cap.agility_sdk_version,
            cap.feature_level,
            cap.shader_model,
            cap.resource_binding_tier,
            cap.raytracing_tier,
            cap.mesh_shader_tier,
            cap.enhanced_barriers,
            cap.tearing_supported
        );
        if cap.extended.valid {
            let ext = &cap.extended;
            println!(
                "[OK] D3D12 Extended (DirectX-Headers): WaveOps={} ({}..{}), StdSwizzle64KB={}, VRS={}, SamplerFeedback={}, ReBAR_GPUUploadHeap={}, WorkGraphs={}, TightAlign={}",
                ext.wave_ops,
                ext.wave_lane_count_min,
                ext.wave_lane_count_max,
                ext.standard_swizzle_64kb,
                ext.vrs_tier,
                ext.sampler_feedback_tier,
                ext.gpu_upload_heap_supported,
                ext.work_graphs_tier,
                ext.tight_alignment_tier
            );
        }
        let gpu_test = renderer.run_offscreen_self_test()?;
        println!(
            "[OK] D3D12 Offscreen GPU Round-Trip: root_sig={} bytes, fence={}, dxr_prebuild={:?}",
            gpu_test.root_signature_bytes,
            gpu_test.fence_completed_value,
            gpu_test.dxr_prebuild_result_bytes
        );

        // 2. Memory Subsystem (including Windows x64 VirtualAlloc2 + MapViewOfFile3 shared aliasing test!)
        {
            let mut mgr = memory::MemoryManager::new();
            let ptr = mgr
                .alloc_aligned(memory::MemoryPool::Graphics, 1024 * 1024, memory::PAGE_SIZE_64K)
                .map_err(|e| e.to_string())?;
            let pages = mgr.allocate_physical_pages(2).map_err(|e| e.to_string())?;
            mgr.write_physical_page(pages[0], 0, b"WIN64_ALIAS_TEST")
                .map_err(|e| e.to_string())?;
            let map_a = mgr
                .map_physical_pages_scatter(memory::MemoryPool::Graphics, &pages, None)
                .map_err(|e| e.to_string())?;
            let map_b = mgr
                .map_physical_pages_scatter(memory::MemoryPool::Graphics, &[pages[1], pages[0]], None)
                .map_err(|e| e.to_string())?;
            // Verify zero-copy cross-mapping shared aliasing on real Windows hardware!
            unsafe {
                std::ptr::copy_nonoverlapping(b"LIVE_SYNC".as_ptr(), map_a.base.as_ptr().add(32), 9);
                let alias_slice = std::slice::from_raw_parts(
                    map_b.base.as_ptr().add(memory::PAGE_SIZE_64K + 32),
                    9,
                );
                if alias_slice != b"LIVE_SYNC" {
                    return Err("Shared-memory scatter aliasing verification failed!".into());
                }
            }
            let stats = mgr.stats();
            println!(
                "[OK] Memory Manager: live={} bytes, phys_pages={}, shared_alias_mode={:?}, host_ram={:.2} GiB",
                stats.live_bytes,
                stats.physical_pages_allocated,
                map_a.mode,
                stats.system_total_phys_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            );
            mgr.unmap_physical_mapping(map_b.base)
                .map_err(|e| e.to_string())?;
            mgr.unmap_physical_mapping(map_a.base)
                .map_err(|e| e.to_string())?;
            mgr.free(ptr).map_err(|e| e.to_string())?;
            mgr.free_physical_pages(&pages).map_err(|e| e.to_string())?;
        }

        // 3. Audio Subsystem (XAudio2.9)
        match audio::NativeAudioEngine::initialize() {
            Ok(engine) => {
                println!(
                    "[OK] Audio Engine: {} ({} Hz, {} ch, scarlett_hw_dsp={})",
                    engine.info.backend,
                    engine.info.sample_rate,
                    engine.info.channels,
                    engine.info.hardware_dsp_supported
                );
            }
            Err(e) => {
                println!("[WARN] Audio Engine unavailable on this host: {e}");
            }
        }

        // 4. Input Subsystem (GameInput ordinal #1 live probe + XInput)
        let mut input = input::InputSystem::initialize();
        let snap = input.poll();
        let connected = snap.gamepads.iter().filter(|g| g.connected).count();
        println!(
            "[OK] Input System: GameInput.dll={}, GameInputServiceLive={}, hr={:?}, XInput connected={}",
            snap.gameinput_dll_available,
            snap.gameinput_service_live,
            snap.gameinput_hresult.map(|h| format!("0x{h:08X}")),
            connected
        );

        // 5. Streaming + DirectStorage 1.4.0 Probe
        let worker_count = cpu.recommended_streaming_workers();
        let stream = streaming::StreamingEngine::new(worker_count);
        let ds = streaming::probe_direct_storage_with_device(
            Some(&search_dir),
            renderer.device_raw_ptr(),
            vram_policy.recommended_staging_mb,
        );
        println!(
            "[OK] Streaming Engine: {worker_count} async workers; DirectStorage={} (factory1={}, core_loaded={}, live_queue={}, GDeflate={}, Zstd={}, {})",
            ds.available,
            ds.factory1_available,
            ds.core_loaded,
            ds.live_queue_verified,
            ds.gdeflate_codec,
            ds.zstd_codec,
            ds.detail
        );

        // 6. Xbox Platform Interfaces Self-Test
        {
            let vm_state = xbox::d3d12_xs::configure_virtual_memory(
                xbox::d3d12_xs::D3D12XboxVirtualMemoryConfig::default(),
            )?;
            let xg_desc = xbox::xg_xs::XgTextureDesc {
                width: 64,
                height: 64,
                depth_or_array_size: 1,
                mip_levels: 4,
                format: xbox::xg_xs::XgFormat::Bc7Unorm,
                swizzle_mode: xbox::xg_xs::XgSwizzleMode::StandardSwizzle64KB,
                is_render_target: false,
                is_depth_stencil: false,
            };
            let xg_comp = xbox::xg_xs::XgTextureComputer::create(xg_desc)
                .map_err(|e| e.to_string())?;
            let bvh = xbox::bvh_builder::XboxBvhBuilder::new(true);
            let bvh_pre = bvh.estimate_prebuild_info(&xbox::bvh_builder::BvhPrebuildRequest {
                kind: xbox::bvh_builder::BvhType::BottomLevel,
                primitive_or_instance_count: 1024,
                allow_update: true,
                allow_compaction: true,
                prefer_fast_trace: true,
            });
            let mut ds_q = xbox::dstorage::SoftwareDStorageQueue::create(
                xbox::dstorage::DStorageQueueDesc {
                    source_type: xbox::dstorage::DStorageRequestSourceType::Memory,
                    capacity: 4,
                    priority: xbox::dstorage::DStoragePriority::High,
                    compression_format: xbox::dstorage::DStorageCompressionFormat::None,
                    uses_gacl_shuffle: false,
                    name: "self-test-dstorage".into(),
                },
            );
            ds_q.enqueue_request(xbox::dstorage::DStorageRequest {
                source: xbox::dstorage::DStorageSource::Memory(b"XBOX_DS_OK".to_vec()),
                compression: xbox::dstorage::DStorageCompressionFormat::None,
                gacl_transform: xbox::dstorage::DStorageGaclShuffleTransform::None,
                uncompressed_size: 10,
            })
            .map_err(|e| e.to_string())?;
            let mut res = ds_q.submit(&stream).map_err(|e| e.to_string())?;
            let ds_bytes = res.remove(0).wait().map_err(|e| e.to_string())?;

            let mut hal = xbox::audio_xbox::AcpHalState::new();
            let _ctx = hal
                .allocate_shape_contexts(xbox::audio_xbox::ShapeContextKind::Pcm, 4)
                .map_err(|hr| format!("AcpHal allocate failed: 0x{:08X}", hr as u32))?;
            println!(
                "[OK] Xbox Interfaces: d3d12_xs_vm={}, xg_bc7={}B, bvh={}B, dstorage_mem={}B, acphal_ctx={}, libHttpClient_syms=38",
                vm_state.configured,
                xg_comp.layout().total_bytes,
                bvh_pre.result_data_max_size_bytes,
                ds_bytes.len(),
                hal.active_context_count()
            );
        }

        if let Some(dir) = config.game_dir.as_deref() {
            print_game_dir_summary(dir)?;
        }

        println!("Self-test completed cleanly.");
        Ok(())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = config;
        Err("--mode self-test requires Windows x64".into())
    }
}

fn run_dx12_smoke_loop(config: &RuntimeConfig) -> Result<(), String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let search_dir = config
            .game_dir
            .clone()
            .unwrap_or_else(platform::current_exe_dir);
        let mut window = platform::NativeWindow::create(
            "GTA VI Native — DirectX 12 Hardware Smoke Test",
            config.width,
            config.height,
        )?;
        window.install_graphics_menu()?;
        let mut graphics_options = graphics::settings::GraphicsSettings::from_ini(
            &std::fs::read_to_string(search_dir.join("options.ini")).unwrap_or_default()
        );
        graphics_options.vsync = config.vsync;
        let (w, h) = window.size();
        let mut renderer = graphics::D3D12Renderer::initialize(
            Some(window.hwnd()),
            w,
            h,
            config.vsync,
            config.use_warp,
            config.debug_layer,
            Some(&search_dir),
        )?;
        let _audio = audio::NativeAudioEngine::initialize().ok();
        let mut input = input::InputSystem::initialize();
        let _streaming = streaming::StreamingEngine::new(4);
        let clock = platform::HighResClock::new();

        println!(
            "D3D12 Smoke Test active on '{}' (FL {}, SM {}, AgilitySDK {:?}, DXR Tier {}, Tearing={}). Press ESC or close window to exit.",
            renderer.capabilities.adapter_name,
            renderer.capabilities.feature_level,
            renderer.capabilities.shader_model,
            renderer.capabilities.agility_sdk_version,
            renderer.capabilities.raytracing_tier,
            renderer.capabilities.tearing_supported
        );

        let mut frames: u64 = 0;
        loop {
            let frame_started = std::time::Instant::now();
            let events = window.poll_events();
            if events.should_close { break; }
            if let Some((rw, rh)) = events.resized { renderer.resize(rw, rh)?; }
            if events.graphics_menu_hotkey { window.toggle_graphics_menu()?; }
            if events.performance_hotkey {
                graphics_options.perf_visible = !graphics_options.perf_visible;
                window.set_performance_visible(graphics_options.perf_visible)?;
            }
            if let Some(command) = events.graphics_menu_command {
                if graphics_options.apply_menu_command(command) {
                    renderer.set_vsync(graphics_options.vsync);
                    println!("hIvor own graphics selection: {graphics_options:?}");
                }
            }

            let snap = input.poll();
            if snap.keyboard.escape {
                break;
            }
            let boost = if snap.keyboard.space
                || snap.gamepads[0].left_trigger > 0.1
                || snap.gamepads[0].right_trigger > 0.1
            {
                0.20
            } else {
                0.0
            };

            let rgba = graphics::compute_clear_color(clock.elapsed_secs(), boost);
            renderer.render_frame(rgba)?;
            frames += 1;
            if graphics_options.perf_visible && frames % 20 == 0 {
                let avg_fps = frames as f64 / clock.elapsed_secs().max(0.001);
                window.update_performance_text(&format!("hIvor | {avg_fps:.1} FPS | D3D12"))?;
            }
            if graphics_options.fps_limit != 0 {
                let min = std::time::Duration::from_secs_f64(1.0 / f64::from(graphics_options.fps_limit));
                let elapsed = frame_started.elapsed();
                if elapsed < min { std::thread::sleep(min - elapsed); }
            }

            if let Some(limit) = config.max_frames {
                if frames >= limit {
                    break;
                }
            }
        }

        let elapsed = clock.elapsed_secs().max(1e-6);
        println!(
            "Rendered {frames} D3D12 smoke frames in {elapsed:.2}s ({:.1} FPS avg).",
            frames as f64 / elapsed
        );
        Ok(())
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = config;
        Err("DirectX 12 smoke mode requires Windows x64. Use `--mode inspect --exe <path>` on non-Windows hosts.".into())
    }
}
