//! Independent Windows x64 native DirectX 12 runtime & engine bootstrap.
//!
//! Organized into seven clean subsystems:
//! - `platform`: CLI config, double-click discovery, QPC timer, PE32+ parser/loader, ABI contracts
//! - `graphics`: Native desktop DirectX 12 renderer, dynamic Agility SDK loader, SM 6.x probing, upload ring
//! - `memory`: Aligned virtual pools, Windows `VirtualAlloc2`+`MapViewOfFile3` shared physical aliasing, APU mapper
//! - `streaming`: Multi-threaded priority I/O scheduler, `9FPR`/`RDS5` archive validator, DirectStorage loader
//! - `audio`: PCM ring buffer, software mixer, native XAudio2.9 backend
//! - `input`: Deadzone math, named GameInput factory probe, XInput/rumble, keyboard and cursor polling
//! - `xbox`: Explicit console-contract boundaries and independent public desktop clients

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
        let path = dir.join("hivorbuild.log");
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


}

/// Locate the local installation and check the engine integration contract before
/// executing anything from it. The diagnostic mapper is not an OS process loader.
fn run_engine_launch(config: &RuntimeConfig) -> Result<(), String> {
    let exe_dir = platform::current_exe_dir();
    let game_dir = config.game_dir.clone().unwrap_or_else(|| exe_dir.clone());
    let mut log = LaunchLog::create(&game_dir);
    log.line("=== HivorBuild: engine integration check ===");
    log.line(format!("CPU: {}", platform::cpu::CpuProfile::detect().summary_line()));
    let engine_exe = platform::discover_original_engine_exe(config, &game_dir)
        .ok_or_else(|| format!("Original engine binary was not found. Expected game_scarlett_master.exe in '{}', or the exact path supplied with --exe. This package contains the independent desktop runtime, not the original game.", game_dir.display()))?;
    let (pe, raw) = platform::pe::PeImage::from_file(&engine_exe)
        .map_err(|e| format!("Cannot read original engine '{}': {e}", engine_exe.display()))?;
    let audit = platform::loader::plan_image_load(&pe).map_err(|e| e.to_string())?;
    log.line(format!("[EXE] {} bytes; SHA-256={}; reference_match={}", pe.file_bytes, pe.sha256, pe.matches_original_scarlett_hash()));
    if !pe.matches_original_scarlett_hash() {
        return Err("Original engine SHA-256 mismatch. Use --mode inspect or --mode probe-load to examine a different executable.".into());
    }
    if let Ok(inv) = streaming::inspect_local_game_dir(&game_dir) {
        log.line(format!("[DATA] {} RPF, {} TTPF; observed 9FPR={} / RDS5={}; unexpected_headers={}. Header recognition does not decode resources.", inv.rpf_count, inv.ttpf_count, inv.rpf_9fpr_count, inv.ttpf_rds5_count, inv.unexpected_header_count));
    }
    if let Err(reason) = platform::contracts::validate_execution_contracts(&audit) {
        log.line(format!("[UNIMPLEMENTED] {reason}"));
        if !config.dry_run_launch { return Err(reason); }
    }
    if config.dry_run_launch {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let options = platform::loader::LoadOptions { allow_clean_redistributables: config.allow_clean_redistributables,
                game_dir: Some(game_dir), log_path: Some(log.path.clone()) };
            let mapped = platform::loader::MappedImage::map_bytes(&pe, &raw, &options).map_err(|e| e.to_string())?;
            log.line(format!("[DIAGNOSTIC] PE mapped with {} unresolved imports. No TLS callback or engine code was executed.", mapped.report.bound_to_traps));
            for reason in &mapped.report.execution_restrictions { log.line(format!("[UNIMPLEMENTED] {reason}")); }
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        { let _ = raw; log.line("[DIAGNOSTIC] Static load plan checked; Windows mapping was not executed on this host."); }
        return Ok(());
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        // Inspect dependency resolution, then release the diagnostic image. A
        // separate Windows process must own the original image, static TLS and
        // loader state; addresses patched into this process cannot provide them.
        let options = platform::loader::LoadOptions {
            allow_clean_redistributables: config.allow_clean_redistributables,
            game_dir: Some(game_dir.clone()),
            log_path: Some(log.path.clone()),
        };
        let report = {
            let mapped = platform::loader::MappedImage::map_bytes(&pe, &raw, &options)
                .map_err(|error| format!("Cannot resolve engine dependencies: {error}"))?;
            platform::process::validate_native_process_readiness(&pe, &mapped.report)?;
            mapped.report.clone()
        };
        let result = platform::process::launch_original_process(&engine_exe, &game_dir, &report)?;
        log.line(format!("[PROCESS] pid={} exited with 0x{:08X} after {:.3}s",
            result.process_id, result.exit_code, result.elapsed.as_secs_f64()));
        if result.success() { Ok(()) } else {
            Err(format!("The original engine process exited with 0x{:08X}", result.exit_code))
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    { Err("Original engine process hosting requires Windows x64".into()) }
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
    println!("Named Exports:      {}", pe.exports.iter().filter(|e| !e.name.is_empty()).count());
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
        "  Provisional Xbox Bridges:     {} (require authorized ABI documentation and integration tests)",
        audit.provisional_xbox_symbols
    );
    println!(
        "  Clean Redistributable Req.:   {} (tainted DLLs rejected)",
        audit.clean_redistributable_symbols
    );
    println!(
        "  Unimplemented Xbox ABI:       {} (execution prevented before callbacks)",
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
        println!("XMem Hooks Detected:   {}", r.xmem_hooks_detected);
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
        for reason in &r.execution_restrictions { println!("  [unimplemented] {reason}"); }
        println!("Diagnostic mapping only; no TLS/entry execution. Memory is unmapped on exit.");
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
        fn trace_rng(stage: &std::ffi::CStr) {
            unsafe extern "C" {
                fn gta_native_probe_windows_rng(stage: *const std::ffi::c_char);
            }
            unsafe { gta_native_probe_windows_rng(stage.as_ptr()); }
        }
        trace_rng(c"self-test entry");
        let search_dir = config
            .game_dir
            .clone()
            .unwrap_or_else(platform::current_exe_dir);
        let cpu = platform::cpu::CpuProfile::detect();
        println!("=== HivorBuild — Windows x64 Runtime Self-Test ===");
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
        trace_rng(c"after D3D12 initialization");
        let cap = &renderer.capabilities;
        let vram_policy = graphics::VramBudgetPolicy::for_adapter(
            cap.dedicated_vram_bytes,
            cap.vram_budget_bytes,
            cap.vram_current_usage_bytes,
            cap.uma,
        );
        xbox::dstorage::set_dstorage_search_dir(Some(search_dir.clone()));
        xbox::ffx::set_search_dir(Some(search_dir.clone()));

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
        trace_rng(c"after texture and GPU tests");
        println!("[OK] D3D12 GPU round-trip: root_signature={} B, fence={}, DXR_prebuild={:?}; DirectXTex mips={}, texture_bytes={}, BCn_verified={}, D3D12MA_budget={} B",
            gpu_test.root_signature_bytes, gpu_test.fence_completed_value, gpu_test.dxr_prebuild_result_bytes,
            gpu_test.texture_mip_levels, gpu_test.texture_roundtrip_bytes, gpu_test.texture_bcn_verified,
            gpu_test.allocator_budget_bytes);

        let ffx_test = xbox::ffx::self_test_official(renderer.device_raw_ptr())?;
        trace_rng(c"after FidelityFX");
        println!("[OK] FidelityFX desktop: provider=0x{:016X}, dispatches={}, readback={} B, max_error={:.6}, SM=0x{:X}, WaveOps={} ({}..{})",
            ffx_test.provider_version, ffx_test.dispatches_verified, ffx_test.readback_bytes,
            ffx_test.max_absolute_error, ffx_test.shader_model, ffx_test.wave_ops,
            ffx_test.wave_lane_min, ffx_test.wave_lane_max);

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
        trace_rng(c"after shared memory tests");

        // Exercise actual XAudio2 submission/consumption when an endpoint exists.
        match audio::NativeAudioEngine::initialize() {
            Ok(mut engine) => {
                let silence = vec![0.0f32; 480]; // 240 stereo frames, five milliseconds.
                engine.submit_pcm(&silence, false).map_err(|e| e.to_string())?;
                engine.start_playback().map_err(|e| e.to_string())?;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    let state = engine.playback_state().map_err(|e| e.to_string())?;
                    if state.queued_buffers == 0 && state.samples_played >= 240 {
                        println!("[OK] XAudio2: 240 PCM frames submitted and consumed; sample buffers retained until completion");
                        break;
                    }
                    if std::time::Instant::now() >= deadline { return Err("XAudio2 PCM playback timed out".into()); }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            Err(audio::AudioError::NoOutputDevice) => println!("[SKIP] Physical audio endpoint test: Windows reports no default output device"),
            Err(e) => return Err(e.to_string()),
        }
        trace_rng(c"after XAudio2");

        // 4. Input availability and real XInput polling; no physical input claimed without a device.
        let mut input = input::InputSystem::initialize();
        let snap = input.poll();
        trace_rng(c"after GameInput and XInput");
        let connected = snap.gamepads.iter().filter(|g| g.connected).count();
        println!(
            "[INFO] Input: GameInput.dll={}, named_factory_created={}, hr={:?}, XInput connected={}",
            snap.gameinput_dll_available,
            snap.gameinput_service_live,
            snap.gameinput_hresult.map(|h| format!("0x{h:08X}")),
            connected
        );

        // 5. Streaming + DirectStorage 1.4.0 Probe
        let worker_count = cpu.recommended_streaming_workers();
        let _stream = streaming::StreamingEngine::new(worker_count);
        trace_rng(c"before DirectStorage");
        let ds = streaming::probe_direct_storage_with_device(
            Some(&search_dir),
            renderer.device_raw_ptr(),
            vram_policy.recommended_staging_mb,
        );
        if !ds.available || !ds.live_queue_verified {
            return Err(format!("DirectStorage official runtime/queue test failed: {}", ds.detail));
        }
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

        let storage_test = streaming::directstorage::self_test_official(&search_dir).map_err(|e| e.to_string())?;
        println!("[OK] DirectStorage file I/O: {} bytes verified; GDeflate={}, Zstd={}",
            storage_test.file_bytes_verified, storage_test.gdeflate_roundtrip_verified, storage_test.zstd_roundtrip_verified);
        let http = xbox::http_client::self_test_official()?;
        println!("[OK] Official libHttpClient {}: {} required exports; request_lifecycle={}, async_cleanup={}",
            http.version, http.checked_exports, http.request_lifecycle_verified, http.async_cleanup_verified);
        let media = platform::media_foundation::self_test_desktop()?;
        println!("[OK] Windows Media Foundation: {} imported APIs; {} PCM frames / {} bytes at {} Hz, {} channels; source-reader comparison and shutdown completed",
            media.resolved_imports, media.pcm_frames, media.pcm_bytes, media.sample_rate, media.channels);
        println!("[NOT TESTED] Original-engine startup, proprietary resources/shaders, console ABI, Bink video, gameplay and RTX 5060 performance.");

        if let Some(dir) = config.game_dir.as_deref() {
            print_game_dir_summary(dir)?;
        }

        println!("Desktop component self-tests completed. This is not original-engine or gameplay validation.");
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
            "HivorBuild — DirectX 12 presentation test",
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
                    println!("HivorBuild own graphics selection: {graphics_options:?}");
                }
            }

            input.set_active(window.is_active());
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
                window.update_performance_text(&format!("HivorBuild | {avg_fps:.1} FPS | D3D12"))?;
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
