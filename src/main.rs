#![allow(non_snake_case)] // Product name is intentionally hIvor.

use gta_vi_native::platform::{self, RuntimeConfig};
use std::process::ExitCode;

#[cfg(all(windows, target_arch = "x86_64"))]
fn startup_plan(config: &RuntimeConfig) -> Result<(std::path::PathBuf, Vec<std::ffi::OsString>), String> {
    use std::ffi::OsString;
    let dir = config.game_dir.clone().unwrap_or_else(platform::current_exe_dir);
    if !dir.is_dir() {
        return Err(format!("Installation directory does not exist: {}", dir.display()));
    }
    let exe = platform::discover_original_engine_exe(config, &dir)
        .ok_or_else(|| format!("No original title executable found in {}.", dir.display()))?;
    let exe = if exe.is_absolute() { exe } else {
        std::env::current_dir().map_err(|e| e.to_string())?.join(exe)
    };
    if exe.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("hIvor.exe")) {
        return Err("The runtime cannot launch itself.".into());
    }
    let args: Vec<OsString> = vec![
        "hIvor.exe".into(),
        "play".into(),
        exe.into_os_string(),
        "--set".into(),
        "LARP_SHADER_REPLACE=embedded".into(),
        "--set".into(),
        "LARP_NO_MODS=1".into(),
        "--set".into(),
        "LARP_MFG_UNLOCKER=0".into(),
    ];
    Ok((dir, args))
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn launch_integrated(config: &RuntimeConfig, check_only: bool) -> Result<(), String> {
    let (dir, args) = startup_plan(config)?;
    if check_only {
        println!("Startup target: {}", args[2].to_string_lossy());
        println!("Startup directory: {}", dir.display());
        println!("Backend: source-linked runtime / play");
        println!("Shader source: embedded");
        println!("Optional mods: disabled");
        return Ok(());
    }
    std::env::set_current_dir(&dir)
        .map_err(|e| format!("Cannot open installation directory {}: {e}", dir.display()))?;
    // These optional external modules are not part of the integrated runtime.
    // Environment changes happen before the backend starts any worker threads.
    unsafe {
        for name in ["LARP_MFG_UNLOCKER_DLL", "LARP_HOST_NAME", "LARP_LOAD_DLLS",
                     "VICTORY_LOAD_DLLS", "VICTORY_MFG_UNLOCKER", "VICTORY_MFG_UNLOCKER_DLL"] {
            std::env::remove_var(name);
        }
        std::env::set_var("LARP_MFG_UNLOCKER", "0");
        std::env::set_var("LARP_NO_MODS", "1");
    }
    hivor_runtime::run_cli_from(args).map_err(|e| format!("{e:#}"))
}

fn report_result(result: Result<(), String>, double_click: bool) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("hIvor: {error}");
            if double_click {
                platform::show_double_click_notice("hIvor - Startup Error", &error, true);
            }
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let double_click = args.len() == 1;
    if args.get(1).is_some_and(|a| a == "--version") {
        println!("hIvor {} (source-integrated runtime)", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let first = args.get(1).and_then(|v| v.to_str());
        if first == Some("--backend") || first == Some("--help")
            || first.is_some_and(|v| !v.starts_with('-')) {
            if first == Some("--backend") { args.remove(1); }
            if args.len() == 1 { args.push("--help".into()); }
            return report_result(hivor_runtime::run_cli_from(args).map_err(|e| format!("{e:#}")), false);
        }
    }
    let check_only = args.get(1).is_some_and(|a| a == "--check-startup");
    if check_only {
        args.remove(1);
    }
    let config = match RuntimeConfig::from_args(args.iter().map(|a| a.to_string_lossy())) {
        Ok(cfg) => cfg,
        Err(msg) if msg.starts_with("Usage:") => {
            println!("{msg}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => return report_result(Err(msg), double_click),
    };

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if check_only || (config.mode == platform::RunMode::Launch && !config.dry_run_launch) {
            return report_result(launch_integrated(&config, check_only), double_click);
        }
        hivor_runtime::configure_host_runtime();
    }
    report_result(gta_vi_native::run(&config), double_click)
}
