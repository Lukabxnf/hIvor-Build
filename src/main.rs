#![allow(non_snake_case)] // Product name is hIvor.

use gta_vi_native::platform::{self, RuntimeConfig};
use std::process::ExitCode;

fn report(result: Result<(), String>, double_click: bool) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("hIvor: {message}");
            if double_click {
                platform::show_double_click_notice("hIvor - Native Port", &message, true);
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> (Result<(), String>, bool) {
    let mut args: Vec<String> = std::env::args().collect();
    let double_click = args.len() == 1;
    if args.get(1).is_some_and(|v| v == "--version") {
        println!("hIvor {} (first-party native runtime)", env!("CARGO_PKG_VERSION"));
        return (Ok(()), false);
    }
    let check_only = args.get(1).is_some_and(|v| v == "--check-startup");
    if check_only {
        args.remove(1);
    }
    let config = match RuntimeConfig::from_args(&args) {
        Ok(config) => config,
        Err(message) if message.starts_with("Usage:") => {
            println!("{message}");
            return (Ok(()), false);
        }
        Err(message) => return (Err(message), double_click),
    };
    if check_only {
        let dir = config.game_dir.clone().unwrap_or_else(platform::current_exe_dir);
        let result = platform::discover_original_engine_exe(&config, &dir)
            .ok_or_else(|| format!("Original engine not found in {}", dir.display()))
            .and_then(|exe| {
                let (pe, _) = platform::pe::PeImage::from_file(&exe).map_err(|e| e.to_string())?;
                if !pe.matches_original_scarlett_hash() {
                    return Err(format!("Original engine SHA-256 mismatch: {}", exe.display()));
                }
                println!("Original executable SHA-256 matched: {}", exe.display());
                let audit = platform::loader::plan_image_load(&pe).map_err(|e| e.to_string())?;
                platform::contracts::validate_execution_contracts(&audit)?;
                println!("Static import contract check completed. Engine execution was not attempted.");
                Ok(())
            });
        return (result, false);
    }
    (gta_vi_native::run(&config), double_click)
}

fn main() -> ExitCode {
    let (result, double_click) = run();
    report(result, double_click)
}
