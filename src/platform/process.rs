//! OS-created Windows process hosting for an independently verified executable.
//!
//! The diagnostic mapper's IAT patches and Rust bridge addresses belong to HivorBuild's
//! process. They are never evidence that a new process can satisfy an import. This
//! backend currently accepts only imports actually resolved from Windows and lets
//! the OS initialize the executable's process identity, static TLS and load config.

use super::contracts::{ContractStatus, audit_pe_imports};
use super::loader::LoadReport;
use super::pe::PeImage;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    pub process_id: u32,
    /// Full Windows DWORD exit status, including NTSTATUS exception values.
    pub exit_code: u32,
    pub elapsed: Duration,
}

impl ProcessExit {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

/// Check that the dependency report belongs to this image and contains no
/// in-process substitutions. TLS/load-config restrictions on the diagnostic
/// mapper are deliberately not applied to the Windows process loader.
pub fn validate_native_process_readiness(pe: &PeImage, report: &LoadReport) -> Result<(), String> {
    let fresh = audit_pe_imports(pe);
    if fresh.contracts != report.audit.contracts
        || fresh.total_modules != report.audit.total_modules
        || fresh.total_symbols != report.audit.total_symbols
    {
        return Err("The dependency report does not match this executable's imports".into());
    }
    if let Some(import) = fresh.contracts.iter().find(|entry| entry.status != ContractStatus::NativeSystem) {
        return Err(format!(
            "OS process launch requires a native child-process dependency for {}!{}; a diagnostic IAT trap or an in-process bridge cannot provide it",
            import.dll, import.symbol
        ));
    }
    if report.bound_to_traps != 0 || report.resolved_native != fresh.total_symbols
        || report.resolved_bridges != 0 || report.resolved_provisional != 0
        || report.resolved_clean_redist != 0
    {
        return Err(format!(
            "OS process launch requires all {} imports resolved natively; native={}, traps={}, bridges={}, provisional={}, local substitutions={}",
            fresh.total_symbols, report.resolved_native, report.bound_to_traps,
            report.resolved_bridges, report.resolved_provisional, report.resolved_clean_redist
        ));
    }
    if pe.characteristics & 0x2000 != 0 || pe.entry_rva == 0 {
        return Err("OS process launch requires an executable image with an entry point, not a DLL".into());
    }
    Ok(())
}

/// Start the exact original executable using CreateProcessW through Rust's
/// Command implementation, then wait for its real exit status. No engine bytes
/// are patched, copied or mapped into HivorBuild, and no launcher CLI arguments are passed.
///
/// The caller must first obtain the dependency report by resolving the imports.
/// This function rechecks both that report and the original SHA before creation.
#[cfg(all(windows, target_arch = "x86_64"))]
pub fn launch_original_process(executable: &Path, game_dir: &Path, report: &LoadReport) -> Result<ProcessExit, String> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;

    let executable = executable.canonicalize()
        .map_err(|error| format!("Cannot resolve original executable '{}': {error}", executable.display()))?;
    if !executable.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| extension.eq_ignore_ascii_case("exe")) {
        return Err("The original process target must have an .exe extension".into());
    }
    let game_dir = game_dir.canonicalize()
        .map_err(|error| format!("Cannot resolve game directory '{}': {error}", game_dir.display()))?;
    if !game_dir.is_dir() {
        return Err(format!("Game working directory is not a directory: {}", game_dir.display()));
    }

    // FILE_SHARE_READ (0x1): keep the verified file open without allowing another
    // writer or a delete/rename replacement between verification and OS loading.
    let mut original = OpenOptions::new().read(true).share_mode(0x1).open(&executable)
        .map_err(|error| format!("Cannot open original executable read-only: {error}"))?;
    let mut bytes = Vec::new();
    original.read_to_end(&mut bytes).map_err(|error| format!("Cannot read original executable: {error}"))?;
    let pe = PeImage::parse(&bytes).map_err(|error| format!("Cannot validate original executable: {error}"))?;
    if !pe.matches_original_scarlett_hash() {
        return Err(format!("Refusing a modified executable: SHA-256 {} does not match the original", pe.sha256));
    }
    validate_native_process_readiness(&pe, report)?;
    if report.audit.contracts.iter().any(|entry| entry.dll.eq_ignore_ascii_case("GameInput.dll")) {
        let parent = executable.parent().ok_or("Original executable has no parent directory")?;
        if parent.join("GameInput.dll").exists() {
            return Err("A local GameInput.dll would shadow the verified Windows v0 runtime; use the installed Microsoft GameInput provider".into());
        }
    }
    drop(bytes);

    let mut command = native_command(&executable, &game_dir);
    let outcome = spawn_and_wait(&mut command);
    drop(original);
    outcome
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn launch_original_process(_executable: &Path, _game_dir: &Path, _report: &LoadReport) -> Result<ProcessExit, String> {
    Err("Original executable process hosting requires Windows x64".into())
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn native_command(executable: &Path, game_dir: &Path) -> std::process::Command {
    use std::process::{Command, Stdio};

    let mut command = Command::new(executable);
    command.current_dir(game_dir)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // Carry the user's Windows profile, locale and OS paths. Launcher/build/test
    // switches and arbitrary parent variables are not configuration for the game.
    for name in [
        "SystemRoot", "windir", "SystemDrive", "PATH", "PATHEXT", "COMSPEC",
        "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
        "LOCALAPPDATA", "PROGRAMDATA", "ALLUSERSPROFILE", "ProgramFiles",
        "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
        "CommonProgramFiles(x86)", "CommonProgramW6432", "USERNAME", "USERDOMAIN",
        "OS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS",
        "LANG", "LC_ALL", "LC_CTYPE", "TZ",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn spawn_and_wait(command: &mut std::process::Command) -> Result<ProcessExit, String> {
    let started = std::time::Instant::now();
    let mut child = command.spawn().map_err(|error| format!("Windows process creation failed: {error}"))?;
    let process_id = child.id();
    let status = loop {
        match child.wait() {
            Ok(status) => break status,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("Cannot wait for engine process {process_id}: {error}")),
        }
    };
    let exit_code = status.code().ok_or_else(|| format!("Windows process {process_id} exited without a status code"))? as u32;
    Ok(ProcessExit { process_id, exit_code, elapsed: started.elapsed() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::pe::ImportSymbol;

    fn native_fixture() -> (PeImage, LoadReport) {
        let mut pe = PeImage::parse(&crate::platform::pe::tests::build_synthetic_pe32_plus()).unwrap();
        pe.imports[0].dll = "kernel32.dll".into();
        pe.imports[0].symbols[0] = ImportSymbol::Named { name: "GetCurrentProcessId".into(), iat_rva: 0x2040 };
        let report = LoadReport {
            base_address: 0, preferred_base: pe.image_base, relocation_delta: 0,
            relocations_applied: 0, pdata_registered: false, tls_present: false,
            tls_index_allocated: None, tls_callback_count: 0, xmem_hooks_detected: false,
            resolved_native: 1, resolved_bridges: 0, resolved_provisional: 0,
            resolved_clean_redist: 0, bound_to_traps: 0, rejected_tainted_dlls: vec![],
            audit: audit_pe_imports(&pe), warnings: vec![], execution_restrictions: vec![],
        };
        (pe, report)
    }

    #[test]
    fn child_process_readiness_rejects_unresolved_and_in_process_dependencies() {
        let (pe, mut report) = native_fixture();
        report.execution_restrictions.push("Static TLS needs the OS loader".into());
        assert!(validate_native_process_readiness(&pe, &report).is_ok());
        report.bound_to_traps = 1;
        assert!(validate_native_process_readiness(&pe, &report).is_err());
        report.bound_to_traps = 0;
        report.resolved_bridges = 1;
        assert!(validate_native_process_readiness(&pe, &report).is_err());
        report.resolved_bridges = 0;
        report.audit.contracts[0].symbol = "CloseHandle".into();
        assert!(validate_native_process_readiness(&pe, &report).is_err());

        let pe = PeImage::parse(&crate::platform::pe::tests::build_synthetic_pe32_plus()).unwrap();
        report.audit = audit_pe_imports(&pe);
        report.resolved_bridges = 0;
        // Even fabricated "resolved" counts cannot permit a console contract.
        assert!(validate_native_process_readiness(&pe, &report).is_err());
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    std::thread_local! {
        static PROCESS_TLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0x1357_9BDF_2468_ACE0) };
    }

    /// This test is also the native child executable's probe. Without the private
    /// child marker it returns normally, so the ordinary suite needs no ignored test.
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn os_child_probe() {
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};

        let Some(mode) = std::env::var_os("HIVOR_OS_PROCESS_PROBE") else { return; };
        if mode.to_str() == Some("exit") {
            std::process::exit(0xE042_4242u32 as i32);
        }
        assert_eq!(mode.to_str(), Some("identity"));
        let expected = std::path::PathBuf::from(std::env::var_os("HIVOR_EXPECTED_IMAGE").unwrap());
        let expected_cwd = std::path::PathBuf::from(std::env::var_os("HIVOR_EXPECTED_CWD").unwrap());
        let current = std::env::current_exe().unwrap().canonicalize().unwrap();
        assert_eq!(current, expected);
        assert_eq!(std::env::current_dir().unwrap().canonicalize().unwrap(), expected_cwd);
        assert_ne!(std::process::id().to_string(), std::env::var("HIVOR_PARENT_PID").unwrap());
        assert!(std::env::var_os("HIVOR_UNUSED_TEST_VARIABLE").is_none());
        assert!(std::env::var_os("SystemRoot").is_some());

        let module = unsafe { GetModuleHandleW(None) }.expect("OS main-module registration");
        let mut path = vec![0u16; 32768];
        let length = unsafe { GetModuleFileNameW(Some(module), &mut path) } as usize;
        assert!(length > 0 && length < path.len());
        let module_path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..length]));
        assert_eq!(module_path.canonicalize().unwrap(), expected);

        let (pe, _) = PeImage::from_file(&current).unwrap();
        let tls = pe.tls.expect("The native test executable must have a PE static TLS directory");
        assert!(tls.end_address_of_raw_data > tls.start_address_of_raw_data);
        let main_address = PROCESS_TLS.with(|value| {
            assert_eq!(value.get(), 0x1357_9BDF_2468_ACE0);
            value.set(0x1111);
            value as *const _ as usize
        });
        let thread_address = std::thread::spawn(|| PROCESS_TLS.with(|value| {
            assert_eq!(value.get(), 0x1357_9BDF_2468_ACE0);
            value.set(0x2222);
            assert_eq!(value.get(), 0x2222);
            value as *const _ as usize
        })).join().unwrap();
        assert_ne!(main_address, thread_address);
        PROCESS_TLS.with(|value| assert_eq!(value.get(), 0x1111));
        // A distinct success marker prevents an accidental zero-test filter from
        // looking like a successful identity/TLS probe (libtest exits zero then).
        std::process::exit(73);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn os_process_initializes_image_and_tls_and_preserves_exit_status() {
        let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
        // Use a real existing directory different from the executable directory.
        let game_dir = std::env::temp_dir().canonicalize().unwrap();
        let make_child = || {
            let mut command = native_command(&executable, &game_dir);
            command.args(["--exact", "platform::process::tests::os_child_probe", "--nocapture"])
                .env("HIVOR_EXPECTED_IMAGE", &executable)
                .env("HIVOR_EXPECTED_CWD", &game_dir)
                .env("HIVOR_PARENT_PID", std::process::id().to_string());
            command
        };
        let mut identity = make_child();
        identity.env("HIVOR_OS_PROCESS_PROBE", "identity");
        let result = spawn_and_wait(&mut identity).expect("OS process creation and wait");
        assert_eq!(result.exit_code, 73, "native identity/TLS probe did not reach its success marker");
        assert_ne!(result.process_id, std::process::id());

        let mut failing = make_child();
        failing.env("HIVOR_OS_PROCESS_PROBE", "exit");
        let result = spawn_and_wait(&mut failing).expect("OS child exit observation");
        assert_eq!(result.exit_code, 0xE042_4242);
        assert!(!result.success());
    }
}
