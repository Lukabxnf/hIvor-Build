//! Platform subsystem: CLI configuration, double-click launcher auto-discovery,
//! high-resolution monotonic timing, PE32+ loader, ABI contract registry, and Win32 utilities.

pub mod contracts;
pub mod cpu;
pub mod loader;
pub mod pe;

use std::path::PathBuf;
#[cfg(not(all(windows, target_arch = "x86_64")))]
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Default double-click mode: discover local installation, initialize Windows x64
    /// DirectX 12 + DirectStorage + XAudio2 + GameInput + WinHTTP services, map/bind
    /// `game_scarlett_master.exe`, and launch the original engine bootstrap.
    Launch,
    /// Explicit standalone DirectX 12 window & swap-chain smoke test (never default).
    Dx12Smoke,
    /// Non-interactive hardware & subsystem verification on Windows x64.
    SelfTest,
    /// Static PE32+ analysis and import contract audit (cross-platform).
    Inspect,
    /// Map PE32+ image into virtual memory, relocate, init TLS/SEH, bind IAT (dry-run, no entry exec).
    ProbeLoad,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub mode: RunMode,
    pub width: u32,
    pub height: u32,
    pub vsync: bool,
    pub use_warp: bool,
    pub debug_layer: bool,
    pub max_frames: Option<u64>,
    pub exe_path: Option<PathBuf>,
    pub game_dir: Option<PathBuf>,
    pub allow_clean_redistributables: bool,
    pub dry_run_launch: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            mode: RunMode::Launch,
            width: 1280,
            height: 720,
            vsync: true,
            use_warp: false,
            debug_layer: cfg!(debug_assertions),
            max_frames: None,
            exe_path: None,
            game_dir: None,
            allow_clean_redistributables: true,
            dry_run_launch: false,
        }
    }
}

impl RuntimeConfig {
    pub fn from_args<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cfg = Self::default();
        let mut iter = args.into_iter().map(|s| s.as_ref().to_string());
        let _program = iter.next();

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--mode" => {
                    let val = iter.next().ok_or("--mode requires a value")?;
                    cfg.mode = match val.as_str() {
                        "launch" => RunMode::Launch,
                        "dx12-smoke" | "window" => RunMode::Dx12Smoke,
                        "self-test" => RunMode::SelfTest,
                        "inspect" => RunMode::Inspect,
                        "probe-load" => RunMode::ProbeLoad,
                        other => {
                            return Err(format!(
                                "unknown --mode '{other}' (expected launch, self-test, inspect, probe-load, or dx12-smoke)"
                            ));
                        }
                    };
                }
                "--width" => {
                    let val = iter.next().ok_or("--width requires a value")?;
                    cfg.width = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --width '{val}'"))?
                        .clamp(320, 7680);
                }
                "--height" => {
                    let val = iter.next().ok_or("--height requires a value")?;
                    cfg.height = val
                        .parse::<u32>()
                        .map_err(|_| format!("invalid --height '{val}'"))?
                        .clamp(240, 4320);
                }
                "--no-vsync" => cfg.vsync = false,
                "--vsync" => cfg.vsync = true,
                "--warp" => cfg.use_warp = true,
                "--debug-layer" => cfg.debug_layer = true,
                "--no-debug-layer" => cfg.debug_layer = false,
                "--allow-local-candidates" | "--allow-clean-redist" => {
                    cfg.allow_clean_redistributables = true;
                }
                "--no-clean-redist" => cfg.allow_clean_redistributables = false,
                "--dry-run" => cfg.dry_run_launch = true,
                "--frames" => {
                    let val = iter.next().ok_or("--frames requires a value")?;
                    cfg.max_frames = Some(
                        val.parse::<u64>()
                            .map_err(|_| format!("invalid --frames '{val}'"))?,
                    );
                }
                "--exe" => {
                    let val = iter.next().ok_or("--exe requires a path")?;
                    cfg.exe_path = Some(PathBuf::from(val));
                }
                "--game-dir" => {
                    let val = iter.next().ok_or("--game-dir requires a path")?;
                    cfg.game_dir = Some(PathBuf::from(val));
                }
                "-h" | "--help" => {
                    return Err(Self::usage().to_string());
                }
                other => {
                    return Err(format!(
                        "unrecognized argument '{other}'\n\n{}",
                        Self::usage()
                    ));
                }
            }
        }
        Ok(cfg)
    }

    pub fn usage() -> &'static str {
        "Usage: gta-vi-native [OPTIONS]\n\
         \n\
         Double-clicking hIvor.exe inside the game folder (e.g. C:\\Games\\GTA VI\\)\n\
         automatically runs in 'launch' mode, discovering game_scarlett_master.exe and local\n\
         9FPR/RDS5 archives, initializing native Windows x64 services, and bootstrapping the engine.\n\
         \n\
         Options:\n\
           --mode <launch|self-test|inspect|probe-load|dx12-smoke>  Execution mode (default: launch)\n\
           --exe <path>                                             Path to game_scarlett_master.exe\n\
           --game-dir <path>                                        Path to local game installation directory\n\
           --dry-run                                                Run full launch prep & IAT bind without entry jump\n\
           --no-clean-redist                                        Disable clean official redistributable DLL lookup\n\
           --width <px> / --height <px>                             Window size for dx12-smoke (default: 1280x720)\n\
           --vsync / --no-vsync                                     Toggle VSync / tearing present\n\
           --warp                                                   Use Microsoft WARP D3D12 adapter\n\
           --debug-layer / --no-debug-layer                         Enable/disable D3D12 debug layer\n\
           --frames <n>                                             Stop after N frames in dx12-smoke"
    }
}

/// Detect the directory containing the running executable (falling back to current working dir).
pub fn current_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Locate `game_scarlett_master.exe` automatically from `--exe`, `game_dir`, or `exe_dir`.
pub fn discover_original_engine_exe(config: &RuntimeConfig, game_dir: &std::path::Path) -> Option<PathBuf> {
    if let Some(ref explicit) = config.exe_path {
        if explicit.is_file() {
            return Some(explicit.clone());
        }
    }
    let candidates = [
        game_dir.join("game_scarlett_master.exe"),
        game_dir.join("inputs").join("game_scarlett_master.exe"),
        current_exe_dir().join("game_scarlett_master.exe"),
        current_exe_dir()
            .join("inputs")
            .join("game_scarlett_master.exe"),
        PathBuf::from("inputs").join("game_scarlett_master.exe"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

/// Show a native Win32 modal dialog ONLY on Windows when running without an interactive console
/// (e.g., user double-clicked `hIvor.exe` in Windows Explorer).
pub fn show_double_click_notice(title: &str, message: &str, is_error: bool) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MessageBoxW,
        };
        use windows::core::PCWSTR;

        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let msg_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
        let flags = MB_OK | if is_error { MB_ICONERROR } else { MB_ICONINFORMATION };
        unsafe {
            let _ = MessageBoxW(None, PCWSTR(msg_w.as_ptr()), PCWSTR(title_w.as_ptr()), flags);
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (title, message, is_error);
    }
}

/// High-resolution monotonic clock backed by QueryPerformanceCounter on Windows.
pub struct HighResClock {
    #[cfg(all(windows, target_arch = "x86_64"))]
    freq: i64,
    #[cfg(all(windows, target_arch = "x86_64"))]
    start_ticks: i64,
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    start: Instant,
}

impl HighResClock {
    pub fn new() -> Self {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::System::Performance::{
                QueryPerformanceCounter, QueryPerformanceFrequency,
            };
            let mut freq = 0i64;
            let mut start_ticks = 0i64;
            unsafe {
                let _ = QueryPerformanceFrequency(&mut freq);
                let _ = QueryPerformanceCounter(&mut start_ticks);
            }
            Self {
                freq: freq.max(1),
                start_ticks,
            }
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            Self {
                start: Instant::now(),
            }
        }
    }

    pub fn elapsed_secs(&self) -> f64 {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::System::Performance::QueryPerformanceCounter;
            let mut now = 0i64;
            unsafe {
                let _ = QueryPerformanceCounter(&mut now);
            }
            (now.saturating_sub(self.start_ticks)) as f64 / (self.freq as f64)
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            self.start.elapsed().as_secs_f64()
        }
    }
}

impl Default for HighResClock {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WindowEvents {
    pub should_close: bool,
    pub resized: Option<(u32, u32)>,
    pub graphics_menu_hotkey: bool,
    pub performance_hotkey: bool,
    pub graphics_menu_command: Option<u16>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod win_window {
    use super::WindowEvents;
    use std::cell::RefCell;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::HBRUSH;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{VK_ESCAPE, VK_F3, VK_F10};
    use crate::graphics::settings;
    use windows::Win32::UI::WindowsAndMessaging::{
        AdjustWindowRectEx, AppendMenuW, CreateMenu, CreatePopupMenu,
        SetMenu, DrawMenuBar, SetWindowTextW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW,
        DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, IDC_ARROW, LoadCursorW,
        MSG, PM_REMOVE, PeekMessageW, PostQuitMessage, RegisterClassExW, SW_SHOW, ShowWindow,
        TranslateMessage, WM_CLOSE, WM_DESTROY, WM_KEYDOWN, WM_COMMAND, WM_QUIT, WM_SIZE,
        HMENU, MF_POPUP, MF_STRING, SW_HIDE, WS_BORDER, WS_CHILD, WNDCLASSEXW,
        WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW,
    };
    use windows::core::PCWSTR;

    thread_local! {
        static PENDING_RESIZE: RefCell<Option<(u32, u32)>> = const { RefCell::new(None) };
        static CLOSE_REQUESTED: RefCell<bool> = const { RefCell::new(false) };
        static MENU_REQUEST: RefCell<bool> = const { RefCell::new(false) };
        static PERF_REQUEST: RefCell<bool> = const { RefCell::new(false) };
        static MENU_COMMAND: RefCell<Option<u16>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_SIZE => {
                let w = (lparam.0 & 0xFFFF) as u32;
                let h = ((lparam.0 >> 16) & 0xFFFF) as u32;
                if w > 0 && h > 0 {
                    PENDING_RESIZE.with(|cell| *cell.borrow_mut() = Some((w, h)));
                }
                LRESULT(0)
            }
            WM_KEYDOWN => {
                let key = wparam.0 as u16;
                let repeated = ((lparam.0 >> 30) & 1) != 0;
                if key == VK_F10.0 {
                    if !repeated { MENU_REQUEST.with(|v| *v.borrow_mut() = true); }
                    return LRESULT(0);
                }
                if key == VK_F3.0 {
                    if !repeated { PERF_REQUEST.with(|v| *v.borrow_mut() = true); }
                    return LRESULT(0);
                }
                if key == VK_ESCAPE.0 {
                    CLOSE_REQUESTED.with(|c| *c.borrow_mut() = true);
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    return LRESULT(0);
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_COMMAND => {
                let id = (wparam.0 & 0xffff) as u16;
                if (1001..=1023).contains(&id) {
                    MENU_COMMAND.with(|v| *v.borrow_mut() = Some(id));
                    return LRESULT(0);
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_CLOSE => {
                CLOSE_REQUESTED.with(|c| *c.borrow_mut() = true);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                CLOSE_REQUESTED.with(|c| *c.borrow_mut() = true);
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub struct NativeWindow {
        hwnd: HWND,
        width: u32,
        height: u32,
        graphics_menu: Option<HMENU>,
        graphics_menu_visible: bool,
        perf_label: Option<HWND>,
    }

    impl NativeWindow {
        pub fn create(title: &str, width: u32, height: u32) -> Result<Self, String> {
            CLOSE_REQUESTED.with(|c| *c.borrow_mut() = false);
            PENDING_RESIZE.with(|r| *r.borrow_mut() = None);
            MENU_REQUEST.with(|r| *r.borrow_mut() = false);
            PERF_REQUEST.with(|r| *r.borrow_mut() = false);
            MENU_COMMAND.with(|r| *r.borrow_mut() = None);

            let class_name: Vec<u16> = "GtaViNativeD3D12WindowClass\0".encode_utf16().collect();
            let title_wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();

            let hinstance = unsafe { GetModuleHandleW(None) }
                .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
            let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();

            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinstance.into(),
                hCursor: cursor,
                hbrBackground: HBRUSH::default(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };

            unsafe {
                RegisterClassExW(&wc);
            }

            let mut rect = RECT {
                left: 0,
                top: 0,
                right: width as i32,
                bottom: height as i32,
            };
            unsafe {
                let _ = AdjustWindowRectEx(&mut rect, WS_OVERLAPPEDWINDOW, false, WS_EX_APPWINDOW);
            }

            let hwnd = unsafe {
                CreateWindowExW(
                    WS_EX_APPWINDOW,
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(title_wide.as_ptr()),
                    WS_OVERLAPPEDWINDOW,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    None,
                    None,
                    Some(hinstance.into()),
                    None,
                )
            }
            .map_err(|e| format!("CreateWindowExW failed: {e}"))?;

            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }

            let mut client = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut client);
            }
            let actual_w = (client.right - client.left).max(1) as u32;
            let actual_h = (client.bottom - client.top).max(1) as u32;

            Ok(Self {
                hwnd,
                width: actual_w,
                height: actual_h,
                graphics_menu: None,
                graphics_menu_visible: false,
                perf_label: None,
            })
        }

        /// Creates a native Win32 graphics menu owned by this hIvor window.
        /// Press F10 to show or hide it; commands are returned via poll_events.
        pub fn install_graphics_menu(&mut self) -> Result<(), String> {
            let menu = unsafe { CreateMenu() }.map_err(|e| e.to_string())?;
            let submenu = unsafe { CreatePopupMenu() }.map_err(|e| e.to_string())?;
            let items = [
                (settings::CMD_VSYNC, "VSync (aplicado no D3D12)"),
                (settings::CMD_FPS_30, "Limite: 30 FPS"),
                (settings::CMD_FPS_60, "Limite: 60 FPS"),
                (settings::CMD_FPS_120, "Limite: 120 FPS"),
                (settings::CMD_FPS_UNLIMITED, "Limite: sem limite"),
                (settings::CMD_UPSCALER_NATIVE, "Upscaler: Nativo (preferencia)"),
                (settings::CMD_UPSCALER_FSR, "Upscaler: FSR (preferencia)"),
                (settings::CMD_UPSCALER_DLSS, "Upscaler: DLSS (preferencia)"),
                (settings::CMD_TEXTURE_LOW, "Texturas: Baixo (preferencia)"),
                (settings::CMD_TEXTURE_MEDIUM, "Texturas: Medio (preferencia)"),
                (settings::CMD_TEXTURE_HIGH, "Texturas: Alto (preferencia)"),
                (settings::CMD_TEXTURE_ULTRA, "Texturas: Ultra (preferencia)"),
            ];
            for (id, label) in items {
                let wide: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe { AppendMenuW(submenu, MF_STRING, id as usize, PCWSTR(wide.as_ptr())) }
                    .map_err(|e| e.to_string())?;
            }
            let text: Vec<u16> = "Graficos\0".encode_utf16().collect();
            unsafe { AppendMenuW(menu, MF_POPUP, submenu.0 as usize, PCWSTR(text.as_ptr())) }
                .map_err(|e| e.to_string())?;
            self.graphics_menu = Some(menu);
            Ok(())
        }

        pub fn toggle_graphics_menu(&mut self) -> Result<(), String> {
            let shown = !self.graphics_menu_visible;
            unsafe {
                SetMenu(self.hwnd, if shown { self.graphics_menu } else { None })
                    .map_err(|e| e.to_string())?;
                DrawMenuBar(self.hwnd).map_err(|e| e.to_string())?;
            }
            self.graphics_menu_visible = shown;
            Ok(())
        }

        /// F3 performance readout as a real native child HUD over the DX12 image.
        pub fn set_performance_visible(&mut self, visible: bool) -> Result<(), String> {
            if visible && self.perf_label.is_none() {
                let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
                let text: Vec<u16> = "hIvor: desempenho\0".encode_utf16().collect();
                let label = unsafe {
                    CreateWindowExW(
                        Default::default(),
                        PCWSTR(class.as_ptr()),
                        PCWSTR(text.as_ptr()),
                        WS_CHILD | WS_BORDER,
                        12, 12, 300, 24,
                        Some(self.hwnd), None, None, None,
                    )
                }.map_err(|e| format!("HUD creation failed: {e}"))?;
                self.perf_label = Some(label);
            }
            if let Some(label) = self.perf_label {
                unsafe { ShowWindow(label, if visible { SW_SHOW } else { SW_HIDE }); }
            }
            Ok(())
        }

        pub fn update_performance_text(&self, text: &str) -> Result<(), String> {
            if let Some(label) = self.perf_label {
                let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe { SetWindowTextW(label, PCWSTR(wide.as_ptr())) }
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        }

        pub fn hwnd(&self) -> HWND {
            self.hwnd
        }

        pub fn size(&self) -> (u32, u32) {
            (self.width, self.height)
        }

        pub fn poll_events(&mut self) -> WindowEvents {
            let mut msg = MSG::default();
            let mut should_close = false;
            unsafe {
                while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                    if msg.message == WM_QUIT {
                        should_close = true;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if CLOSE_REQUESTED.with(|c| *c.borrow()) {
                should_close = true;
            }
            let resized = PENDING_RESIZE.with(|r| r.borrow_mut().take());
            if let Some((w, h)) = resized {
                self.width = w;
                self.height = h;
            }
            WindowEvents {
                should_close,
                resized,
                graphics_menu_hotkey: MENU_REQUEST.with(|v| v.replace(false)),
                performance_hotkey: PERF_REQUEST.with(|v| v.replace(false)),
                graphics_menu_command: MENU_COMMAND.with(|v| v.borrow_mut().take()),
            }
        }
    }

    impl Drop for NativeWindow {
        fn drop(&mut self) {
            if !self.hwnd.0.is_null() {
                unsafe {
                    let _ = DestroyWindow(self.hwnd);
                }
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use win_window::NativeWindow;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_engine_launch_not_demo_window() {
        let cfg = RuntimeConfig::from_args(["gta-vi-native"]).expect("no args");
        assert_eq!(cfg.mode, RunMode::Launch);
        assert!(cfg.allow_clean_redistributables);
        assert!(!cfg.dry_run_launch);
    }

    #[test]
    fn parses_cli_arguments_cleanly() {
        let cfg = RuntimeConfig::from_args([
            "gta-vi-native",
            "--mode",
            "self-test",
            "--width",
            "1920",
            "--height",
            "1080",
            "--no-vsync",
            "--warp",
            "--frames",
            "60",
            "--game-dir",
            "C:\\Games\\GTA VI",
        ])
        .expect("valid args");

        assert_eq!(cfg.mode, RunMode::SelfTest);
        assert_eq!(cfg.width, 1920);
        assert_eq!(cfg.height, 1080);
        assert!(!cfg.vsync);
        assert!(cfg.use_warp);
        assert_eq!(cfg.max_frames, Some(60));
        assert_eq!(cfg.game_dir, Some(PathBuf::from("C:\\Games\\GTA VI")));
    }

    #[test]
    fn clock_is_monotonic() {
        let clock = HighResClock::new();
        let a = clock.elapsed_secs();
        let b = clock.elapsed_secs();
        assert!(b >= a);
    }
}
