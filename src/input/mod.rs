//! Input subsystem: radial deadzone normalization, button edge detection,
//! documented GameInput factory availability probe, XInput controller polling/rumble,
//! keyboard and desktop cursor polling. GameInput input dispatch is not claimed.

pub const MAX_GAMEPADS: usize = 4;

pub const BTN_DPAD_UP: u16 = 0x0001;
pub const BTN_DPAD_DOWN: u16 = 0x0002;
pub const BTN_DPAD_LEFT: u16 = 0x0004;
pub const BTN_DPAD_RIGHT: u16 = 0x0008;
pub const BTN_START: u16 = 0x0010;
pub const BTN_BACK: u16 = 0x0020;
pub const BTN_LEFT_THUMB: u16 = 0x0040;
pub const BTN_RIGHT_THUMB: u16 = 0x0080;
pub const BTN_LEFT_SHOULDER: u16 = 0x0100;
pub const BTN_RIGHT_SHOULDER: u16 = 0x0200;
pub const BTN_A: u16 = 0x1000;
pub const BTN_B: u16 = 0x2000;
pub const BTN_X: u16 = 0x4000;
pub const BTN_Y: u16 = 0x8000;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GamepadState {
    pub connected: bool,
    pub buttons: u16,
    pub prev_buttons: u16,
    pub left_stick: [f32; 2],
    pub right_stick: [f32; 2],
    pub left_trigger: f32,
    pub right_trigger: f32,
}

impl GamepadState {
    pub fn pressed_this_frame(&self, mask: u16) -> bool {
        (self.buttons & !self.prev_buttons & mask) != 0
    }

    pub fn released_this_frame(&self, mask: u16) -> bool {
        (!self.buttons & self.prev_buttons & mask) != 0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyboardState {
    pub w: bool,
    pub a: bool,
    pub s: bool,
    pub d: bool,
    pub space: bool,
    pub shift: bool,
    pub escape: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MouseState {
    pub screen_position: [i32; 2],
    pub delta: [i32; 2],
    /// Bit 0: left, bit 1: right, bit 2: middle.
    pub buttons: u8,
    pub prev_buttons: u8,
}

#[derive(Debug, Clone, Default)]
pub struct InputSnapshot {
    pub gamepads: [GamepadState; MAX_GAMEPADS],
    pub keyboard: KeyboardState,
    pub mouse: MouseState,
    pub gameinput_dll_available: bool,
    pub gameinput_service_live: bool,
    pub gameinput_hresult: Option<u32>,
}

/// Apply radial deadzone to raw signed 16-bit stick axes and rescale smoothly to [-1.0, 1.0].
pub fn normalize_stick_radial(raw_x: i16, raw_y: i16, deadzone: f32) -> [f32; 2] {
    let nx = (raw_x as f32 / 32767.0).clamp(-1.0, 1.0);
    let ny = (raw_y as f32 / 32767.0).clamp(-1.0, 1.0);
    let mag = (nx * nx + ny * ny).sqrt();
    let dz = if deadzone.is_finite() { deadzone.clamp(0.0, 0.95) } else { 0.0 };
    if mag <= dz {
        return [0.0, 0.0];
    }
    let scaled = ((mag - dz) / (1.0 - dz)).min(1.0);
    let inv = scaled / mag;
    [nx * inv, ny * inv]
}

/// Normalize raw 8-bit trigger [0..255] with threshold to [0.0, 1.0].
pub fn normalize_trigger(raw: u8, threshold: u8) -> f32 {
    if raw <= threshold {
        0.0
    } else {
        ((raw - threshold) as f32) / ((255 - threshold) as f32)
    }
}

pub struct InputSystem {
    snapshot: InputSnapshot,
    active: bool,
    mouse_initialized: bool,
    rumble_slots: u8,
}

impl InputSystem {
    pub fn initialize() -> Self {
        let (dll_ok, svc_ok, hr) = probe_gameinput_runtime();
        Self {
            active: true, mouse_initialized: false, rumble_slots: 0,
            snapshot: InputSnapshot {
                gameinput_dll_available: dll_ok,
                gameinput_service_live: svc_ok,
                gameinput_hresult: hr,
                ..Default::default()
            },
        }
    }

    pub fn snapshot(&self) -> &InputSnapshot {
        &self.snapshot
    }

    /// The host must suspend input when its window loses focus.
    pub fn set_active(&mut self, active: bool) {
        if self.active && !active {
            self.stop_rumble();
            self.mouse_initialized = false;
        }
        self.active = active;
    }

    pub fn set_rumble(&mut self, slot: usize, low_frequency: f32, high_frequency: f32) -> Result<(), String> {
        if slot >= MAX_GAMEPADS || !low_frequency.is_finite() || !high_frequency.is_finite() {
            return Err("invalid controller slot or rumble strength".into());
        }
        if !self.active && (low_frequency > 0.0 || high_frequency > 0.0) {
            return Err("input is inactive".into());
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::UI::Input::XboxController::{XInputSetState, XINPUT_VIBRATION};
            let vibration = XINPUT_VIBRATION {
                wLeftMotorSpeed: (low_frequency.clamp(0.0, 1.0) * u16::MAX as f32).round() as u16,
                wRightMotorSpeed: (high_frequency.clamp(0.0, 1.0) * u16::MAX as f32).round() as u16,
            };
            let code = unsafe { XInputSetState(slot as u32, &vibration) };
            if code != 0 { return Err(format!("XInputSetState failed: {code}")); }
            if vibration.wLeftMotorSpeed == 0 && vibration.wRightMotorSpeed == 0 { self.rumble_slots &= !(1 << slot); }
            else { self.rumble_slots |= 1 << slot; }
            Ok(())
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        { Err("controller vibration requires Windows x64".into()) }
    }

    fn stop_rumble(&mut self) {
        for slot in 0..MAX_GAMEPADS {
            if self.rumble_slots & (1 << slot) != 0 { let _ = self.set_rumble(slot, 0.0, 0.0); }
        }
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    fn update_mouse(&mut self, position: Option<[i32; 2]>, buttons: u8) {
        let previous = self.snapshot.mouse;
        self.snapshot.mouse = MouseState {
            screen_position: position.unwrap_or(previous.screen_position),
            delta: match position {
                Some(position) if self.mouse_initialized => [
                    position[0].saturating_sub(previous.screen_position[0]),
                    position[1].saturating_sub(previous.screen_position[1]),
                ],
                _ => [0, 0],
            },
            buttons,
            prev_buttons: previous.buttons,
        };
        // GetCursorPos can fail on a desktop switch. Do not repeat the last
        // motion or measure a jump across the unavailable interval on recovery.
        self.mouse_initialized = position.is_some();
    }

    pub fn poll(&mut self) -> &InputSnapshot {
        if !self.active {
            for pad in &mut self.snapshot.gamepads {
                *pad = GamepadState { prev_buttons: pad.buttons, ..Default::default() };
            }
            self.snapshot.keyboard = KeyboardState::default();
            self.snapshot.mouse = MouseState { prev_buttons: self.snapshot.mouse.buttons, ..Default::default() };
            return &self.snapshot;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::UI::Input::KeyboardAndMouse::{
                GetAsyncKeyState, VK_ESCAPE, VK_SHIFT, VK_SPACE, VK_LBUTTON, VK_RBUTTON, VK_MBUTTON,
            };
            use windows::Win32::UI::Input::XboxController::{XINPUT_STATE, XInputGetState};

            for (slot, pad) in self.snapshot.gamepads.iter_mut().enumerate() {
                let prev = pad.buttons;
                let mut state = XINPUT_STATE::default();
                let res = unsafe { XInputGetState(slot as u32, &mut state) };
                if res == 0 {
                    pad.connected = true;
                    pad.prev_buttons = prev;
                    pad.buttons = state.Gamepad.wButtons.0;
                    pad.left_stick =
                        normalize_stick_radial(state.Gamepad.sThumbLX, state.Gamepad.sThumbLY, 0.24);
                    pad.right_stick =
                        normalize_stick_radial(state.Gamepad.sThumbRX, state.Gamepad.sThumbRY, 0.26);
                    pad.left_trigger = normalize_trigger(state.Gamepad.bLeftTrigger, 30);
                    pad.right_trigger = normalize_trigger(state.Gamepad.bRightTrigger, 30);
                } else {
                    *pad = GamepadState {
                        prev_buttons: prev,
                        ..Default::default()
                    };
                }
            }

            let down = |vk: i32| (unsafe { GetAsyncKeyState(vk) } as u16 & 0x8000) != 0;
            let mut point = windows::Win32::Foundation::POINT::default();
            let position = unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut point) }
                .ok().map(|_| [point.x, point.y]);
            let buttons = u8::from(down(VK_LBUTTON.0 as i32))
                | (u8::from(down(VK_RBUTTON.0 as i32)) << 1)
                | (u8::from(down(VK_MBUTTON.0 as i32)) << 2);
            self.update_mouse(position, buttons);
            self.snapshot.keyboard = KeyboardState {
                w: down(b'W' as i32),
                a: down(b'A' as i32),
                s: down(b'S' as i32),
                d: down(b'D' as i32),
                space: down(VK_SPACE.0 as i32),
                shift: down(VK_SHIFT.0 as i32),
                escape: down(VK_ESCAPE.0 as i32),
            };
        }
        &self.snapshot
    }
}

impl Drop for InputSystem { fn drop(&mut self) { self.stop_rumble(); } }

/// Resolve the v0 import using the official GDK PC import-library contract.
/// The address must be both the named GameInputCreate and ordinal 1 on this
/// particular Windows installation. A different export table is not compatible.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn resolve_gameinput_v0_ordinal(module: windows::Win32::Foundation::HMODULE) -> Option<usize> {
    use windows::Win32::System::LibraryLoader::GetProcAddress;
    use windows::core::PCSTR;
    let named = unsafe { GetProcAddress(module, PCSTR(c"GameInputCreate".as_ptr().cast())) }? as usize;
    let ordinal = unsafe { GetProcAddress(module, PCSTR(1usize as *const u8)) }? as usize;
    (named == ordinal).then_some(ordinal)
}

/// Probe the documented factory, preferring the verified legacy ordinal used by
/// the GDK import library. A named-only desktop provider remains usable by our
/// own input subsystem, but cannot resolve the engine's ordinal import.
fn probe_gameinput_runtime() -> (bool, bool, Option<u32>) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use std::ffi::c_void;
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };
        use windows::core::{PCSTR, PCWSTR};

        #[repr(C)]
        struct IUnknownVt {
            qi: unsafe extern "system" fn(*mut c_void, *const c_void, *mut *mut c_void) -> i32,
            add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
            release: unsafe extern "system" fn(*mut c_void) -> u32,
        }
        type GameInputCreateFn = unsafe extern "system" fn(*mut *mut c_void) -> i32;

        let wide: Vec<u16> = "GameInput.dll\0".encode_utf16().collect();
        let Ok(hmod) =
            (unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) })
        else {
            return (false, false, None);
        };

        let proc = resolve_gameinput_v0_ordinal(hmod).or_else(|| {
            unsafe { GetProcAddress(hmod, PCSTR(c"GameInputCreate".as_ptr().cast())) }
                .map(|function| function as usize)
        });
        let result = match proc {
            Some(func) => {
                let create_fn: GameInputCreateFn = unsafe { std::mem::transmute(func) };
                let mut iface: *mut c_void = std::ptr::null_mut();
                let hr = unsafe { create_fn(&mut iface) };
                let live = hr >= 0 && !iface.is_null();
                if !iface.is_null() {
                    unsafe {
                        let vt = *iface.cast::<*const IUnknownVt>();
                        ((*vt).release)(iface);
                    }
                }
                (true, live, Some(hr as u32))
            }
            None => (true, false, None),
        };
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        result
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        (false, false, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radial_deadzone_zeroes_center_and_scales_edges() {
        assert_eq!(normalize_stick_radial(1000, -1000, 0.25), [0.0, 0.0]);
        let right = normalize_stick_radial(32767, 0, 0.25);
        assert!((right[0] - 1.0).abs() < 1e-4);
        assert!(right[1].abs() < 1e-4);

        let diag = normalize_stick_radial(32767, 32767, 0.25);
        let mag = (diag[0] * diag[0] + diag[1] * diag[1]).sqrt();
        assert!((mag - 1.0).abs() < 1e-4);
    }

    #[test]
    fn trigger_and_button_edges_work() {
        assert_eq!(normalize_trigger(20, 30), 0.0);
        assert!((normalize_trigger(255, 30) - 1.0).abs() < 1e-5);

        let pad = GamepadState {
            connected: true,
            buttons: BTN_A,
            prev_buttons: BTN_B,
            ..Default::default()
        };
        assert!(pad.pressed_this_frame(BTN_A));
        assert!(!pad.released_this_frame(BTN_A));
        assert!(pad.released_this_frame(BTN_B));
    }
    #[test]
    fn combined_button_masks_detect_each_new_edge() {
        let pad = GamepadState { buttons: BTN_A | BTN_B, prev_buttons: BTN_A, ..Default::default() };
        assert!(pad.pressed_this_frame(BTN_A | BTN_B));
        assert!(!pad.pressed_this_frame(BTN_A));
        let released = GamepadState { buttons: BTN_A, prev_buttons: BTN_A | BTN_B, ..Default::default() };
        assert!(released.released_this_frame(BTN_A | BTN_B));
        assert_eq!(normalize_trigger(255, 255), 0.0);
        assert!(normalize_stick_radial(100, 200, f32::NAN).iter().all(|x| x.is_finite()));
    }

    #[test]
    fn missing_cursor_position_does_not_repeat_motion_or_buttons() {
        let mut input = InputSystem { snapshot: InputSnapshot::default(), active: true,
            mouse_initialized: false, rumble_slots: 0 };
        input.update_mouse(Some([100, 200]), 1);
        input.update_mouse(Some([110, 180]), 1);
        assert_eq!(input.snapshot.mouse.delta, [10, -20]);
        input.update_mouse(None, 0);
        assert_eq!(input.snapshot.mouse.delta, [0, 0]);
        assert_eq!(input.snapshot.mouse.prev_buttons, 1);
        assert_eq!(input.snapshot.mouse.buttons, 0);
        input.update_mouse(Some([1_000, 1_000]), 0);
        assert_eq!(input.snapshot.mouse.delta, [0, 0]);
        input.update_mouse(Some([1_002, 999]), 2);
        assert_eq!(input.snapshot.mouse.delta, [2, -1]);
    }

    #[test]
    fn losing_focus_releases_buttons_once_and_rebases_mouse() {
        let mut input = InputSystem { snapshot: InputSnapshot::default(), active: true,
            mouse_initialized: false, rumble_slots: 0 };
        input.snapshot.gamepads[0].buttons = BTN_A;
        input.update_mouse(Some([100, 200]), 1);
        input.set_active(false);
        assert!(input.poll().gamepads[0].released_this_frame(BTN_A));
        assert!(!input.poll().gamepads[0].released_this_frame(BTN_A));
        input.set_active(true);
        input.update_mouse(Some([300, 400]), 0);
        assert_eq!(input.snapshot.mouse.delta, [0, 0]);
    }

}
