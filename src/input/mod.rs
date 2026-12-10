//! Input subsystem: radial deadzone normalization, button edge detection,
//! native Windows GameInput.dll ordinal #1 (`GameInputCreate`) live runtime probe,
//! XInput controller polling, and keyboard polling.

pub const MAX_GAMEPADS: usize = 4;

pub const BTN_DPAD_UP: u16 = 0x0001;
pub const BTN_DPAD_DOWN: u16 = 0x0002;
pub const BTN_DPAD_LEFT: u16 = 0x0004;
pub const BTN_DPAD_RIGHT: u16 = 0x0008;
pub const BTN_START: u16 = 0x0010;
pub const BTN_BACK: u16 = 0x0020;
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
        (self.buttons & mask) != 0 && (self.prev_buttons & mask) == 0
    }

    pub fn released_this_frame(&self, mask: u16) -> bool {
        (self.buttons & mask) == 0 && (self.prev_buttons & mask) != 0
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

#[derive(Debug, Clone, Default)]
pub struct InputSnapshot {
    pub gamepads: [GamepadState; MAX_GAMEPADS],
    pub keyboard: KeyboardState,
    pub gameinput_dll_available: bool,
    pub gameinput_service_live: bool,
    pub gameinput_hresult: Option<u32>,
}

/// Apply radial deadzone to raw signed 16-bit stick axes and rescale smoothly to [-1.0, 1.0].
pub fn normalize_stick_radial(raw_x: i16, raw_y: i16, deadzone: f32) -> [f32; 2] {
    let nx = (raw_x as f32 / 32767.0).clamp(-1.0, 1.0);
    let ny = (raw_y as f32 / 32767.0).clamp(-1.0, 1.0);
    let mag = (nx * nx + ny * ny).sqrt();
    let dz = deadzone.clamp(0.0, 0.95);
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
}

impl InputSystem {
    pub fn initialize() -> Self {
        let (dll_ok, svc_ok, hr) = probe_gameinput_runtime();
        Self {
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

    pub fn poll(&mut self) -> &InputSnapshot {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::UI::Input::KeyboardAndMouse::{
                GetAsyncKeyState, VK_ESCAPE, VK_SHIFT, VK_SPACE,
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

/// Probe `GameInput.dll` in System32 and invoke ordinal #1 (`GameInputCreate`) to verify
/// both DLL availability and live Windows GameInput service connectivity.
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

        let proc = unsafe { GetProcAddress(hmod, PCSTR(1usize as *const u8)) };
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
            None => (false, false, None),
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
}
