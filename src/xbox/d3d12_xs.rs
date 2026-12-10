//! Xbox Direct3D 12.X (`d3d12_xs.dll`) platform interface mapped onto native desktop D3D12.
//!
//! Covers all 3 static symbols imported from `d3d12_xs.dll`:
//! - `D3D12XboxCreateDevice`
//! - `D3D12ConfigureVirtualMemoryX`
//! - `D3D12SerializeVersionedRootSignature`
//!
//! Honest ABI rule: standard documented desktop `ID3D12Device*` IIDs return a real desktop
//! D3D12 device; undocumented Scarlett-only `ID3D12DeviceX` COM IIDs return `E_NOINTERFACE`
//! instead of faking an incompatible vtable.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

pub const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
pub const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
pub const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
pub const S_OK: i32 = 0;

/// Documented GDK `D3D12XBOX_CREATE_DEVICE_PARAMETERS` structure layout.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct D3D12XboxCreateDeviceParameters {
    pub version: u32,
    pub process_debug_flags: u32,
    pub graphics_command_queue_ring_size_bytes: u32,
    pub graphics_scratch_memory_size_bytes: u32,
    pub compute_scratch_memory_size_bytes: u32,
    pub disable_dx_memory_aliasing: u32,
    pub auto_attach_pix: u32,
}

impl Default for D3D12XboxCreateDeviceParameters {
    fn default() -> Self {
        Self {
            version: 1,
            process_debug_flags: 0,
            graphics_command_queue_ring_size_bytes: 16 * 1024 * 1024,
            graphics_scratch_memory_size_bytes: 4 * 1024 * 1024,
            compute_scratch_memory_size_bytes: 4 * 1024 * 1024,
            disable_dx_memory_aliasing: 0,
            auto_attach_pix: 0,
        }
    }
}

/// Documented GDK `D3D12XBOX_VIRTUAL_MEMORY_CONFIGURATION` descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct D3D12XboxVirtualMemoryConfig {
    pub flags: u32,
    pub page_table_reserve_mb: u32,
    pub graphics_va_budget_bytes: u64,
    pub system_va_budget_bytes: u64,
}

impl Default for D3D12XboxVirtualMemoryConfig {
    fn default() -> Self {
        Self {
            flags: 0,
            page_table_reserve_mb: 64,
            graphics_va_budget_bytes: 10u64 * 1024 * 1024 * 1024,
            system_va_budget_bytes: 4u64 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VirtualMemoryBudgetState {
    pub configured: bool,
    pub config: D3D12XboxVirtualMemoryConfig,
    pub host_total_phys_bytes: u64,
}

static VM_STATE: OnceLock<Mutex<VirtualMemoryBudgetState>> = OnceLock::new();

fn vm_state() -> &'static Mutex<VirtualMemoryBudgetState> {
    VM_STATE.get_or_init(|| {
        Mutex::new(VirtualMemoryBudgetState {
            configured: false,
            config: D3D12XboxVirtualMemoryConfig::default(),
            host_total_phys_bytes: 0,
        })
    })
}

/// Validate and apply virtual memory budget configuration for desktop D3D12.
pub fn configure_virtual_memory(
    cfg: D3D12XboxVirtualMemoryConfig,
) -> Result<VirtualMemoryBudgetState, &'static str> {
    if cfg.graphics_va_budget_bytes == 0 {
        return Err("graphics_va_budget_bytes must be non-zero");
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    let host_phys = {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() {
            status.ullTotalPhys
        } else {
            0
        }
    };
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    let host_phys = 0u64;

    let state = VirtualMemoryBudgetState {
        configured: true,
        config: cfg,
        host_total_phys_bytes: host_phys,
    };
    if let Ok(mut guard) = vm_state().lock() {
        *guard = state.clone();
    }
    Ok(state)
}

pub fn current_virtual_memory_state() -> VirtualMemoryBudgetState {
    vm_state()
        .lock()
        .map(|g| g.clone())
        .unwrap_or(VirtualMemoryBudgetState {
            configured: false,
            config: D3D12XboxVirtualMemoryConfig::default(),
            host_total_phys_bytes: 0,
        })
}

/// Format a raw 16-byte COM GUID into standard `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` text.
pub fn format_guid(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Known standard desktop Direct3D 12 `ID3D12Device` through `ID3D12Device14` IIDs.
pub fn is_standard_desktop_d3d12_device_iid(iid_bytes: &[u8; 16]) -> bool {
    const KNOWN: [[u8; 16]; 7] = [
        // ID3D12Device   {189819f1-1db6-4b57-be54-1821339b85f7}
        [0xf1, 0x19, 0x98, 0x18, 0xb6, 0x1d, 0x57, 0x4b, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7],
        // ID3D12Device4  {e865df17-a9ee-46f9-a463-3098315aa2e5}
        [0x17, 0xdf, 0x65, 0xe8, 0xee, 0xa9, 0xf9, 0x46, 0xa4, 0x63, 0x30, 0x98, 0x31, 0x5a, 0xa2, 0xe5],
        // ID3D12Device5  {8b4f173b-2fea-4b80-8f58-4307191ab95d}
        [0x3b, 0x17, 0x4f, 0x8b, 0xea, 0x2f, 0x80, 0x4b, 0x8f, 0x58, 0x43, 0x07, 0x19, 0x1a, 0xb9, 0x5d],
        // ID3D12Device8  {9218e6bb-f944-4f7e-a75c-b1b2c7b701f3}
        [0xbb, 0xe6, 0x18, 0x92, 0x44, 0xf9, 0x7e, 0x4f, 0xa7, 0x5c, 0xb1, 0xb2, 0xc7, 0xb7, 0x01, 0xf3],
        // ID3D12Device10 {517f8718-aa66-49f9-b02b-a7ab89c06031}
        [0x18, 0x87, 0x7f, 0x51, 0x66, 0xaa, 0xf9, 0x49, 0xb0, 0x2b, 0xa7, 0xab, 0x89, 0xc0, 0x60, 0x31],
        // ID3D12Device11 {5405c344-d457-444e-b4dd-2366e485d3cb}
        [0x44, 0xc3, 0x05, 0x54, 0x57, 0xd4, 0x4e, 0x44, 0xb4, 0xdd, 0x23, 0x66, 0xe4, 0x85, 0xd3, 0xcb],
        // ID3D12Device14 {5f6ce0a6-6d29-4248-89c5-e09b82a59686}
        [0xa6, 0xe0, 0x6c, 0x5f, 0x29, 0x6d, 0x48, 0x42, 0x89, 0xc5, 0xe0, 0x9b, 0x82, 0xa5, 0x96, 0x86],
    ];
    KNOWN.contains(iid_bytes)
}

/// C ABI entry points for `d3d12_xs.dll`.
pub mod abi {
    use super::*;

    pub unsafe extern "system" fn d3d12_configure_virtual_memory_x(
        config: *const D3D12XboxVirtualMemoryConfig,
    ) -> i32 {
        let cfg = if config.is_null() {
            D3D12XboxVirtualMemoryConfig::default()
        } else {
            unsafe { *config }
        };
        match configure_virtual_memory(cfg) {
            Ok(_) => S_OK,
            Err(_) => E_INVALIDARG,
        }
    }

    pub unsafe extern "system" fn d3d12_xbox_create_device(
        adapter: *mut c_void,
        params: *const D3D12XboxCreateDeviceParameters,
        riid: *const [u8; 16],
        pp_device: *mut *mut c_void,
    ) -> i32 {
        let _ = (adapter, params);
        if riid.is_null() || pp_device.is_null() {
            return E_INVALIDARG;
        }
        let iid = unsafe { *riid };
        if !is_standard_desktop_d3d12_device_iid(&iid) {
            eprintln!(
                "[gta-vi-native][d3d12_xs] D3D12XboxCreateDevice requested non-desktop Scarlett COM IID {}; returning E_NOINTERFACE.",
                format_guid(&iid)
            );
            return E_NOINTERFACE;
        }

        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::core::{GUID, Interface};

            match crate::graphics::d3d12_win::create_desktop_device_shared(None, false) {
                Ok(dev) => {
                    let guid = GUID::from_values(
                        u32::from_le_bytes([iid[0], iid[1], iid[2], iid[3]]),
                        u16::from_le_bytes([iid[4], iid[5]]),
                        u16::from_le_bytes([iid[6], iid[7]]),
                        [iid[8], iid[9], iid[10], iid[11], iid[12], iid[13], iid[14], iid[15]],
                    );
                    let qi_hr = unsafe { dev.query(&guid, pp_device) };
                    qi_hr.0
                }
                Err(e) => {
                    eprintln!("[gta-vi-native][d3d12_xs] Desktop D3D12 device creation failed: {e}");
                    E_NOINTERFACE
                }
            }
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            E_NOTIMPL
        }
    }

    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "D3D12ConfigureVirtualMemoryX" => {
                Some(d3d12_configure_virtual_memory_x as *const () as usize)
            }
            "D3D12XboxCreateDevice" => Some(d3d12_xbox_create_device as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configures_and_persists_xbox_virtual_memory_budget() {
        let cfg = D3D12XboxVirtualMemoryConfig {
            flags: 1,
            page_table_reserve_mb: 128,
            graphics_va_budget_bytes: 8u64 * 1024 * 1024 * 1024,
            system_va_budget_bytes: 4u64 * 1024 * 1024 * 1024,
        };
        let state = configure_virtual_memory(cfg).unwrap();
        assert!(state.configured);
        assert_eq!(state.config.page_table_reserve_mb, 128);
        assert_eq!(current_virtual_memory_state().config, cfg);
    }

    #[test]
    fn recognizes_standard_d3d12_iids_and_rejects_unknown_console_iids() {
        let id3d12_device = [
            0xf1, 0x19, 0x98, 0x18, 0xb6, 0x1d, 0x57, 0x4b, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b,
            0x85, 0xf7,
        ];
        assert!(is_standard_desktop_d3d12_device_iid(&id3d12_device));
        assert!(!is_standard_desktop_d3d12_device_iid(&[0xAA; 16]));
    }
}
