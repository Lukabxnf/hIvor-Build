//! AMD FidelityFX Xbox loader (`amd_fidelityfx_loader_xbox.dll`) bridge modeled directly
//! after official `reference/sdk/FidelityFX/api/include/ffx_api.h`, `dx12/ffx_api_dx12.h`,
//! `upscalers/include/ffx_upscale.h`, and `framegeneration/include/ffx_framegeneration.h`.
//!
//! Exports all 4 static imports (`ffxCreateContext`, `ffxDestroyContext`, `ffxDispatch`, `ffxQuery`)
//! plus `ffxConfigure`:
//! - Recognizes `FFX_API_BACKEND_ID_XBOX (0x02000000)` descriptors in `pNext` chains and translates
//!   them to `ffxCreateBackendDX12Desc` (`0x00000002`) carrying our shared desktop `ID3D12Device*`.
//! - Handles `FFX_API_QUERY_DESC_TYPE_GET_VERSIONS` (`4`) and `FFX_API_CONFIGURE_DESC_TYPE_GLOBALDEBUG` (`7`)
//!   strictly per `reference/sdk/FidelityFX/api/internal/ffx_api.cpp`.
//! - Dynamically binds a clean verified desktop `amd_fidelityfx_dx12.dll` / `amd_fidelityfx_loader_dx12.dll`
//!   if present beside the executable, and returns `FFX_API_RETURN_NO_PROVIDER (4)` honestly when absent.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

// Official return codes (`reference/sdk/FidelityFX/api/include/ffx_api.h`)
pub const FFX_API_RETURN_OK: u32 = 0;
pub const FFX_API_RETURN_ERROR: u32 = 1;
pub const FFX_API_RETURN_ERROR_UNKNOWN_DESCTYPE: u32 = 2;
pub const FFX_API_RETURN_ERROR_RUNTIME_ERROR: u32 = 3;
pub const FFX_API_RETURN_NO_PROVIDER: u32 = 4;
pub const FFX_API_RETURN_ERROR_MEMORY: u32 = 5;
pub const FFX_API_RETURN_ERROR_PARAMETER: u32 = 6;
pub const FFX_API_RETURN_PROVIDER_NO_SUPPORT_NEW_DESCTYPE: u32 = 7;

// Official masks & backend IDs (`ffx_api.h`)
pub const FFX_API_EFFECT_MASK: u64 = 0x00FF_0000;
pub const FFX_API_BACKEND_MASK: u64 = 0xFF00_0000;
pub const FFX_API_BACKEND_ID_DX12: u64 = 0x0000_0000;
pub const FFX_API_BACKEND_ID_VK: u64 = 0x0100_0000;
pub const FFX_API_BACKEND_ID_XBOX: u64 = 0x0200_0000;

// Official effect IDs (`ffx_api.h`)
pub const FFX_API_EFFECT_ID_UPSCALE: u64 = 0x0001_0000;
pub const FFX_API_EFFECT_ID_FRAMEGENERATION: u64 = 0x0002_0000;
pub const FFX_API_EFFECT_ID_FRAMEGENERATIONSWAPCHAIN: u64 = 0x0003_0000;
pub const FFX_API_EFFECT_ID_DENOISER: u64 = 0x0005_0000;
pub const FFX_API_EFFECT_ID_RADIANCECACHE: u64 = 0x0006_0000;

// Official common descriptor types (`ffx_api.h` & `dx12/ffx_api_dx12.h`)
pub const FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12: u64 = 0x0000_0002;
pub const FFX_API_QUERY_DESC_TYPE_GET_VERSIONS: u64 = 0x0000_0004;
pub const FFX_API_DESC_TYPE_OVERRIDE_VERSION: u64 = 0x0000_0005;
pub const FFX_API_QUERY_DESC_TYPE_GET_PROVIDER_VERSION: u64 = 0x0000_0006;
pub const FFX_API_CONFIGURE_DESC_TYPE_GLOBALDEBUG: u64 = 0x0000_0007;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FfxApiHeader {
    pub desc_type: u64,
    pub next: *mut FfxApiHeader,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FfxCreateBackendDX12Desc {
    pub header: FfxApiHeader,
    pub device: *mut c_void,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FfxQueryDescGetVersions {
    pub header: FfxApiHeader,
    pub create_desc_type: u64,
    pub device: *mut c_void,
    pub output_count: *mut u64,
    pub version_ids: *mut u64,
    pub version_names: *mut *const std::ffi::c_char,
}

static SHARED_D3D12_DEVICE: AtomicUsize = AtomicUsize::new(0);
static FFX_SEARCH_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

/// Register the active desktop `ID3D12Device*` so Xbox backend descriptors can be bridged to DX12.
pub fn set_shared_d3d12_device(device_ptr: *mut c_void) {
    SHARED_D3D12_DEVICE.store(device_ptr as usize, Ordering::Release);
}

pub fn set_search_dir(dir: Option<PathBuf>) {
    let lock = FFX_SEARCH_DIR.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = lock.lock() {
        *g = dir;
    }
}

/// Human-readable effect name for diagnostic logging.
pub fn effect_name_from_desc(desc_type: u64) -> &'static str {
    match desc_type & FFX_API_EFFECT_MASK {
        FFX_API_EFFECT_ID_UPSCALE => "UPSCALE",
        FFX_API_EFFECT_ID_FRAMEGENERATION => "FRAMEGENERATION",
        FFX_API_EFFECT_ID_FRAMEGENERATIONSWAPCHAIN => "FRAMEGENERATIONSWAPCHAIN",
        FFX_API_EFFECT_ID_DENOISER => "DENOISER",
        FFX_API_EFFECT_ID_RADIANCECACHE => "RADIANCECACHE",
        _ => "GENERAL/BACKEND",
    }
}

/// Returns true if a descriptor header targets `FFX_API_BACKEND_ID_XBOX`.
pub fn is_xbox_backend_descriptor(desc_type: u64) -> bool {
    (desc_type & FFX_API_BACKEND_MASK) == FFX_API_BACKEND_ID_XBOX
}

#[cfg(all(windows, target_arch = "x86_64"))]
struct DesktopFfxProvider {
    create_context: unsafe extern "system" fn(*mut *mut c_void, *mut FfxApiHeader, *const c_void) -> u32,
    destroy_context: unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> u32,
    configure: unsafe extern "system" fn(*mut *mut c_void, *const FfxApiHeader) -> u32,
    query: unsafe extern "system" fn(*mut *mut c_void, *mut FfxApiHeader) -> u32,
    dispatch: unsafe extern "system" fn(*mut *mut c_void, *const FfxApiHeader) -> u32,
}

#[cfg(all(windows, target_arch = "x86_64"))]
static DESKTOP_FFX_PROVIDER: OnceLock<Option<DesktopFfxProvider>> = OnceLock::new();

#[cfg(all(windows, target_arch = "x86_64"))]
fn desktop_provider() -> Option<&'static DesktopFfxProvider> {
    DESKTOP_FFX_PROVIDER
        .get_or_init(|| {
            use crate::streaming::verify_dll_independence;
            use windows::Win32::System::LibraryLoader::{
                GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
                LoadLibraryExW,
            };
            use windows::core::{PCSTR, PCWSTR};

            let search_dir = FFX_SEARCH_DIR
                .get_or_init(|| Mutex::new(None))
                .lock()
                .ok()
                .and_then(|g| g.clone());

            let candidates = [
                "amd_fidelityfx_loader_dx12.dll",
                "amd_fidelityfx_dx12.dll",
                "amd_fidelityfx_upscaler_dx12.dll",
            ];

            for dll_name in candidates {
                let mut hmod = None;
                if let Some(ref dir) = search_dir {
                    let full = dir.join(dll_name);
                    if full.is_file() && verify_dll_independence(&full).is_ok() {
                        let w: Vec<u16> = full
                            .to_string_lossy()
                            .encode_utf16()
                            .chain(std::iter::once(0))
                            .collect();
                        hmod = unsafe {
                            LoadLibraryExW(
                                PCWSTR(w.as_ptr()),
                                None,
                                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                            )
                        }
                        .ok();
                    }
                }
                if let Some(h) = hmod {
                    unsafe {
                        let cc = GetProcAddress(h, PCSTR(c"ffxCreateContext".as_ptr().cast()));
                        let dc = GetProcAddress(h, PCSTR(c"ffxDestroyContext".as_ptr().cast()));
                        let cf = GetProcAddress(h, PCSTR(c"ffxConfigure".as_ptr().cast()));
                        let qr = GetProcAddress(h, PCSTR(c"ffxQuery".as_ptr().cast()));
                        let dp = GetProcAddress(h, PCSTR(c"ffxDispatch".as_ptr().cast()));
                        if let (Some(cc), Some(dc), Some(cf), Some(qr), Some(dp)) =
                            (cc, dc, cf, qr, dp)
                        {
                            return Some(DesktopFfxProvider {
                                create_context: std::mem::transmute(cc),
                                destroy_context: std::mem::transmute(dc),
                                configure: std::mem::transmute(cf),
                                query: std::mem::transmute(qr),
                                dispatch: std::mem::transmute(dp),
                            });
                        }
                    }
                }
            }
            None
        })
        .as_ref()
}

/// C ABI entry points for `amd_fidelityfx_loader_xbox.dll`.
pub mod abi {
    use super::*;

    pub unsafe extern "system" fn ffx_create_context(
        context: *mut *mut c_void,
        desc: *mut FfxApiHeader,
        mem_cb: *const c_void,
    ) -> u32 {
        if context.is_null() || desc.is_null() {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        unsafe { *context = std::ptr::null_mut() };

        let desc_type = unsafe { (*desc).desc_type };
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            // Walk descriptor chain: if an Xbox backend descriptor is present (or no DX12 backend),
            // chain an official ffxCreateBackendDX12Desc with our desktop ID3D12Device*.
            let dev_ptr = SHARED_D3D12_DEVICE.load(Ordering::Acquire) as *mut c_void;
            let mut has_dx12_backend = false;
            let mut tail = desc;
            let mut depth = 0usize;
            while !tail.is_null() && depth < 32 {
                let t = unsafe { (*tail).desc_type };
                if t == FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12 {
                    has_dx12_backend = true;
                }
                let next = unsafe { (*tail).next };
                if next.is_null() {
                    break;
                }
                tail = next;
                depth += 1;
            }

            if !has_dx12_backend && !dev_ptr.is_null() && !tail.is_null() {
                let mut dx12_backend = FfxCreateBackendDX12Desc {
                    header: FfxApiHeader {
                        desc_type: FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12,
                        next: std::ptr::null_mut(),
                    },
                    device: dev_ptr,
                };
                unsafe { (*tail).next = &mut dx12_backend.header };
                let rc = unsafe { (provider.create_context)(context, desc, mem_cb) };
                unsafe { (*tail).next = std::ptr::null_mut() };
                return rc;
            }
            return unsafe { (provider.create_context)(context, desc, mem_cb) };
        }

        let _ = mem_cb;
        eprintln!(
            "[gta-vi-native][FFX] ffxCreateContext(type=0x{desc_type:08X}, effect={}, xbox_backend={}) -> NO_PROVIDER (clean desktop amd_fidelityfx_loader_dx12.dll not present)",
            effect_name_from_desc(desc_type),
            is_xbox_backend_descriptor(desc_type)
        );
        FFX_API_RETURN_NO_PROVIDER
    }

    pub unsafe extern "system" fn ffx_destroy_context(
        context: *mut *mut c_void,
        mem_cb: *const c_void,
    ) -> u32 {
        if context.is_null() {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        if unsafe { (*context).is_null() } {
            // Matches official `ffx_api.cpp:73`: VERIFY(*context != nullptr, FFX_API_RETURN_OK);
            return FFX_API_RETURN_OK;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.destroy_context)(context, mem_cb) };
        }
        let _ = mem_cb;
        unsafe { *context = std::ptr::null_mut() };
        FFX_API_RETURN_OK
    }

    pub unsafe extern "system" fn ffx_configure(
        context: *mut *mut c_void,
        desc: *const FfxApiHeader,
    ) -> u32 {
        if desc.is_null() {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        let desc_type = unsafe { (*desc).desc_type };
        if desc_type == FFX_API_CONFIGURE_DESC_TYPE_GLOBALDEBUG {
            return FFX_API_RETURN_OK;
        }
        if context.is_null() || unsafe { (*context).is_null() } {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.configure)(context, desc) };
        }
        FFX_API_RETURN_NO_PROVIDER
    }

    pub unsafe extern "system" fn ffx_dispatch(
        context: *mut *mut c_void,
        desc: *const FfxApiHeader,
    ) -> u32 {
        if context.is_null() || desc.is_null() || unsafe { (*context).is_null() } {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.dispatch)(context, desc) };
        }
        FFX_API_RETURN_NO_PROVIDER
    }

    pub unsafe extern "system" fn ffx_query(
        context: *mut *mut c_void,
        desc: *mut FfxApiHeader,
    ) -> u32 {
        if desc.is_null() {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.query)(context, desc) };
        }

        // Matches official `ffx_api.cpp:121-145`: when context == nullptr and query is GET_VERSIONS,
        // return OK with outputCount = 0 so the engine cleanly sees 0 available FSR providers.
        let desc_type = unsafe { (*desc).desc_type };
        if context.is_null() && desc_type == FFX_API_QUERY_DESC_TYPE_GET_VERSIONS {
            let q = desc.cast::<FfxQueryDescGetVersions>();
            unsafe {
                if !(*q).output_count.is_null() {
                    *(*q).output_count = 0;
                }
            }
            return FFX_API_RETURN_OK;
        }
        FFX_API_RETURN_NO_PROVIDER
    }

    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "ffxCreateContext" => Some(ffx_create_context as *const () as usize),
            "ffxDestroyContext" => Some(ffx_destroy_context as *const () as usize),
            "ffxConfigure" => Some(ffx_configure as *const () as usize),
            "ffxDispatch" => Some(ffx_dispatch as *const () as usize),
            "ffxQuery" => Some(ffx_query as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffx_abi_structs_and_queries_match_official_sdk() {
        assert_eq!(std::mem::size_of::<FfxApiHeader>(), 16);
        assert_eq!(std::mem::size_of::<FfxCreateBackendDX12Desc>(), 24);
        assert!(is_xbox_backend_descriptor(FFX_API_BACKEND_ID_XBOX | 0x02));
        assert!(!is_xbox_backend_descriptor(
            FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12
        ));
        assert_eq!(effect_name_from_desc(FFX_API_EFFECT_ID_UPSCALE), "UPSCALE");

        let mut ctx: *mut c_void = std::ptr::null_mut();
        let mut hdr = FfxApiHeader {
            desc_type: FFX_API_EFFECT_ID_UPSCALE,
            next: std::ptr::null_mut(),
        };
        assert_eq!(
            unsafe { abi::ffx_create_context(&mut ctx, &mut hdr, std::ptr::null()) },
            FFX_API_RETURN_NO_PROVIDER
        );
        assert!(ctx.is_null());
        // Destroying a null context returns OK per official ffx_api.cpp:73
        assert_eq!(
            unsafe { abi::ffx_destroy_context(&mut ctx, std::ptr::null()) },
            FFX_API_RETURN_OK
        );

        // GET_VERSIONS returns OK with output_count = 0 when no external provider DLL is installed.
        let mut count: u64 = 99;
        let mut query = FfxQueryDescGetVersions {
            header: FfxApiHeader {
                desc_type: FFX_API_QUERY_DESC_TYPE_GET_VERSIONS,
                next: std::ptr::null_mut(),
            },
            create_desc_type: FFX_API_EFFECT_ID_UPSCALE,
            device: std::ptr::null_mut(),
            output_count: &mut count,
            version_ids: std::ptr::null_mut(),
            version_names: std::ptr::null_mut(),
        };
        assert_eq!(
            unsafe { abi::ffx_query(std::ptr::null_mut(), &mut query.header) },
            FFX_API_RETURN_OK
        );
        assert_eq!(count, 0);
    }
}
