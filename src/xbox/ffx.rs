//! Forwarding of public desktop FidelityFX descriptors to the hash-pinned AMD
//! loader and upscaler. Xbox backend declarations are published in the Microsoft
//! sample SDK, but no console-to-desktop device/resource ownership map exists.
//! Xbox descriptors therefore remain unsupported, including the SDK 2.3 tag
//! used by the original binary: SDK 2.4 swapped its Xbox and Vulkan backend IDs.
//! The synthetic GPU test creates and dispatches the official FSR 3 provider;
//! this does not supply original-engine frame resources or prove game integration.

use std::ffi::c_void;
use std::path::PathBuf;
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

#[repr(C)]
struct FfxConfigureDescGlobalDebug {
    header: FfxApiHeader,
    effect_id: u64,
    message: Option<unsafe extern "system" fn(u32, *const u16)>,
    debug_level: u32,
}

static FFX_SEARCH_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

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

/// Classifies the pinned SDK 2.4 backend ID only. SDK 2.3 used 0x01000000 for
/// Xbox, so this helper cannot identify the original binary's descriptor ABI.
pub fn is_xbox_backend_descriptor(desc_type: u64) -> bool {
    (desc_type & FFX_API_BACKEND_MASK) == FFX_API_BACKEND_ID_XBOX
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[repr(C)]
struct DesktopFfxProvider {
    create_context: unsafe extern "system" fn(*mut *mut c_void, *mut FfxApiHeader, *const c_void) -> u32,
    destroy_context: unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> u32,
    configure: unsafe extern "system" fn(*mut *mut c_void, *const FfxApiHeader) -> u32,
    query: unsafe extern "system" fn(*mut *mut c_void, *mut FfxApiHeader) -> u32,
    dispatch: unsafe extern "system" fn(*mut *mut c_void, *const FfxApiHeader) -> u32,
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: [(); 40] = [(); std::mem::size_of::<DesktopFfxProvider>()];

#[cfg(all(windows, target_arch = "x86_64"))]
static DESKTOP_FFX_PROVIDER: OnceLock<Option<DesktopFfxProvider>> = OnceLock::new();

#[cfg(all(windows, target_arch = "x86_64"))]
fn verified_ffx_directory() -> Result<PathBuf, String> {
    use crate::platform::pe::PeImage;
    let configured = FFX_SEARCH_DIR
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| "FidelityFX search-directory lock is poisoned".to_string())?
        .clone();
    let directory = configured.or_else(|| std::env::current_exe().ok()?.parent().map(PathBuf::from))
        .ok_or_else(|| "Cannot locate the packaged FidelityFX DLL directory".to_string())?
        .canonicalize().map_err(|e| e.to_string())?;
    for (name, expected) in [
        ("amd_fidelityfx_loader_dx12.dll", "e2191d3c0828be45eb8affd4e3ec0378f2293adc345b772a7170edcf3b021ecb"),
        ("amd_fidelityfx_upscaler_dx12.dll", "aad4fccccb29084a655f9a4f9f613bd22c8c03fb4a0f8840148cc6543b4ccace"),
    ] {
        let path = directory.join(name);
        let (pe, _) = PeImage::from_file(&path).map_err(|e| format!("{name}: {e}"))?;
        if pe.characteristics & 0x2000 == 0 || !pe.sha256.eq_ignore_ascii_case(expected) {
            return Err(format!("{name} does not match the pinned official AMD desktop DLL (FidelityFX commit 7539ae8b6568ad29ed78a753404351daf3b5cca7)"));
        }
        // The exact hash identifies the official PE including its imports and
        // exports. This additional check keeps the shared previous-port guard.
        crate::streaming::verify_dll_independence(&path)?;
    }
    Ok(directory)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn desktop_provider() -> Option<&'static DesktopFfxProvider> {
    DESKTOP_FFX_PROVIDER.get_or_init(|| {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows::Win32::Foundation::{FreeLibrary, HMODULE};
        use windows::Win32::System::LibraryLoader::{
            GetModuleFileNameW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LoadLibraryExW,
        };
        use windows::core::{PCSTR, PCWSTR};

        let directory = verified_ffx_directory().ok()?;
        let load = |name: &str| -> Option<HMODULE> {
            let path = directory.join(name).canonicalize().ok()?;
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let module = unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()?;
            let mut actual = vec![0u16; 32768];
            let length = unsafe { GetModuleFileNameW(Some(module), &mut actual) } as usize;
            let loaded_path = (length > 0 && length < actual.len())
                .then(|| PathBuf::from(std::ffi::OsString::from_wide(&actual[..length])))
                .and_then(|p| p.canonicalize().ok());
            if loaded_path.as_ref() != Some(&path) {
                unsafe { let _ = FreeLibrary(module); }
                return None;
            }
            Some(module)
        };
        // This is the public upscaler API DLL, not a private runtime core.
        // Loading its verified absolute path first also pins subsequent loader
        // lookup of that basename to our official module. Both module references
        // live for the process because any forwarded context can outlive a call.
        let upscaler = load("amd_fidelityfx_upscaler_dx12.dll")?;
        let Some(loader) = load("amd_fidelityfx_loader_dx12.dll") else {
            unsafe { let _ = FreeLibrary(upscaler); }
            return None;
        };
        unsafe {
            let cc = GetProcAddress(loader, PCSTR(c"ffxCreateContext".as_ptr().cast()));
            let dc = GetProcAddress(loader, PCSTR(c"ffxDestroyContext".as_ptr().cast()));
            let cf = GetProcAddress(loader, PCSTR(c"ffxConfigure".as_ptr().cast()));
            let qr = GetProcAddress(loader, PCSTR(c"ffxQuery".as_ptr().cast()));
            let dp = GetProcAddress(loader, PCSTR(c"ffxDispatch".as_ptr().cast()));
            if let (Some(cc), Some(dc), Some(cf), Some(qr), Some(dp)) = (cc, dc, cf, qr, dp) {
                return Some(DesktopFfxProvider {
                    create_context: std::mem::transmute(cc),
                    destroy_context: std::mem::transmute(dc),
                    configure: std::mem::transmute(cf),
                    query: std::mem::transmute(qr),
                    dispatch: std::mem::transmute(dp),
                });
            }
            let _ = FreeLibrary(loader);
            let _ = FreeLibrary(upscaler);
        }
        None
    }).as_ref()
}

#[repr(C)]
#[derive(Debug, Default)]
pub struct FfxSelfTestReport {
    pub provider_count: u64,
    pub provider_version: u64,
    pub readback_bytes: u64,
    pub shader_model: u32,
    pub wave_ops: u32,
    pub wave_lane_min: u32,
    pub wave_lane_max: u32,
    pub context_created: u32,
    pub dispatches_verified: u32,
    pub stage: u32,
    pub ffx_return_code: u32,
    pub max_absolute_error: f32,
    reserved: u32,
}

const _: [(); 64] = [(); std::mem::size_of::<FfxSelfTestReport>()];

/// Creates and dispatches the pinned desktop FSR 3 upscaler with synthetic
/// resources, then compares completed GPU readback. A missing/failed official
/// provider is an error, never a successful test or an implicit effect fallback.
#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
pub fn self_test_official(device: *mut c_void) -> Result<FfxSelfTestReport, String> {
    if device.is_null() { return Err("FidelityFX test requires a live desktop D3D12 device".into()); }
    verified_ffx_directory()?;
    let provider = desktop_provider().ok_or_else(||
        "Cannot load the verified AMD FidelityFX loader/upscaler and its five public API exports".to_string())?;
    unsafe extern "C" {
        fn gta_ffx_upscale_self_test(device: *mut c_void, functions: *const DesktopFfxProvider,
            report: *mut FfxSelfTestReport) -> i32;
    }
    let mut report = FfxSelfTestReport::default();
    let hr = unsafe { gta_ffx_upscale_self_test(device, provider, &mut report) };
    if hr != 0 {
        return Err(format!("FidelityFX desktop GPU test failed: HRESULT=0x{:08X}, stage={}, ffx={}, providers={}, context={}, verified_frames={}, SM={}.{}, WaveOps={}, lanes={}..{}, max_error={}",
            hr as u32, report.stage, report.ffx_return_code, report.provider_count, report.context_created,
            report.dispatches_verified, report.shader_model >> 4, report.shader_model & 15,
            report.wave_ops != 0, report.wave_lane_min, report.wave_lane_max, report.max_absolute_error));
    }
    if report.context_created != 1 || report.dispatches_verified != 2 || report.readback_bytes != 524_288 {
        return Err(format!("Incomplete FidelityFX desktop GPU validation: {report:?}"));
    }
    Ok(report)
}

/// Validate the caller-owned public chain without modifying any links. A repeated
/// pointer is a cycle. The traversal cap also prevents unbounded walks across a
/// malformed chain; its return code is failure, never a truncated successful call.
unsafe fn validate_desktop_chain(mut header: *const FfxApiHeader) -> Result<(), u32> {
    let mut seen = [std::ptr::null(); 64];
    let mut count = 0usize;
    while !header.is_null() {
        if count == seen.len() || seen[..count].contains(&header) {
            return Err(FFX_API_RETURN_ERROR_PARAMETER);
        }
        let descriptor = unsafe { &*header };
        if descriptor.desc_type & FFX_API_BACKEND_MASK != FFX_API_BACKEND_ID_DX12 {
            return Err(FFX_API_RETURN_ERROR_UNKNOWN_DESCTYPE);
        }
        let effect = descriptor.desc_type & FFX_API_EFFECT_MASK;
        if effect != 0 && effect != FFX_API_EFFECT_ID_UPSCALE {
            // This package intentionally contains only the upscaler runtime.
            // Do not let the generic loader discover an unverified effect DLL.
            return Err(FFX_API_RETURN_NO_PROVIDER);
        }
        seen[count] = header;
        count += 1;
        header = descriptor.next;
    }
    Ok(())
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

        if let Err(code) = unsafe { validate_desktop_chain(desc) } { return code; }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.create_context)(context, desc, mem_cb) };
        }
        let _ = mem_cb;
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
        // An unknown live context is not ours to destroy or null out.
        FFX_API_RETURN_NO_PROVIDER
    }

    pub unsafe extern "system" fn ffx_configure(
        context: *mut *mut c_void,
        desc: *const FfxApiHeader,
    ) -> u32 {
        if desc.is_null() {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        if let Err(code) = unsafe { validate_desktop_chain(desc) } { return code; }
        let desc_type = unsafe { (*desc).desc_type };
        if desc_type != FFX_API_CONFIGURE_DESC_TYPE_GLOBALDEBUG
            && (context.is_null() || unsafe { (*context).is_null() }) {
            return FFX_API_RETURN_ERROR_PARAMETER;
        }
        if desc_type == FFX_API_CONFIGURE_DESC_TYPE_GLOBALDEBUG {
            let debug = unsafe { &*desc.cast::<FfxConfigureDescGlobalDebug>() };
            if debug.effect_id != FFX_API_EFFECT_ID_UPSCALE {
                return FFX_API_RETURN_NO_PROVIDER;
            }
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
        if let Err(code) = unsafe { validate_desktop_chain(desc) } { return code; }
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
        if let Err(code) = unsafe { validate_desktop_chain(desc) } { return code; }
        let desc_type = unsafe { (*desc).desc_type };
        if context.is_null() && desc_type == FFX_API_QUERY_DESC_TYPE_GET_VERSIONS {
            let query = unsafe { &mut *desc.cast::<FfxQueryDescGetVersions>() };
            let effect = (query.create_desc_type & FFX_API_EFFECT_MASK) >> 16;
            if !(1..=6).contains(&effect) || query.create_desc_type & FFX_API_BACKEND_MASK != FFX_API_BACKEND_ID_DX12 {
                if !query.output_count.is_null() { unsafe { *query.output_count = 0; } }
                return FFX_API_RETURN_ERROR_PARAMETER;
            }
            if effect != 1 {
                if !query.output_count.is_null() { unsafe { *query.output_count = 0; } }
                return FFX_API_RETURN_OK;
            }
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        if let Some(provider) = desktop_provider() {
            return unsafe { (provider.query)(context, desc) };
        }

        // Matches official `ffx_api.cpp:121-145`: when context == nullptr and query is GET_VERSIONS,
        // return OK with outputCount = 0 so the engine cleanly sees 0 available FSR providers.
        if context.is_null() && desc_type == FFX_API_QUERY_DESC_TYPE_GET_VERSIONS {
            let q = desc.cast::<FfxQueryDescGetVersions>();
            unsafe {
                if !(*q).output_count.is_null() {
                    *(*q).output_count = 0;
                }
                // Public ffx_api.cpp accepts effect indices 1..=FFX_API_EFFECT_COUNT.
                let effect = ((*q).create_desc_type & FFX_API_EFFECT_MASK) >> 16;
                if !(1..=6).contains(&effect) { return FFX_API_RETURN_ERROR_PARAMETER; }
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
    fn rejects_cycles_and_console_descriptors_without_mutating_links() {
        let mut first = FfxApiHeader { desc_type: FFX_API_EFFECT_ID_UPSCALE, next: std::ptr::null_mut() };
        let first_pointer = &mut first as *mut FfxApiHeader;
        first.next = first_pointer;
        let mut context = std::ptr::null_mut();
        assert_eq!(unsafe { abi::ffx_create_context(&mut context, &mut first, std::ptr::null()) }, FFX_API_RETURN_ERROR_PARAMETER);
        assert_eq!(first.next, first_pointer);
        first.next = std::ptr::null_mut();
        first.desc_type = FFX_API_BACKEND_ID_XBOX | 2;
        assert_eq!(unsafe { abi::ffx_create_context(&mut context, &mut first, std::ptr::null()) }, FFX_API_RETURN_ERROR_UNKNOWN_DESCTYPE);
        assert!(context.is_null());
        // Official AMD SDK 2.3.0 commit 60f4ea81909200d8542eca14dccb2628b763a9a3
        // defines Xbox as 0x01000000; its upscaler API version is 4.1.1. This
        // backend tag is observed at the original ffxCreateContext call site.
        // In SDK 2.4 it collides with Vulkan and must never reach desktop FFX.
        first.desc_type = 0x0100_0002;
        assert_eq!(unsafe { abi::ffx_create_context(&mut context, &mut first, std::ptr::null()) }, FFX_API_RETURN_ERROR_UNKNOWN_DESCTYPE);
        assert!(context.is_null());
        first.desc_type = FFX_API_EFFECT_ID_FRAMEGENERATION;
        assert_eq!(unsafe { abi::ffx_create_context(&mut context, &mut first, std::ptr::null()) }, FFX_API_RETURN_NO_PROVIDER);
        assert!(context.is_null());
    }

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
