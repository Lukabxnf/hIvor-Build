//! Bindings to the official desktop libHttpClient built from the pinned Microsoft sources.
//!
//! HTTP, WebSockets, retries, XAsync, cancellation and XTaskQueue are implemented by
//! that library. Export addresses are forwarded directly, including variadic tracing;
//! no custom callback scheduler or guessed GDK runtime is substituted.
//! The import screen checks independence, not vendor authenticity or Xbox ABI parity.

use std::ffi::c_void;

/// Layout from reference/sdk/libHttpClient/include/XAsync.h. The block must remain
/// alive until completion; callback-free operations may be released after GetStatus.
#[repr(C)]
pub struct XAsyncBlock {
    pub queue: *mut c_void,
    pub context: *mut c_void,
    pub callback: Option<unsafe extern "system" fn(*mut XAsyncBlock)>,
    pub internal: [u8; std::mem::size_of::<usize>() * 4],
}

/// Names observed in the source executable, also present in the public PC SDK.
/// Name coverage alone does not validate the executable's GDK ABI/version.
pub const REQUIRED_HTTP_EXPORTS: &[&str] = &[
    "HCCleanupAsync",
    "HCHttpCallCloseHandle",
    "HCHttpCallCreate",
    "HCHttpCallDuplicateHandle",
    "HCHttpCallGetRequestUrl",
    "HCHttpCallPerformAsync",
    "HCHttpCallRequestGetHeaderAtIndex",
    "HCHttpCallRequestGetNumHeaders",
    "HCHttpCallRequestGetRequestBodyBytes",
    "HCHttpCallRequestGetRetryAllowed",
    "HCHttpCallRequestGetRetryCacheId",
    "HCHttpCallRequestGetRetryDelay",
    "HCHttpCallRequestGetTimeout",
    "HCHttpCallRequestGetTimeoutWindow",
    "HCHttpCallRequestGetUrl",
    "HCHttpCallRequestSetHeader",
    "HCHttpCallRequestSetRequestBodyBytes",
    "HCHttpCallRequestSetRequestBodyString",
    "HCHttpCallRequestSetRetryAllowed",
    "HCHttpCallRequestSetRetryCacheId",
    "HCHttpCallRequestSetRetryDelay",
    "HCHttpCallRequestSetTimeout",
    "HCHttpCallRequestSetTimeoutWindow",
    "HCHttpCallRequestSetUrl",
    "HCHttpCallResponseGetHeader",
    "HCHttpCallResponseGetHeaderAtIndex",
    "HCHttpCallResponseGetNetworkErrorCode",
    "HCHttpCallResponseGetNumHeaders",
    "HCHttpCallResponseGetPlatformNetworkErrorMessage",
    "HCHttpCallResponseGetResponseBodyBytes",
    "HCHttpCallResponseGetResponseBodyBytesSize",
    "HCHttpCallResponseGetResponseString",
    "HCHttpCallResponseGetStatusCode",
    "HCHttpCallSetTracing",
    "HCInitialize",
    "HCSettingsGetTraceLevel",
    "HCTraceImplMessage",
    "HCTraceSetEtwEnabled",
];

pub fn has_public_export(name: &str) -> bool {
    REQUIRED_HTTP_EXPORTS.contains(&name)
}

#[derive(Debug, Clone)]
pub struct HttpClientSelfTest {
    pub version: String,
    pub checked_exports: usize,
    pub request_lifecycle_verified: bool,
    pub async_cleanup_verified: bool,
}

#[cfg(all(windows, target_arch = "x86_64"))]
struct OfficialHttpProvider {
    // Permanently retained: pointers returned by resolve_symbol and the upstream
    // process-wide task queue must never outlive the module containing their code.
    _module: usize,
    exports: std::collections::HashMap<&'static str, usize>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn official_provider() -> Result<&'static OfficialHttpProvider, String> {
    use std::sync::OnceLock;
    static PROVIDER: OnceLock<Result<OfficialHttpProvider, String>> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
        use windows::core::{PCSTR, PCWSTR};
        use std::os::windows::ffi::OsStrExt;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let directory = exe.parent().ok_or("executable directory unavailable")?;
        let path = directory.join("libHttpClient.dll").canonicalize()
            .map_err(|e| format!("official desktop libHttpClient.dll is missing: {e}"))?;
        crate::streaming::verify_dll_independence(&path)?;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let module = unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }
            .map_err(|e| format!("load official libHttpClient.dll: {e}"))?;
        let mut exports = std::collections::HashMap::new();
        let supplemental = ["HCGetLibVersion", "XAsyncGetStatus", "XAsyncCancel", "XTaskQueueCreate",
            "XTaskQueueTerminate", "XTaskQueueCloseHandle"];
        for &name in REQUIRED_HTTP_EXPORTS.iter().chain(supplemental.iter()) {
            let c_name = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
            let Some(symbol) = (unsafe { GetProcAddress(module, PCSTR(c_name.as_ptr().cast())) }) else {
                unsafe { let _ = FreeLibrary(module); }
                return Err(format!("official libHttpClient.dll lacks {name}"));
            };
            exports.insert(name, symbol as *const () as usize);
        }
        Ok(OfficialHttpProvider { _module: module.0 as usize, exports })
    }).as_ref().map_err(Clone::clone)
}

/// Resolve the real upstream implementation only. The PE loader separately decides
/// whether a particular binary's import contract is authorized and version-compatible.
pub mod abi {
    pub fn resolve_symbol(name: &str) -> Option<usize> {
        if !super::has_public_export(name) { return None; }
        #[cfg(all(windows, target_arch = "x86_64"))]
        { super::official_provider().ok()?.exports.get(name).copied() }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        { None }
    }
}

/// Exercise the actual DLL's initialization, request ownership and asynchronous
/// cleanup without contacting a server. No callback is fabricated by this wrapper.
pub fn self_test_official() -> Result<HttpClientSelfTest, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use std::ffi::{CStr, c_char};
        let provider = official_provider()?;
        macro_rules! api {
            ($name:literal, $ty:ty) => {
                unsafe { std::mem::transmute::<usize, $ty>(provider.exports[$name]) }
            };
        }
        let initialize = api!("HCInitialize", unsafe extern "system" fn(*mut c_void) -> i32);
        let cleanup = api!("HCCleanupAsync", unsafe extern "system" fn(*mut XAsyncBlock) -> i32);
        let get_status = api!("XAsyncGetStatus", unsafe extern "system" fn(*mut XAsyncBlock, bool) -> i32);
        let queue_create = api!("XTaskQueueCreate", unsafe extern "system" fn(u32, u32, *mut *mut c_void) -> i32);
        let queue_terminate = api!("XTaskQueueTerminate", unsafe extern "system" fn(*mut c_void, bool, *mut c_void, Option<unsafe extern "system" fn(*mut c_void)>) -> i32);
        let queue_close = api!("XTaskQueueCloseHandle", unsafe extern "system" fn(*mut c_void));
        let call_create = api!("HCHttpCallCreate", unsafe extern "system" fn(*mut *mut c_void) -> i32);
        let call_close = api!("HCHttpCallCloseHandle", unsafe extern "system" fn(*mut c_void) -> i32);
        let set_url = api!("HCHttpCallRequestSetUrl", unsafe extern "system" fn(*mut c_void, *const c_char, *const c_char) -> i32);
        let get_url = api!("HCHttpCallGetRequestUrl", unsafe extern "system" fn(*mut c_void, *mut *const c_char) -> i32);
        let get_version = api!("HCGetLibVersion", unsafe extern "system" fn(*mut *const c_char) -> i32);
        let check = |name: &str, hr: i32| -> Result<(), String> {
            if hr < 0 { Err(format!("{name}: HRESULT 0x{:08X}", hr as u32)) } else { Ok(()) }
        };
        let mut queue = std::ptr::null_mut();
        // ThreadPool=1 for work and completion, per the public XTaskQueue enum.
        check("XTaskQueueCreate", unsafe { queue_create(1, 1, &mut queue) })?;
        if queue.is_null() { return Err("XTaskQueueCreate returned a null handle".into()); }
        let init_hr = unsafe { initialize(std::ptr::null_mut()) };
        if init_hr < 0 {
            unsafe { queue_close(queue); }
            return Err(format!("HCInitialize: HRESULT 0x{:08X}", init_hr as u32));
        }
        let mut call = std::ptr::null_mut();
        let lifecycle: Result<String, String> = (|| {
            check("HCHttpCallCreate", unsafe { call_create(&mut call) })?;
            if call.is_null() { return Err("HCHttpCallCreate returned a null handle".into()); }
            let expected = c"https://localhost.invalid/native-sdk-self-test";
            check("HCHttpCallRequestSetUrl", unsafe { set_url(call, c"GET".as_ptr(), expected.as_ptr()) })?;
            let mut url = std::ptr::null();
            check("HCHttpCallGetRequestUrl", unsafe { get_url(call, &mut url) })?;
            if url.is_null() || unsafe { CStr::from_ptr(url) } != expected {
                return Err("official HTTP request URL round-trip mismatch".into());
            }
            let mut version = std::ptr::null();
            check("HCGetLibVersion", unsafe { get_version(&mut version) })?;
            if version.is_null() { return Err("HCGetLibVersion returned null".into()); }
            Ok(unsafe { CStr::from_ptr(version) }.to_string_lossy().into_owned())
        })();
        let close_result = if !call.is_null() { check("HCHttpCallCloseHandle", unsafe { call_close(call) }) } else { Ok(()) };
        let mut block = XAsyncBlock { queue, context: std::ptr::null_mut(), callback: None, internal: [0; std::mem::size_of::<usize>() * 4] };
        let cleanup_result = check("HCCleanupAsync", unsafe { cleanup(&mut block) })
            .and_then(|_| check("XAsyncGetStatus(cleanup)", unsafe { get_status(&mut block, true) }));
        // The upstream docs require queue termination after cleanup, to also join
        // callbacks which may still be unwinding when async status changes.
        let termination = check("XTaskQueueTerminate", unsafe { queue_terminate(queue, true, std::ptr::null_mut(), None) });
        unsafe { queue_close(queue); }
        let version = lifecycle?;
        close_result?;
        cleanup_result?;
        termination?;
        Ok(HttpClientSelfTest { version, checked_exports: REQUIRED_HTTP_EXPORTS.len(), request_lifecycle_verified: true, async_cleanup_verified: true })
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    { Err("official libHttpClient test requires Windows x64".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn xasync_layout_matches_public_x64_header() {
        assert_eq!(std::mem::size_of::<XAsyncBlock>(), 7 * std::mem::size_of::<usize>());
        assert_eq!(std::mem::offset_of!(XAsyncBlock, internal), 3 * std::mem::size_of::<usize>());
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    #[test]
    fn missing_backend_does_not_return_synthetic_exports() {
        assert!(abi::resolve_symbol("HCHttpCallPerformAsync").is_none());
        assert!(self_test_official().is_err());
    }
}
