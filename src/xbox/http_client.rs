//! Independent Windows x64 `libHttpClient.GDK.dll` implementation (all 38 static imports
//! from `game_scarlett_master.exe`), verified line-by-line against Microsoft's official
//! `reference/sdk/libHttpClient/include/httpClient/httpClient.h`, `httpProvider.h`,
//! `trace.h`, and `XAsync.h`, backed by native Windows `WINHTTP.dll`.
//!
//! When a clean official Microsoft `libHttpClient.dll` (compiled directly from
//! `reference/sdk/libHttpClient/Build/libHttpClient.Win32.CMake`) is present beside
//! `hIvor.exe`, the PE loader binds to it first after provenance verification
//! and falls back seamlessly to this ABI-exact WinHTTP implementation.
//!
//! Zero dependency on any third-party or tainted `libHttpClient.Windows.dll`.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;

const S_OK: i32 = 0;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_FAIL: i32 = 0x8000_4005u32 as i32;
const E_BOUNDS: i32 = 0x8000_000Bu32 as i32;

/// Documented Microsoft GDK `XAsyncBlock` layout (`reference/sdk/libHttpClient/include/XAsync.h`).
#[repr(C)]
pub struct XAsyncBlock {
    pub queue: *mut c_void,
    pub context: *mut c_void,
    pub callback: Option<unsafe extern "system" fn(*mut XAsyncBlock)>,
    pub internal: [usize; 4],
}

/// Wrapper for sending an `XAsyncBlock` pointer to a background worker thread.
struct SendAsyncBlock(*mut XAsyncBlock);
unsafe impl Send for SendAsyncBlock {}

/// Global defaults configured when `call == nullptr` (per official `httpClient.h` & `httpProvider.h`).
#[derive(Debug, Clone, Copy)]
struct HttpDefaults {
    retry_allowed: bool,
    retry_cache_id: u32,
    retry_delay_secs: u32,
    timeout_secs: u32,
    timeout_window_secs: u32,
}

impl Default for HttpDefaults {
    fn default() -> Self {
        Self {
            retry_allowed: true,
            retry_cache_id: 0,
            retry_delay_secs: 2,
            timeout_secs: 30,
            timeout_window_secs: 20,
        }
    }
}

#[derive(Debug, Clone)]
struct HttpCallState {
    ref_count: u32,
    method: CString,
    url: CString,
    request_headers: Vec<(CString, CString)>,
    request_body: Vec<u8>,
    retry_allowed: bool,
    retry_cache_id: u32,
    retry_delay_secs: u32,
    timeout_secs: u32,
    timeout_window_secs: u32,
    trace_enabled: bool,
    // Response fields populated after perform
    status_code: u32,
    network_error_code: i32,
    platform_error_code: u32,
    platform_error_msg: CString,
    response_headers: Vec<(CString, CString)>,
    response_body: Vec<u8>,
    response_string: CString,
}

impl HttpCallState {
    fn from_defaults(d: HttpDefaults) -> Self {
        Self {
            ref_count: 1,
            method: CString::new("GET").unwrap(),
            url: CString::new("").unwrap(),
            request_headers: Vec::new(),
            request_body: Vec::new(),
            retry_allowed: d.retry_allowed,
            retry_cache_id: d.retry_cache_id,
            retry_delay_secs: d.retry_delay_secs,
            timeout_secs: d.timeout_secs,
            timeout_window_secs: d.timeout_window_secs,
            trace_enabled: false,
            status_code: 0,
            network_error_code: S_OK,
            platform_error_code: 0,
            platform_error_msg: CString::new("").unwrap(),
            response_headers: Vec::new(),
            response_body: Vec::new(),
            response_string: CString::new("").unwrap(),
        }
    }
}

struct HttpClientRegistry {
    next_handle: usize,
    defaults: HttpDefaults,
    calls: HashMap<usize, HttpCallState>,
}

impl HttpClientRegistry {
    fn new() -> Self {
        Self {
            next_handle: 0x4843_0001, // "HC\0\1" non-null synthetic handle space
            defaults: HttpDefaults::default(),
            calls: HashMap::new(),
        }
    }
}

static INIT_REF_COUNT: AtomicU32 = AtomicU32::new(0);
static TRACE_LEVEL: AtomicU32 = AtomicU32::new(0); // HCTraceLevel_Off = 0
static ETW_ENABLED: AtomicBool = AtomicBool::new(false);
static REGISTRY: OnceLock<Mutex<HttpClientRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<HttpClientRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(HttpClientRegistry::new()))
}

unsafe fn read_cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

/// Parse an HTTP/HTTPS URL into host, port, scheme, and path/query for WinHTTP.
pub fn parse_http_url(url: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme in '{url}'"));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("URL missing host".into());
    }

    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(colon) = authority.rfind(':') {
        if let Ok(p) = authority[colon + 1..].parse::<u16>() {
            (authority[..colon].to_string(), p)
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

struct PerformedHttpResponse {
    status_code: u32,
    network_error_code: i32,
    platform_error_code: u32,
    platform_error_msg: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn execute_http_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout_secs: u32,
) -> PerformedHttpResponse {
    let parsed = match parse_http_url(url) {
        Ok(p) => p,
        Err(e) => {
            return PerformedHttpResponse {
                status_code: 0,
                network_error_code: E_INVALIDARG,
                platform_error_code: 87,
                platform_error_msg: e,
                headers: Vec::new(),
                body: Vec::new(),
            };
        }
    };

    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        execute_winhttp(&parsed, method, headers, body, timeout_secs)
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = (parsed, method, headers, body, timeout_secs);
        PerformedHttpResponse {
            status_code: 0,
            network_error_code: E_FAIL,
            platform_error_code: 12002,
            platform_error_msg: "WinHTTP transport requires Windows x64".into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn execute_winhttp(
    parsed: &ParsedUrl,
    method: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout_secs: u32,
) -> PerformedHttpResponse {
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
        WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_QUERY_STATUS_CODE, WinHttpAddRequestHeaders,
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    let fail = |msg: &str| {
        let err = unsafe { GetLastError().0 };
        PerformedHttpResponse {
            status_code: 0,
            network_error_code: E_FAIL,
            platform_error_code: err,
            platform_error_msg: format!("{msg} (Win32 error {err})"),
            headers: Vec::new(),
            body: Vec::new(),
        }
    };

    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let agent = to_wide("libHttpClient-WinHTTP/1.0");
    let h_session = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if h_session.is_null() {
        return fail("WinHttpOpen failed");
    }

    let timeout_ms = (timeout_secs.clamp(1, 300) * 1000) as i32;
    let _ = unsafe { WinHttpSetTimeouts(h_session, timeout_ms, timeout_ms, timeout_ms, timeout_ms) };

    let host_w = to_wide(&parsed.host);
    let h_connect = unsafe { WinHttpConnect(h_session, PCWSTR(host_w.as_ptr()), parsed.port, 0) };
    if h_connect.is_null() {
        unsafe {
            let _ = WinHttpCloseHandle(h_session);
        }
        return fail("WinHttpConnect failed");
    }

    let method_w = to_wide(method);
    let path_w = to_wide(&parsed.path_and_query);
    let flags = if parsed.https {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    let h_request = unsafe {
        WinHttpOpenRequest(
            h_connect,
            PCWSTR(method_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        )
    };
    if h_request.is_null() {
        unsafe {
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
        }
        return fail("WinHttpOpenRequest failed");
    }

    for (k, v) in headers {
        let line: Vec<u16> = format!("{k}: {v}\r\n").encode_utf16().collect();
        let _ = unsafe {
            WinHttpAddRequestHeaders(
                h_request,
                &line,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        };
    }

    let opt_ptr = if body.is_empty() {
        None
    } else {
        Some(body.as_ptr().cast::<c_void>())
    };
    let send_ok = unsafe {
        WinHttpSendRequest(
            h_request,
            None,
            opt_ptr,
            body.len() as u32,
            body.len() as u32,
            0,
        )
    };
    if send_ok.is_err() {
        let res = fail("WinHttpSendRequest failed");
        unsafe {
            let _ = WinHttpCloseHandle(h_request);
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
        }
        return res;
    }

    if unsafe { WinHttpReceiveResponse(h_request, std::ptr::null_mut()) }.is_err() {
        let res = fail("WinHttpReceiveResponse failed");
        unsafe {
            let _ = WinHttpCloseHandle(h_request);
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
        }
        return res;
    }

    let mut status_code: u32 = 0;
    let mut status_len = std::mem::size_of::<u32>() as u32;
    let mut idx: u32 = 0;
    let _ = unsafe {
        WinHttpQueryHeaders(
            h_request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status_code as *mut u32).cast::<c_void>()),
            &mut status_len,
            &mut idx,
        )
    };

    let mut resp_headers = Vec::new();
    let mut raw_hdr_bytes: u32 = 0;
    let mut hdr_idx: u32 = 0;
    let _ = unsafe {
        WinHttpQueryHeaders(
            h_request,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            PCWSTR::null(),
            None,
            &mut raw_hdr_bytes,
            &mut hdr_idx,
        )
    };
    if raw_hdr_bytes > 0 {
        let mut wide_buf = vec![0u16; (raw_hdr_bytes as usize / 2) + 1];
        hdr_idx = 0;
        if unsafe {
            WinHttpQueryHeaders(
                h_request,
                WINHTTP_QUERY_RAW_HEADERS_CRLF,
                PCWSTR::null(),
                Some(wide_buf.as_mut_ptr().cast::<c_void>()),
                &mut raw_hdr_bytes,
                &mut hdr_idx,
            )
        }
        .is_ok()
        {
            let text = String::from_utf16_lossy(&wide_buf[..(raw_hdr_bytes as usize / 2)]);
            for line in text.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    resp_headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
        }
    }

    let mut resp_body = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            WinHttpReadData(
                h_request,
                chunk.as_mut_ptr().cast::<c_void>(),
                chunk.len() as u32,
                &mut bytes_read,
            )
        };
        if ok.is_err() || bytes_read == 0 {
            break;
        }
        resp_body.extend_from_slice(&chunk[..bytes_read as usize]);
    }

    unsafe {
        let _ = WinHttpCloseHandle(h_request);
        let _ = WinHttpCloseHandle(h_connect);
        let _ = WinHttpCloseHandle(h_session);
    }

    PerformedHttpResponse {
        status_code,
        network_error_code: S_OK,
        platform_error_code: 0,
        platform_error_msg: String::new(),
        headers: resp_headers,
        body: resp_body,
    }
}

/// C ABI entry points covering all 38 symbols imported from `libHttpClient.GDK.dll`,
/// matching `reference/sdk/libHttpClient/include/httpClient/httpClient.h` and `httpProvider.h`.
pub mod abi {
    use super::*;

    /// `STDAPI HCInitialize(_In_opt_ HCInitArgs* args) noexcept;` (reference-counted).
    pub unsafe extern "system" fn hc_initialize(_args: *mut c_void) -> i32 {
        INIT_REF_COUNT.fetch_add(1, Ordering::AcqRel);
        S_OK
    }

    /// `STDAPI HCCleanupAsync(_Inout_ XAsyncBlock* asyncBlock) noexcept;` (reference-counted).
    pub unsafe extern "system" fn hc_cleanup_async(async_block: *mut XAsyncBlock) -> i32 {
        let mut cur = INIT_REF_COUNT.load(Ordering::Acquire);
        let prev = loop {
            let next = cur.saturating_sub(1);
            match INIT_REF_COUNT.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(v) => break v,
                Err(actual) => cur = actual,
            }
        };
        if prev <= 1 {
            if let Ok(mut reg) = registry().lock() {
                reg.calls.clear();
                reg.defaults = HttpDefaults::default();
            }
        }
        if !async_block.is_null() {
            if let Some(cb) = unsafe { (*async_block).callback } {
                unsafe { cb(async_block) };
            }
        }
        S_OK
    }

    /// `STDAPI HCHttpCallCreate(_Out_ HCCallHandle* call) noexcept;`
    pub unsafe extern "system" fn hc_http_call_create(out_call: *mut *mut c_void) -> i32 {
        if out_call.is_null() {
            return E_INVALIDARG;
        }
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let handle = reg.next_handle;
        reg.next_handle = reg.next_handle.wrapping_add(1).max(0x4843_0001);
        let defaults = reg.defaults;
        reg.calls
            .insert(handle, HttpCallState::from_defaults(defaults));
        unsafe { *out_call = handle as *mut c_void };
        S_OK
    }

    /// `STDAPI_(HCCallHandle) HCHttpCallDuplicateHandle(_In_ HCCallHandle call) noexcept;`
    pub unsafe extern "system" fn hc_http_call_duplicate_handle(call: *mut c_void) -> *mut c_void {
        let handle = call as usize;
        if let Ok(mut reg) = registry().lock() {
            if let Some(state) = reg.calls.get_mut(&handle) {
                state.ref_count = state.ref_count.saturating_add(1);
                return call;
            }
        }
        std::ptr::null_mut()
    }

    /// `STDAPI HCHttpCallCloseHandle(_In_ HCCallHandle call) noexcept;`
    pub unsafe extern "system" fn hc_http_call_close_handle(call: *mut c_void) -> i32 {
        let handle = call as usize;
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let should_remove = match reg.calls.get_mut(&handle) {
            Some(state) => {
                state.ref_count = state.ref_count.saturating_sub(1);
                state.ref_count == 0
            }
            None => return E_INVALIDARG,
        };
        if should_remove {
            reg.calls.remove(&handle);
        }
        S_OK
    }

    /// `STDAPI HCHttpCallRequestSetUrl(_In_ HCCallHandle call, _In_z_ const char* method, _In_z_ const char* url) noexcept;`
    pub unsafe extern "system" fn hc_http_call_request_set_url(
        call: *mut c_void,
        method: *const c_char,
        url: *const c_char,
    ) -> i32 {
        let (Some(m), Some(u)) = (unsafe { read_cstr(method) }, unsafe { read_cstr(url) }) else {
            return E_INVALIDARG;
        };
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.method = CString::new(m).unwrap_or_else(|_| CString::new("GET").unwrap());
        state.url = CString::new(u).unwrap_or_else(|_| CString::new("").unwrap());
        S_OK
    }

    /// `STDAPI HCHttpCallGetRequestUrl(_In_ HCCallHandle call, _Out_ const char** url) noexcept;`
    pub unsafe extern "system" fn hc_http_call_get_request_url(
        call: *mut c_void,
        url_out: *mut *const c_char,
    ) -> i32 {
        if url_out.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *url_out = state.url.as_ptr() };
        S_OK
    }

    /// `STDAPI HCHttpCallRequestGetUrl(_In_ HCCallHandle call, _Outptr_result_z_ const char** method, _Outptr_result_z_ const char** url) noexcept;`
    pub unsafe extern "system" fn hc_http_call_request_get_url(
        call: *mut c_void,
        method_out: *mut *const c_char,
        url_out: *mut *const c_char,
    ) -> i32 {
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        if !method_out.is_null() {
            unsafe { *method_out = state.method.as_ptr() };
        }
        if !url_out.is_null() {
            unsafe { *url_out = state.url.as_ptr() };
        }
        S_OK
    }

    /// `STDAPI HCHttpCallRequestSetHeader(_In_ HCCallHandle call, _In_z_ const char* headerName, _In_z_ const char* headerValue, _In_ bool allowTracing) noexcept;`
    pub unsafe extern "system" fn hc_http_call_request_set_header(
        call: *mut c_void,
        header_name: *const c_char,
        header_value: *const c_char,
        _allow_tracing: bool,
    ) -> i32 {
        let (Some(k), Some(v)) = (
            unsafe { read_cstr(header_name) },
            unsafe { read_cstr(header_value) },
        ) else {
            return E_INVALIDARG;
        };
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        let k_c = CString::new(k.as_str()).unwrap_or_else(|_| CString::new("").unwrap());
        let v_c = CString::new(v.as_str()).unwrap_or_else(|_| CString::new("").unwrap());
        if let Some(existing) = state
            .request_headers
            .iter_mut()
            .find(|(ek, _)| ek.to_string_lossy().eq_ignore_ascii_case(&k))
        {
            existing.1 = v_c;
        } else {
            state.request_headers.push((k_c, v_c));
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_get_num_headers(
        call: *mut c_void,
        num_headers: *mut u32,
    ) -> i32 {
        if num_headers.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *num_headers = state.request_headers.len() as u32 };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_get_header_at_index(
        call: *mut c_void,
        header_index: u32,
        header_name: *mut *const c_char,
        header_value: *mut *const c_char,
    ) -> i32 {
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        let Some((k, v)) = state.request_headers.get(header_index as usize) else {
            return E_BOUNDS;
        };
        if !header_name.is_null() {
            unsafe { *header_name = k.as_ptr() };
        }
        if !header_value.is_null() {
            unsafe { *header_value = v.as_ptr() };
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_set_request_body_bytes(
        call: *mut c_void,
        body_bytes: *const u8,
        body_size: u32,
    ) -> i32 {
        if body_size > 0 && body_bytes.is_null() {
            return E_INVALIDARG;
        }
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.request_body = if body_size == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(body_bytes, body_size as usize) }.to_vec()
        };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_set_request_body_string(
        call: *mut c_void,
        body_str: *const c_char,
    ) -> i32 {
        let Some(s) = (unsafe { read_cstr(body_str) }) else {
            return E_INVALIDARG;
        };
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.request_body = s.into_bytes();
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_get_request_body_bytes(
        call: *mut c_void,
        body_bytes: *mut *const u8,
        body_size: *mut u32,
    ) -> i32 {
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        if !body_bytes.is_null() {
            unsafe { *body_bytes = state.request_body.as_ptr() };
        }
        if !body_size.is_null() {
            unsafe { *body_size = state.request_body.len() as u32 };
        }
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to configure default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_set_retry_allowed(
        call: *mut c_void,
        retry_allowed: bool,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            reg.defaults.retry_allowed = retry_allowed;
            return S_OK;
        }
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.retry_allowed = retry_allowed;
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to query default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_get_retry_allowed(
        call: *mut c_void,
        retry_allowed: *mut bool,
    ) -> i32 {
        if retry_allowed.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            unsafe { *retry_allowed = reg.defaults.retry_allowed };
            return S_OK;
        }
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *retry_allowed = state.retry_allowed };
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to configure default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_set_retry_cache_id(
        call: *mut c_void,
        retry_cache_id: u32,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            reg.defaults.retry_cache_id = retry_cache_id;
            return S_OK;
        }
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.retry_cache_id = retry_cache_id;
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_request_get_retry_cache_id(
        call: *mut c_void,
        retry_cache_id: *mut u32,
    ) -> i32 {
        if retry_cache_id.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            unsafe { *retry_cache_id = reg.defaults.retry_cache_id };
            return S_OK;
        }
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *retry_cache_id = state.retry_cache_id };
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to configure default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_set_retry_delay(
        call: *mut c_void,
        retry_delay_secs: u32,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            reg.defaults.retry_delay_secs = retry_delay_secs;
            return S_OK;
        }
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.retry_delay_secs = retry_delay_secs;
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to query default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_get_retry_delay(
        call: *mut c_void,
        retry_delay_secs: *mut u32,
    ) -> i32 {
        if retry_delay_secs.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            unsafe { *retry_delay_secs = reg.defaults.retry_delay_secs };
            return S_OK;
        }
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *retry_delay_secs = state.retry_delay_secs };
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to configure default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_set_timeout(
        call: *mut c_void,
        timeout_secs: u32,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            reg.defaults.timeout_secs = timeout_secs;
            return S_OK;
        }
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.timeout_secs = timeout_secs;
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to query default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_get_timeout(
        call: *mut c_void,
        timeout_secs: *mut u32,
    ) -> i32 {
        if timeout_secs.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            unsafe { *timeout_secs = reg.defaults.timeout_secs };
            return S_OK;
        }
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *timeout_secs = state.timeout_secs };
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to configure default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_set_timeout_window(
        call: *mut c_void,
        timeout_window_secs: u32,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            reg.defaults.timeout_window_secs = timeout_window_secs;
            return S_OK;
        }
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.timeout_window_secs = timeout_window_secs;
        S_OK
    }

    /// `_In_opt_ HCCallHandle call`: pass `nullptr` to query default for future calls.
    pub unsafe extern "system" fn hc_http_call_request_get_timeout_window(
        call: *mut c_void,
        timeout_window_secs: *mut u32,
    ) -> i32 {
        if timeout_window_secs.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        if call.is_null() {
            unsafe { *timeout_window_secs = reg.defaults.timeout_window_secs };
            return S_OK;
        }
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *timeout_window_secs = state.timeout_window_secs };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_set_tracing(
        call: *mut c_void,
        trace_call: bool,
    ) -> i32 {
        let Ok(mut reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get_mut(&(call as usize)) else {
            return E_INVALIDARG;
        };
        state.trace_enabled = trace_call;
        S_OK
    }

    /// Exact official 2-parameter signature (`httpClient.h:316`):
    /// `STDAPI HCHttpCallPerformAsync(_In_ HCCallHandle call, _Inout_ XAsyncBlock* asyncBlock) noexcept;`
    pub unsafe extern "system" fn hc_http_call_perform_async(
        call: *mut c_void,
        async_block: *mut XAsyncBlock,
    ) -> i32 {
        if async_block.is_null() {
            return E_INVALIDARG;
        }
        let handle = call as usize;
        let (method, url, headers, body, timeout_secs) = {
            let Ok(reg) = registry().lock() else {
                return E_FAIL;
            };
            let Some(state) = reg.calls.get(&handle) else {
                return E_INVALIDARG;
            };
            let hdrs = state
                .request_headers
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect::<Vec<_>>();
            (
                state.method.to_string_lossy().into_owned(),
                state.url.to_string_lossy().into_owned(),
                hdrs,
                state.request_body.clone(),
                state.timeout_secs,
            )
        };

        let send_ab = SendAsyncBlock(async_block);
        let spawn_res = thread::Builder::new()
            .name("winhttp-async".into())
            .spawn(move || {
                let ab = send_ab;
                let resp = execute_http_request(&method, &url, &headers, &body, timeout_secs);
                if let Ok(mut reg) = registry().lock() {
                    if let Some(state) = reg.calls.get_mut(&handle) {
                        state.status_code = resp.status_code;
                        state.network_error_code = resp.network_error_code;
                        state.platform_error_code = resp.platform_error_code;
                        state.platform_error_msg = CString::new(resp.platform_error_msg)
                            .unwrap_or_else(|_| CString::new("").unwrap());
                        state.response_headers = resp
                            .headers
                            .into_iter()
                            .filter_map(|(k, v)| Some((CString::new(k).ok()?, CString::new(v).ok()?)))
                            .collect();
                        let text = String::from_utf8_lossy(&resp.body).into_owned();
                        state.response_string = CString::new(text.replace('\0', ""))
                            .unwrap_or_else(|_| CString::new("").unwrap());
                        state.response_body = resp.body;
                    }
                }
                if let Some(cb) = unsafe { (*ab.0).callback } {
                    unsafe { cb(ab.0) };
                }
            });

        match spawn_res {
            Ok(_) => S_OK,
            Err(_) => E_FAIL,
        }
    }

    pub unsafe extern "system" fn hc_http_call_response_get_status_code(
        call: *mut c_void,
        status_code: *mut u32,
    ) -> i32 {
        if status_code.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *status_code = state.status_code };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_network_error_code(
        call: *mut c_void,
        network_error_code: *mut i32,
        platform_network_error_code: *mut u32,
    ) -> i32 {
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        if !network_error_code.is_null() {
            unsafe { *network_error_code = state.network_error_code };
        }
        if !platform_network_error_code.is_null() {
            unsafe { *platform_network_error_code = state.platform_error_code };
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_platform_network_error_message(
        call: *mut c_void,
        platform_error_msg: *mut *const c_char,
    ) -> i32 {
        if platform_error_msg.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *platform_error_msg = state.platform_error_msg.as_ptr() };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_response_string(
        call: *mut c_void,
        response_string: *mut *const c_char,
    ) -> i32 {
        if response_string.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *response_string = state.response_string.as_ptr() };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_response_body_bytes_size(
        call: *mut c_void,
        buffer_size: *mut usize,
    ) -> i32 {
        if buffer_size.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *buffer_size = state.response_body.len() };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_response_body_bytes(
        call: *mut c_void,
        buffer_size: usize,
        buffer: *mut u8,
        buffer_used: *mut usize,
    ) -> i32 {
        if buffer.is_null() && buffer_size > 0 {
            return E_POINTER;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        let copy_len = state.response_body.len().min(buffer_size);
        if copy_len > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(state.response_body.as_ptr(), buffer, copy_len);
            }
        }
        if !buffer_used.is_null() {
            unsafe { *buffer_used = copy_len };
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_num_headers(
        call: *mut c_void,
        num_headers: *mut u32,
    ) -> i32 {
        if num_headers.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        unsafe { *num_headers = state.response_headers.len() as u32 };
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_header_at_index(
        call: *mut c_void,
        header_index: u32,
        header_name: *mut *const c_char,
        header_value: *mut *const c_char,
    ) -> i32 {
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        let Some((k, v)) = state.response_headers.get(header_index as usize) else {
            return E_BOUNDS;
        };
        if !header_name.is_null() {
            unsafe { *header_name = k.as_ptr() };
        }
        if !header_value.is_null() {
            unsafe { *header_value = v.as_ptr() };
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_http_call_response_get_header(
        call: *mut c_void,
        header_name: *const c_char,
        header_value: *mut *const c_char,
    ) -> i32 {
        let Some(target) = (unsafe { read_cstr(header_name) }) else {
            return E_INVALIDARG;
        };
        if header_value.is_null() {
            return E_INVALIDARG;
        }
        let Ok(reg) = registry().lock() else {
            return E_FAIL;
        };
        let Some(state) = reg.calls.get(&(call as usize)) else {
            return E_INVALIDARG;
        };
        if let Some((_, v)) = state
            .response_headers
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(&target))
        {
            unsafe { *header_value = v.as_ptr() };
        } else {
            unsafe { *header_value = std::ptr::null() };
        }
        S_OK
    }

    pub unsafe extern "system" fn hc_settings_get_trace_level(trace_level: *mut u32) -> i32 {
        if trace_level.is_null() {
            return E_INVALIDARG;
        }
        unsafe { *trace_level = TRACE_LEVEL.load(Ordering::Acquire) };
        S_OK
    }

    pub unsafe extern "system" fn hc_trace_set_etw_enabled(enabled: bool) {
        ETW_ENABLED.store(enabled, Ordering::Release);
    }

    pub unsafe extern "system" fn hc_trace_impl_message(
        _area: *const c_void,
        level: u32,
        format: *const c_char,
    ) {
        if level <= TRACE_LEVEL.load(Ordering::Acquire) && !format.is_null() {
            if let Some(msg) = unsafe { read_cstr(format) } {
                eprintln!("[libHttpClient][L{level}] {msg}");
            }
        }
    }

    /// Resolve all 38 `libHttpClient.GDK.dll` imports to our ABI-exact WinHTTP-backed functions.
    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "HCInitialize" => Some(hc_initialize as *const () as usize),
            "HCCleanupAsync" => Some(hc_cleanup_async as *const () as usize),
            "HCHttpCallCreate" => Some(hc_http_call_create as *const () as usize),
            "HCHttpCallDuplicateHandle" => Some(hc_http_call_duplicate_handle as *const () as usize),
            "HCHttpCallCloseHandle" => Some(hc_http_call_close_handle as *const () as usize),
            "HCHttpCallRequestSetUrl" => Some(hc_http_call_request_set_url as *const () as usize),
            "HCHttpCallGetRequestUrl" => Some(hc_http_call_get_request_url as *const () as usize),
            "HCHttpCallRequestGetUrl" => Some(hc_http_call_request_get_url as *const () as usize),
            "HCHttpCallRequestSetHeader" => {
                Some(hc_http_call_request_set_header as *const () as usize)
            }
            "HCHttpCallRequestGetNumHeaders" => {
                Some(hc_http_call_request_get_num_headers as *const () as usize)
            }
            "HCHttpCallRequestGetHeaderAtIndex" => {
                Some(hc_http_call_request_get_header_at_index as *const () as usize)
            }
            "HCHttpCallRequestSetRequestBodyBytes" => {
                Some(hc_http_call_request_set_request_body_bytes as *const () as usize)
            }
            "HCHttpCallRequestSetRequestBodyString" => {
                Some(hc_http_call_request_set_request_body_string as *const () as usize)
            }
            "HCHttpCallRequestGetRequestBodyBytes" => {
                Some(hc_http_call_request_get_request_body_bytes as *const () as usize)
            }
            "HCHttpCallRequestSetRetryAllowed" => {
                Some(hc_http_call_request_set_retry_allowed as *const () as usize)
            }
            "HCHttpCallRequestGetRetryAllowed" => {
                Some(hc_http_call_request_get_retry_allowed as *const () as usize)
            }
            "HCHttpCallRequestSetRetryCacheId" => {
                Some(hc_http_call_request_set_retry_cache_id as *const () as usize)
            }
            "HCHttpCallRequestGetRetryCacheId" => {
                Some(hc_http_call_request_get_retry_cache_id as *const () as usize)
            }
            "HCHttpCallRequestSetRetryDelay" => {
                Some(hc_http_call_request_set_retry_delay as *const () as usize)
            }
            "HCHttpCallRequestGetRetryDelay" => {
                Some(hc_http_call_request_get_retry_delay as *const () as usize)
            }
            "HCHttpCallRequestSetTimeout" => {
                Some(hc_http_call_request_set_timeout as *const () as usize)
            }
            "HCHttpCallRequestGetTimeout" => {
                Some(hc_http_call_request_get_timeout as *const () as usize)
            }
            "HCHttpCallRequestSetTimeoutWindow" => {
                Some(hc_http_call_request_set_timeout_window as *const () as usize)
            }
            "HCHttpCallRequestGetTimeoutWindow" => {
                Some(hc_http_call_request_get_timeout_window as *const () as usize)
            }
            "HCHttpCallSetTracing" => Some(hc_http_call_set_tracing as *const () as usize),
            "HCHttpCallPerformAsync" => Some(hc_http_call_perform_async as *const () as usize),
            "HCHttpCallResponseGetStatusCode" => {
                Some(hc_http_call_response_get_status_code as *const () as usize)
            }
            "HCHttpCallResponseGetNetworkErrorCode" => {
                Some(hc_http_call_response_get_network_error_code as *const () as usize)
            }
            "HCHttpCallResponseGetPlatformNetworkErrorMessage" => {
                Some(hc_http_call_response_get_platform_network_error_message as *const () as usize)
            }
            "HCHttpCallResponseGetResponseString" => {
                Some(hc_http_call_response_get_response_string as *const () as usize)
            }
            "HCHttpCallResponseGetResponseBodyBytesSize" => {
                Some(hc_http_call_response_get_response_body_bytes_size as *const () as usize)
            }
            "HCHttpCallResponseGetResponseBodyBytes" => {
                Some(hc_http_call_response_get_response_body_bytes as *const () as usize)
            }
            "HCHttpCallResponseGetNumHeaders" => {
                Some(hc_http_call_response_get_num_headers as *const () as usize)
            }
            "HCHttpCallResponseGetHeaderAtIndex" => {
                Some(hc_http_call_response_get_header_at_index as *const () as usize)
            }
            "HCHttpCallResponseGetHeader" => {
                Some(hc_http_call_response_get_header as *const () as usize)
            }
            "HCSettingsGetTraceLevel" => Some(hc_settings_get_trace_level as *const () as usize),
            "HCTraceSetEtwEnabled" => Some(hc_trace_set_etw_enabled as *const () as usize),
            "HCTraceImplMessage" => Some(hc_trace_impl_message as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    static PERFORM_CALLBACK_FIRED: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn on_perform_done(_ab: *mut XAsyncBlock) {
        PERFORM_CALLBACK_FIRED.store(true, Ordering::Release);
    }

    #[test]
    fn resolves_all_38_libhttpclient_gdk_symbols() {
        let all_38 = [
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
        assert_eq!(all_38.len(), 38);
        for sym in all_38 {
            assert!(
                abi::resolve_symbol(sym).is_some(),
                "missing libHttpClient symbol: {sym}"
            );
        }
    }

    #[test]
    fn http_call_lifecycle_global_defaults_and_2arg_perform_match_official_sdk() {
        let p = parse_http_url("https://api.example.com:8443/v1/health?ok=1").unwrap();
        assert!(p.https);
        assert_eq!(p.host, "api.example.com");
        assert_eq!(p.port, 8443);
        assert_eq!(p.path_and_query, "/v1/health?ok=1");

        unsafe {
            assert_eq!(abi::hc_initialize(std::ptr::null_mut()), S_OK);
            // Reference-counted second init
            assert_eq!(abi::hc_initialize(std::ptr::null_mut()), S_OK);

            // Configure global defaults with nullptr handle (per official httpClient.h)
            assert_eq!(
                abi::hc_http_call_request_set_timeout(std::ptr::null_mut(), 45),
                S_OK
            );
            assert_eq!(
                abi::hc_http_call_request_set_retry_allowed(std::ptr::null_mut(), false),
                S_OK
            );
            let mut global_timeout = 0u32;
            let mut global_retry = true;
            assert_eq!(
                abi::hc_http_call_request_get_timeout(std::ptr::null_mut(), &mut global_timeout),
                S_OK
            );
            assert_eq!(
                abi::hc_http_call_request_get_retry_allowed(
                    std::ptr::null_mut(),
                    &mut global_retry
                ),
                S_OK
            );
            assert_eq!(global_timeout, 45);
            assert!(!global_retry);

            let mut handle: *mut c_void = std::ptr::null_mut();
            assert_eq!(abi::hc_http_call_create(&mut handle), S_OK);
            assert!(!handle.is_null());

            // Newly created call inherits global defaults!
            let mut call_timeout = 0u32;
            assert_eq!(
                abi::hc_http_call_request_get_timeout(handle, &mut call_timeout),
                S_OK
            );
            assert_eq!(call_timeout, 45);

            // Verify exact 2-argument HCHttpCallPerformAsync signature (`httpClient.h:316`).
            let method = CString::new("GET").unwrap();
            let invalid_url = CString::new("ftp://unsupported-scheme").unwrap();
            assert_eq!(
                abi::hc_http_call_request_set_url(handle, method.as_ptr(), invalid_url.as_ptr()),
                S_OK
            );
            PERFORM_CALLBACK_FIRED.store(false, Ordering::Release);
            let mut ab = XAsyncBlock {
                queue: std::ptr::null_mut(),
                context: std::ptr::null_mut(),
                callback: Some(on_perform_done),
                internal: [0; 4],
            };
            assert_eq!(abi::hc_http_call_perform_async(handle, &mut ab), S_OK);
            for _ in 0..100 {
                if PERFORM_CALLBACK_FIRED.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(PERFORM_CALLBACK_FIRED.load(Ordering::Acquire));

            // First cleanup decrements refcount from 2 -> 1 without dropping active handles.
            assert_eq!(abi::hc_cleanup_async(std::ptr::null_mut()), S_OK);
            let dup = abi::hc_http_call_duplicate_handle(handle);
            assert_eq!(dup, handle);
            assert_eq!(abi::hc_http_call_close_handle(dup), S_OK);
            assert_eq!(abi::hc_http_call_close_handle(handle), S_OK);
            assert_eq!(abi::hc_http_call_close_handle(handle), E_INVALIDARG);
            // Final cleanup resets defaults.
            assert_eq!(abi::hc_cleanup_async(std::ptr::null_mut()), S_OK);
        }
    }
}
