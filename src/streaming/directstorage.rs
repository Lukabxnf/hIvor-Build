//! Safe ownership of the project C bridge compiled against official DirectStorage
//! 1.4 headers. No Xbox COM vtable, proprietary compression, or archive layout is
//! inferred. Each native request retains the runtime and closes its queue before
//! freeing buffers, including cancellation and timeout paths.

use super::StreamError;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Compression { None = 0, GDeflate = 1, Zstd = 2 }

#[derive(Debug, Clone)]
pub struct NativeStorageSelfTest {
    pub file_bytes_verified: usize,
    pub gdeflate_roundtrip_verified: bool,
    pub zstd_roundtrip_verified: bool,
}

#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
mod native {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::NonNull;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    use std::time::Instant;

    unsafe extern "C" {
        fn gta_ds_context_create(directory: *const u16, staging_mb: u32, context: *mut *mut c_void) -> i32;
        fn gta_ds_context_destroy(context: *mut c_void);
        fn gta_ds_read_file(context: *mut c_void, path: *const u16, offset: u64,
            compressed_size: u32, output_size: u32, format: u8, request: *mut *mut c_void) -> i32;
        fn gta_ds_request_poll(request: *mut c_void, destination: *mut c_void, capacity: usize, written: *mut usize) -> i32;
        fn gta_ds_request_destroy(request: *mut c_void);
        fn gta_ds_codec_self_test(context: *mut c_void, format: u8) -> i32;
    }

    fn error(operation: &str, hr: i32) -> StreamError {
        StreamError::DirectStorageUnavailable(format!("{operation}: HRESULT 0x{:08X}", hr as u32))
    }
    fn wide_path(path: &Path) -> Result<Vec<u16>, StreamError> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) { return Err(StreamError::InvalidRange); }
        Ok(wide.into_iter().chain(Some(0)).collect())
    }

    pub struct DirectStorageContext {
        handle: NonNull<c_void>,
        bytes: Arc<AtomicUsize>,
        limit: usize,
    }
    impl DirectStorageContext {
        pub fn open(directory: &Path, staging_mb: u32) -> Result<Self, StreamError> {
            Self::with_budget(directory, staging_mb, 256 * 1024 * 1024)
        }
        /// `max_buffer_bytes` accounts for the native destination plus the Rust
        /// delivery copy at completion. The caller owns the returned Vec afterwards.
        pub fn with_budget(directory: &Path, staging_mb: u32, max_buffer_bytes: usize) -> Result<Self, StreamError> {
            if max_buffer_bytes == 0 || staging_mb == 0 { return Err(StreamError::InvalidLimits); }
            let directory = super::super::verified_directstorage_directory(directory)
                .map_err(StreamError::DirectStorageUnavailable)?;
            let wide = wide_path(&directory)?;
            let mut raw = std::ptr::null_mut();
            let hr = unsafe { gta_ds_context_create(wide.as_ptr(), staging_mb, &mut raw) };
            if hr as u32 == 0x800700A1 {
                return Err(StreamError::DirectStorageUnavailable(
                    "Place dstorage.dll and dstoragecore.dll beside the executable; a custom DStorageSDKPath is not configured (HRESULT 0x800700A1)".into()));
            }
            if hr < 0 { return Err(error("create context", hr)); }
            let handle = NonNull::new(raw).ok_or_else(|| error("create context returned null", 0x80004005u32 as i32))?;
            Ok(Self { handle, bytes: Arc::new(AtomicUsize::new(0)), limit: max_buffer_bytes })
        }
        pub fn read_file(&self, path: &Path, offset: u64, compressed_size: u32,
            output_size: u32, compression: Compression) -> Result<DirectStorageRead, StreamError> {
            if compressed_size == 0 || output_size == 0 || offset.checked_add(u64::from(compressed_size)).is_none()
                || (compression == Compression::None && compressed_size != output_size) {
                return Err(StreamError::InvalidRange);
            }
            let path = path.canonicalize().map_err(|e| StreamError::Io(e.to_string()))?;
            let wide = wide_path(&path)?;
            let reserved = (output_size as usize).checked_mul(2).ok_or(StreamError::InvalidRange)?;
            let mut used = self.bytes.load(Ordering::Acquire);
            loop {
                let next = used.checked_add(reserved).filter(|&n| n <= self.limit).ok_or(StreamError::QueueFull)?;
                match self.bytes.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => used = actual,
                }
            }
            let mut raw = std::ptr::null_mut();
            let hr = unsafe { gta_ds_read_file(self.handle.as_ptr(), wide.as_ptr(), offset,
                compressed_size, output_size, compression as u8, &mut raw) };
            let Some(handle) = NonNull::new(raw).filter(|_| hr >= 0) else {
                self.bytes.fetch_sub(reserved, Ordering::AcqRel);
                return Err(error("enqueue file read", if hr < 0 { hr } else { 0x80004005u32 as i32 }));
            };
            Ok(DirectStorageRead { handle: Some(handle), output_size: output_size as usize,
                bytes: Arc::clone(&self.bytes), reserved })
        }
        pub fn verify_codec(&self, compression: Compression) -> Result<(), StreamError> {
            if compression == Compression::None { return Err(StreamError::InvalidRange); }
            let hr = unsafe { gta_ds_codec_self_test(self.handle.as_ptr(), compression as u8) };
            if hr < 0 { Err(error("codec round-trip", hr)) } else { Ok(()) }
        }
    }
    impl Drop for DirectStorageContext {
        fn drop(&mut self) { unsafe { gta_ds_context_destroy(self.handle.as_ptr()); } }
    }

    pub struct DirectStorageRead {
        handle: Option<NonNull<c_void>>,
        output_size: usize,
        bytes: Arc<AtomicUsize>,
        reserved: usize,
    }
    impl DirectStorageRead {
        pub fn try_take(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
            let handle = self.handle.ok_or(StreamError::ResultConsumed)?;
            let mut written = 0;
            let hr = unsafe { gta_ds_request_poll(handle.as_ptr(), std::ptr::null_mut(), 0, &mut written) };
            if hr == 1 { return Ok(None); }
            if hr != 0 && hr as u32 != 0x8007007A { self.cancel(); return Err(error("poll file read", hr)); }
            if written != self.output_size { self.cancel(); return Err(StreamError::InvalidRange); }
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(written).map_err(|_| StreamError::OutOfMemory)?;
            buffer.resize(written, 0u8);
            let hr = unsafe { gta_ds_request_poll(handle.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len(), &mut written) };
            if hr != 0 || written != buffer.len() { self.cancel(); return Err(error("copy completed read", hr)); }
            self.cancel();
            Ok(Some(buffer))
        }
        /// Cancels/joins the native queue before releasing its destination buffer.
        pub fn cancel(&mut self) {
            if let Some(handle) = self.handle.take() {
                unsafe { gta_ds_request_destroy(handle.as_ptr()); }
                self.bytes.fetch_sub(self.reserved, Ordering::AcqRel);
                self.reserved = 0;
            }
        }
        pub fn wait(mut self, timeout: Duration) -> Result<Vec<u8>, StreamError> {
            let started = Instant::now();
            loop {
                if let Some(buffer) = self.try_take()? { return Ok(buffer); }
                if started.elapsed() >= timeout { return Err(StreamError::TimedOut); }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    impl Drop for DirectStorageRead { fn drop(&mut self) { self.cancel(); } }
}

#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
pub use native::{DirectStorageContext, DirectStorageRead};

/// A real file -> memory read and actual GDeflate/Zstd compression/decompression
/// round trips through the official runtime, independent of game resources.
pub fn self_test_official(directory: &Path) -> Result<NativeStorageSelfTest, StreamError> {
    #[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
    {
        use std::fs::{self, OpenOptions};
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};
        let mut path = std::env::temp_dir();
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| StreamError::Io(e.to_string()))?.as_nanos();
        path.push(format!("gta-native-dstorage-{}-{unique}.bin", std::process::id()));
        struct DeleteFile(std::path::PathBuf);
        impl Drop for DeleteFile { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
        let mut file = OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| StreamError::Io(e.to_string()))?;
        let _delete = DeleteFile(path.clone());
        let expected: Vec<u8> = (0..65_537usize).map(|i| (i.wrapping_mul(37) % 251) as u8).collect();
        file.write_all(&expected).map_err(|e| StreamError::Io(e.to_string()))?;
        drop(file);
        let context = DirectStorageContext::open(directory, 32)?;
        context.verify_codec(Compression::GDeflate)?;
        context.verify_codec(Compression::Zstd)?;
        let request = context.read_file(&path, 7, 4096, 4096, Compression::None)?;
        // A second subsystem can open its context while a request still owns a
        // live queue/file. Reapplying the process-wide staging configuration here
        // used to fail with E_DSTORAGE_STAGING_BUFFER_LOCKED.
        let second_context = DirectStorageContext::open(directory, 32)?;
        let second_request = second_context.read_file(&path, 4103, 8192, 8192, Compression::None)?;
        drop(second_context);
        let second_actual = second_request.wait(Duration::from_secs(30))?;
        if second_actual != expected[4103..12295] {
            return Err(StreamError::Io("DirectStorage shared-factory round-trip mismatch".into()));
        }
        // Each request must retain its native resources after its context is dropped.
        drop(context);
        let actual = request.wait(Duration::from_secs(30))?;
        if actual != expected[7..4103] { return Err(StreamError::Io("DirectStorage file round-trip mismatch".into())); }
        Ok(NativeStorageSelfTest { file_bytes_verified: actual.len() + second_actual.len(), gdeflate_roundtrip_verified: true, zstd_roundtrip_verified: true })
    }
    #[cfg(not(all(windows, target_arch = "x86_64", has_native_sdk_bridge)))]
    { let _ = (directory, Duration::ZERO); Err(StreamError::DirectStorageUnavailable("Windows x64 official SDK bridge required".into())) }
}
