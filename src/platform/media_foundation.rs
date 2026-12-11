//! Public Windows Media Foundation contracts used by the original import table.
//!
//! These are Windows SDK APIs, not replacements for Bink or private console codecs.
//! The desktop validation runs a real synchronous source reader over an in-memory
//! PCM WAV and compares the returned samples, then releases COM/MF resources.
//! DLLs are loaded from System32 at runtime so a missing Windows media component
//! produces a diagnostic instead of preventing the executable from loading.

pub(crate) const MFPLAT_IMPORTS: &[&str] = &[
    "MFCreateAttributes",
    "MFCreateMediaType",
    "MFCreateSourceResolver",
    "MFGetSystemTime",
    "MFShutdown",
    "MFStartup",
];
pub(crate) const MFREADWRITE_IMPORTS: &[&str] = &["MFCreateSourceReaderFromMediaSource"];

pub(crate) fn is_desktop_import(dll: &str, name: &str) -> bool {
    if dll.eq_ignore_ascii_case("mfplat.dll") {
        MFPLAT_IMPORTS.contains(&name)
    } else if dll.eq_ignore_ascii_case("mfreadwrite.dll") {
        MFREADWRITE_IMPORTS.contains(&name)
    } else {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaFoundationSelfTest {
    pub resolved_imports: usize,
    pub pcm_frames: usize,
    pub pcm_bytes: usize,
    pub sample_rate: u32,
    pub channels: u16,
}

pub fn self_test_desktop() -> Result<MediaFoundationSelfTest, String> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    { desktop::run() }
    #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
    { Err("Media Foundation validation requires Windows x64".into()) }
}

#[cfg(any(all(target_os = "windows", target_arch = "x86_64"), test))]
mod fixture {
    pub const SAMPLE_RATE: u32 = 48_000;
    pub const CHANNELS: u16 = 2;
    pub const FRAMES: usize = 1024;
    pub const BLOCK_ALIGN: u16 = CHANNELS * 2;
    pub const HEADER_BYTES: usize = 44;

    pub fn wave() -> Vec<u8> {
        let payload_bytes = FRAMES * usize::from(BLOCK_ALIGN);
        let mut bytes = Vec::with_capacity(HEADER_BYTES + payload_bytes);
        bytes.extend_from_slice(b"RIFF");
        bytes.extend_from_slice(&(36 + payload_bytes as u32).to_le_bytes());
        bytes.extend_from_slice(b"WAVEfmt ");
        bytes.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes()); // WAVE_FORMAT_PCM
        bytes.extend_from_slice(&CHANNELS.to_le_bytes());
        bytes.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
        bytes.extend_from_slice(&(SAMPLE_RATE * u32::from(BLOCK_ALIGN)).to_le_bytes());
        bytes.extend_from_slice(&BLOCK_ALIGN.to_le_bytes());
        bytes.extend_from_slice(&16u16.to_le_bytes());
        bytes.extend_from_slice(b"data");
        bytes.extend_from_slice(&(payload_bytes as u32).to_le_bytes());
        for frame in 0..FRAMES {
            let left = ((frame * 97) % 65_536) as i32 - 32_768;
            let right = 32_767 - ((frame * 131) % 65_536) as i32;
            bytes.extend_from_slice(&(left as i16).to_le_bytes());
            bytes.extend_from_slice(&(right as i16).to_le_bytes());
        }
        bytes
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod desktop {
    use super::{fixture, MediaFoundationSelfTest, MFPLAT_IMPORTS, MFREADWRITE_IMPORTS};
    use std::ffi::c_void;
    use windows::core::{w, Interface, HRESULT, IUnknown, PCSTR, PCWSTR};
    use windows::Win32::Foundation::{FreeLibrary, HGLOBAL, HMODULE, RPC_E_CHANGED_MODE};
    use windows::Win32::Media::MediaFoundation::*;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED, STREAM_SEEK_SET};
    use windows::Win32::System::Com::StructuredStorage::CreateStreamOnHGlobal;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;

    // Signatures from mfapi.h, mfidl.h and mfreadwrite.h, also present in the
    // pinned windows 0.62.2 SDK bindings. Only the free functions are dynamic;
    // every COM interface and GUID below uses the official generated bindings.
    type CreateAttributes = unsafe extern "system" fn(*mut *mut c_void, u32) -> HRESULT;
    type CreateInterface = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
    type CreateReader = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> HRESULT;
    type CreateByteStream = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;
    type Startup = unsafe extern "system" fn(u32, u32) -> HRESULT;
    type Shutdown = unsafe extern "system" fn() -> HRESULT;
    type SystemTime = unsafe extern "system" fn() -> i64;

    fn check<T>(result: windows::core::Result<T>, operation: &str) -> Result<T, String> {
        result.map_err(|error| format!("Media Foundation {operation}: {error}"))
    }

    struct Module(HMODULE);
    impl Module {
        fn load(name: PCWSTR, display: &str) -> Result<Self, String> {
            unsafe { check(LoadLibraryExW(name, None, LOAD_LIBRARY_SEARCH_SYSTEM32), display).map(Self) }
        }
        fn export(&self, name: &'static [u8]) -> Result<unsafe extern "system" fn() -> isize, String> {
            unsafe { GetProcAddress(self.0, PCSTR(name.as_ptr())) }.ok_or_else(|| {
                format!("Media Foundation missing System32 export {}", String::from_utf8_lossy(&name[..name.len() - 1]))
            })
        }
    }
    impl Drop for Module {
        fn drop(&mut self) { unsafe { let _ = FreeLibrary(self.0); } }
    }

    struct Api {
        create_attributes: CreateAttributes,
        create_media_type: CreateInterface,
        create_resolver: CreateInterface,
        create_reader: CreateReader,
        create_byte_stream: CreateByteStream,
        startup: Startup,
        shutdown: Shutdown,
        system_time: SystemTime,
        _platform: Module,
        _reader: Module,
    }
    impl Api {
        fn load() -> Result<Self, String> {
            let platform = Module::load(w!("mfplat.dll"), "load mfplat.dll from System32")?;
            let reader = Module::load(w!("mfreadwrite.dll"), "load mfreadwrite.dll from System32")?;
            macro_rules! bind {
                ($module:ident, $name:literal, $signature:ty) => {
                    unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(
                        $module.export(concat!($name, "\0").as_bytes())?) }
                };
            }
            Ok(Self {
                create_attributes: bind!(platform, "MFCreateAttributes", CreateAttributes),
                create_media_type: bind!(platform, "MFCreateMediaType", CreateInterface),
                create_resolver: bind!(platform, "MFCreateSourceResolver", CreateInterface),
                create_reader: bind!(reader, "MFCreateSourceReaderFromMediaSource", CreateReader),
                // A public helper used only to supply the in-memory test fixture.
                create_byte_stream: bind!(platform, "MFCreateMFByteStreamOnStream", CreateByteStream),
                startup: bind!(platform, "MFStartup", Startup),
                shutdown: bind!(platform, "MFShutdown", Shutdown),
                system_time: bind!(platform, "MFGetSystemTime", SystemTime),
                _platform: platform,
                _reader: reader,
            })
        }
    }

    struct Apartment(bool);
    impl Apartment {
        fn initialize() -> Result<Self, String> {
            let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if result == RPC_E_CHANGED_MODE {
                // The calling thread already has a different valid COM apartment.
                // Synchronous Source Reader accepts it; do not uninitialize it.
                return Ok(Self(false));
            }
            check(result.ok(), "CoInitializeEx")?;
            Ok(Self(true)) // Both S_OK and S_FALSE require CoUninitialize.
        }
    }
    impl Drop for Apartment {
        fn drop(&mut self) { if self.0 { unsafe { CoUninitialize(); } } }
    }

    struct Session<'a> { api: &'a Api, active: bool }
    impl<'a> Session<'a> {
        fn start(api: &'a Api) -> Result<Self, String> {
            check(unsafe { (api.startup)(MF_VERSION, MFSTARTUP_FULL) }.ok(), "MFStartup")?;
            Ok(Self { api, active: true })
        }
        fn shutdown(mut self) -> Result<(), String> {
            self.active = false;
            check(unsafe { (self.api.shutdown)() }.ok(), "MFShutdown")
        }
    }
    impl Drop for Session<'_> {
        fn drop(&mut self) {
            if self.active { unsafe { let _ = (self.api.shutdown)(); } }
        }
    }

    // This guard is created before the reader, so error-path drop order releases
    // the reader before shutting down its source. Disconnect is set explicitly.
    struct Source(Option<IMFMediaSource>);
    impl Source {
        fn get(&self) -> &IMFMediaSource { self.0.as_ref().expect("live media source") }
        fn shutdown(mut self) -> Result<(), String> {
            let source = self.0.take().expect("live media source");
            check(unsafe { source.Shutdown() }, "IMFMediaSource::Shutdown")
        }
    }
    impl Drop for Source {
        fn drop(&mut self) {
            if let Some(source) = self.0.take() { unsafe { let _ = source.Shutdown(); } }
        }
    }

    unsafe fn interface<T: Interface>(status: HRESULT, raw: *mut c_void, name: &str) -> Result<T, String> {
        check(status.ok(), name)?;
        if raw.is_null() { return Err(format!("Media Foundation {name} returned a null interface")); }
        Ok(unsafe { T::from_raw(raw) })
    }

    fn copy_sample(buffer: &IMFMediaBuffer, remaining: usize) -> Result<Vec<u8>, String> {
        let mut data = std::ptr::null_mut();
        let mut capacity = 0;
        let mut length = 0;
        check(unsafe { buffer.Lock(&mut data, Some(&mut capacity), Some(&mut length)) }, "IMFMediaBuffer::Lock")?;
        struct Unlock<'a>(&'a IMFMediaBuffer);
        impl Drop for Unlock<'_> {
            fn drop(&mut self) { unsafe { let _ = self.0.Unlock(); } }
        }
        let unlock = Unlock(buffer);
        if length > capacity || length as usize > remaining || (length != 0 && data.is_null()) {
            return Err("Media Foundation returned an invalid or excessive PCM buffer".into());
        }
        let bytes = if length == 0 { Vec::new() } else {
            unsafe { std::slice::from_raw_parts(data, length as usize) }.to_vec()
        };
        // Drop is retained for every early return; successful Unlock is checked.
        let result = unsafe { buffer.Unlock() };
        std::mem::forget(unlock);
        check(result, "IMFMediaBuffer::Unlock")?;
        Ok(bytes)
    }

    fn exercise(api: &Api) -> Result<MediaFoundationSelfTest, String> {
        unsafe {
            let mut raw = std::ptr::null_mut();
            let status = (api.create_attributes)(&mut raw, 1);
            let attributes: IMFAttributes = interface(status, raw, "MFCreateAttributes")?;
            check(attributes.SetUINT32(&MF_SOURCE_READER_DISCONNECT_MEDIASOURCE_ON_SHUTDOWN, 1), "set reader ownership")?;
            if check(attributes.GetUINT32(&MF_SOURCE_READER_DISCONNECT_MEDIASOURCE_ON_SHUTDOWN), "get reader ownership")? != 1 {
                return Err("Media Foundation attribute round trip failed".into());
            }
            raw = std::ptr::null_mut();
            let status = (api.create_media_type)(&mut raw);
            let media_type: IMFMediaType = interface(status, raw, "MFCreateMediaType")?;
            check(media_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Audio), "set audio major type")?;
            check(media_type.SetGUID(&MF_MT_SUBTYPE, &MFAudioFormat_PCM), "set PCM subtype")?;
            for (key, value) in [
                (MF_MT_AUDIO_NUM_CHANNELS, u32::from(fixture::CHANNELS)),
                (MF_MT_AUDIO_SAMPLES_PER_SECOND, fixture::SAMPLE_RATE),
                (MF_MT_AUDIO_BITS_PER_SAMPLE, 16),
                (MF_MT_AUDIO_BLOCK_ALIGNMENT, u32::from(fixture::BLOCK_ALIGN)),
                (MF_MT_AUDIO_AVG_BYTES_PER_SECOND, fixture::SAMPLE_RATE * u32::from(fixture::BLOCK_ALIGN)),
            ] {
                check(media_type.SetUINT32(&key, value), "set PCM media attribute")?;
                if check(media_type.GetUINT32(&key), "get PCM media attribute")? != value {
                    return Err("Media Foundation media-type attribute round trip failed".into());
                }
            }
            let first_time = (api.system_time)();
            if (api.system_time)() < first_time { return Err("MFGetSystemTime moved backwards".into()); }
            raw = std::ptr::null_mut();
            let status = (api.create_resolver)(&mut raw);
            let resolver: IMFSourceResolver = interface(status, raw, "MFCreateSourceResolver")?;
            let wave = fixture::wave();
            let expected = &wave[fixture::HEADER_BYTES..];
            let stream = check(CreateStreamOnHGlobal(HGLOBAL::default(), true), "CreateStreamOnHGlobal")?;
            let mut written = 0;
            check(stream.Write(wave.as_ptr().cast(), wave.len() as u32, Some(&mut written)).ok(), "write WAV fixture")?;
            if written as usize != wave.len() { return Err("Media Foundation fixture stream write was incomplete".into()); }
            check(stream.Seek(0, STREAM_SEEK_SET, None), "seek WAV fixture")?;
            raw = std::ptr::null_mut();
            let status = (api.create_byte_stream)(stream.as_raw(), &mut raw);
            let byte_stream: IMFByteStream = interface(status, raw, "MFCreateMFByteStreamOnStream")?;
            let mut object_type = MF_OBJECT_INVALID;
            let mut object: Option<IUnknown> = None;
            check(resolver.CreateObjectFromByteStream(
                &byte_stream, w!("hivor-self-test.wav"),
                (MF_RESOLUTION_MEDIASOURCE.0 | MF_RESOLUTION_READ.0) as u32,
                None::<&IPropertyStore>, &mut object_type, &mut object,
            ), "resolve WAV media source")?;
            if object_type != MF_OBJECT_MEDIASOURCE { return Err("WAV resolver returned a non-media-source object".into()); }
            let object = object.ok_or("WAV resolver returned no object")?;
            let source = Source(Some(check(object.cast::<IMFMediaSource>(), "query IMFMediaSource")?));
            drop(object);
            raw = std::ptr::null_mut();
            let status = (api.create_reader)(source.get().as_raw(), attributes.as_raw(), &mut raw);
            let reader: IMFSourceReader = interface(status, raw, "MFCreateSourceReaderFromMediaSource")?;
            let audio_stream = MF_SOURCE_READER_FIRST_AUDIO_STREAM.0 as u32;
            check(reader.SetStreamSelection(MF_SOURCE_READER_ALL_STREAMS.0 as u32, false), "deselect streams")?;
            check(reader.SetStreamSelection(audio_stream, true), "select audio stream")?;
            check(reader.SetCurrentMediaType(audio_stream, None, &media_type), "set source reader PCM type")?;
            let current = check(reader.GetCurrentMediaType(audio_stream), "get source reader PCM type")?;
            if check(current.GetGUID(&MF_MT_MAJOR_TYPE), "read current major type")? != MFMediaType_Audio
                || check(current.GetGUID(&MF_MT_SUBTYPE), "read current subtype")? != MFAudioFormat_PCM
                || check(current.GetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND), "read current sample rate")? != fixture::SAMPLE_RATE
                || check(current.GetUINT32(&MF_MT_AUDIO_NUM_CHANNELS), "read current channels")? != u32::from(fixture::CHANNELS)
                || check(current.GetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE), "read current sample width")? != 16 {
                return Err("Media Foundation source reader negotiated an unexpected PCM format".into());
            }
            let mut received = Vec::with_capacity(expected.len());
            let mut end_of_stream = false;
            let mut previous_time = None;
            for _ in 0..128 {
                let mut flags = 0;
                let mut timestamp = 0;
                let mut sample = None;
                check(reader.ReadSample(audio_stream, 0, None, Some(&mut flags), Some(&mut timestamp), Some(&mut sample)), "IMFSourceReader::ReadSample")?;
                let unexpected = (MF_SOURCE_READERF_ERROR.0 | MF_SOURCE_READERF_NATIVEMEDIATYPECHANGED.0 | MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED.0) as u32;
                if flags & unexpected != 0 { return Err(format!("Media Foundation reader reported error/format-change flags 0x{flags:08x}")); }
                if let Some(sample) = sample {
                    if previous_time.is_some_and(|previous| timestamp < previous) { return Err("Media Foundation PCM timestamps moved backwards".into()); }
                    previous_time = Some(timestamp);
                    let buffer = check(sample.ConvertToContiguousBuffer(), "IMFSample::ConvertToContiguousBuffer")?;
                    let bytes = copy_sample(&buffer, expected.len() - received.len())?;
                    received.extend_from_slice(&bytes);
                }
                if flags & MF_SOURCE_READERF_ENDOFSTREAM.0 as u32 != 0 { end_of_stream = true; break; }
            }
            if !end_of_stream || received != expected {
                return Err(format!("Media Foundation PCM validation failed: bytes {}/{}, EOS {end_of_stream}", received.len(), expected.len()));
            }
            drop(current);
            drop(reader);
            source.shutdown()?;
            // Shutdown releases the source's stream resources. Release our
            // remaining wrappers as well; do not assume a second Close is valid.
            drop(byte_stream);
            drop(stream);
            Ok(MediaFoundationSelfTest {
                resolved_imports: MFPLAT_IMPORTS.len() + MFREADWRITE_IMPORTS.len(),
                pcm_frames: received.len() / usize::from(fixture::BLOCK_ALIGN),
                pcm_bytes: received.len(), sample_rate: fixture::SAMPLE_RATE, channels: fixture::CHANNELS,
            })
        }
    }

    pub(super) fn run() -> Result<MediaFoundationSelfTest, String> {
        let _apartment = Apartment::initialize()?;
        let api = Api::load()?;
        let session = Session::start(&api)?;
        // All source-reader/stream/type interfaces are dropped inside exercise,
        // including on errors, before shutting MF down and unloading its DLLs.
        let result = exercise(&api);
        let shutdown = session.shutdown();
        match (result, shutdown) {
            (Ok(report), Ok(())) => Ok(report),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(shutdown)) => Err(format!("{error}; cleanup also failed: {shutdown}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcm_fixture_has_complete_interleaved_stereo_wave_contract() {
        let bytes = fixture::wave();
        assert_eq!(&bytes[..4], b"RIFF");
        assert_eq!(&bytes[8..16], b"WAVEfmt ");
        assert_eq!(&bytes[36..40], b"data");
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize, bytes.len() - 8);
        assert_eq!(u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize, bytes.len() - 44);
        assert_eq!(&bytes[20..24], &[1, 0, 2, 0]);
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 48_000);
        assert_eq!(u32::from_le_bytes(bytes[28..32].try_into().unwrap()), 192_000);
        assert_eq!(&bytes[32..36], &[4, 0, 16, 0]);
        assert_eq!(bytes.len(), 44 + 1024 * 4);
        assert_eq!(&bytes[44..52], &[0, 128, 255, 127, 97, 128, 124, 127]);
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    #[test]
    fn system_media_foundation_resolves_and_reads_real_pcm_samples() {
        let report = self_test_desktop().expect("Windows Media Foundation source-reader validation");
        assert_eq!(report.resolved_imports, 7);
        assert_eq!(report.pcm_frames, 1024);
        assert_eq!(report.pcm_bytes, 4096);
        assert_eq!(report.sample_rate, 48_000);
        assert_eq!(report.channels, 2);
    }
}
