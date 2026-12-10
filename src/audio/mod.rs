//! Audio subsystem: lock-safe PCM ring buffer, multi-voice software mixer,
//! native Windows XAudio2.9 backend, and explicit rejection of undocumented Scarlett DSP microcode.

use std::collections::VecDeque;
use std::fmt;

pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_CHANNELS: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioError {
    InitFailed(String),
    NoOutputDevice,
    VoiceLimitReached,
    InvalidVoice(u32),
    InvalidFormat(&'static str),
    AllocationFailed,
    QueueFull,
    UnsupportedXboxHardwareDsp(&'static str),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitFailed(e) => write!(f, "audio initialization failed: {e}"),
            Self::NoOutputDevice => write!(f, "Windows has no default audio output device"),
            Self::VoiceLimitReached => write!(f, "maximum simultaneous voice limit reached"),
            Self::InvalidVoice(id) => write!(f, "invalid voice handle {id}"),
            Self::InvalidFormat(reason) => write!(f, "invalid PCM format: {reason}"),
            Self::AllocationFailed => write!(f, "audio buffer allocation failed"),
            Self::QueueFull => write!(f, "audio playback queue is full"),
            Self::UnsupportedXboxHardwareDsp(op) => {
                write!(
                    f,
                    "undocumented Scarlett hardware audio DSP operation '{op}' is not implemented (E_NOTIMPL)"
                )
            }
        }
    }
}

impl std::error::Error for AudioError {}

/// Bounded interleaved f32 PCM ring buffer.
pub struct PcmRingBuffer {
    data: VecDeque<f32>,
    capacity: usize,
}

impl PcmRingBuffer {
    pub fn with_capacity(samples: usize) -> Self {
        Self { data: VecDeque::with_capacity(samples.max(1)), capacity: samples.max(1) }
    }

    pub fn try_with_capacity(samples: usize) -> Result<Self, AudioError> {
        if samples == 0 { return Err(AudioError::InvalidFormat("zero buffer length")); }
        let mut data = VecDeque::new();
        data.try_reserve_exact(samples).map_err(|_| AudioError::AllocationFailed)?;
        Ok(Self { data, capacity: samples })
    }

    pub fn push_samples(&mut self, input: &[f32]) -> usize {
        let free = self.capacity.saturating_sub(self.data.len());
        let count = free.min(input.len());
        self.data.extend(input[..count].iter().copied());
        count
    }

    pub fn pop_samples(&mut self, output: &mut [f32]) -> usize {
        let count = output.len().min(self.data.len());
        for slot in output.iter_mut().take(count) {
            *slot = self.data.pop_front().unwrap_or(0.0);
        }
        count
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Convert normalized f32 sample [-1.0, 1.0] to signed 16-bit PCM with clamping.
pub fn f32_to_i16(sample: f32) -> i16 {
    let clamped = if sample.is_finite() { sample.clamp(-1.0, 1.0) } else { 0.0 };
    (clamped * 32767.0).round() as i16
}

struct VoiceSlot {
    id: u32,
    gain: f32,
    active: bool,
    ring: PcmRingBuffer,
}

/// Deterministic multi-voice PCM mixer (feeds XAudio2 on Windows and unit tests everywhere).
pub struct SoftwareMixer {
    sample_rate: u32,
    channels: u16,
    master_gain: f32,
    next_id: u32,
    max_voices: usize,
    voices: Vec<VoiceSlot>,
}

impl SoftwareMixer {
    pub fn new(sample_rate: u32, channels: u16, max_voices: usize) -> Self {
        Self {
            sample_rate,
            channels,
            master_gain: 1.0,
            next_id: 1,
            max_voices: max_voices.max(1),
            voices: Vec::new(),
        }
    }

    pub fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub fn channels(&self) -> u16 {
        self.channels
    }

    pub fn set_master_gain(&mut self, gain: f32) {
        self.master_gain = if gain.is_finite() { gain.clamp(0.0, 2.0) } else { 0.0 };
    }

    pub fn create_voice(&mut self, buffer_frames: usize) -> Result<u32, AudioError> {
        if self.voices.len() >= self.max_voices {
            return Err(AudioError::VoiceLimitReached);
        }
        if self.channels == 0 || self.sample_rate == 0 || buffer_frames == 0 {
            return Err(AudioError::InvalidFormat("sample rate, channels and frames must be nonzero"));
        }
        let sample_count = buffer_frames.checked_mul(self.channels as usize).ok_or(AudioError::AllocationFailed)?;
        let ring = PcmRingBuffer::try_with_capacity(sample_count)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(AudioError::VoiceLimitReached)?;
        self.voices.try_reserve(1).map_err(|_| AudioError::AllocationFailed)?;
        self.voices.push(VoiceSlot {
            id,
            gain: 1.0,
            active: true,
            ring,
        });
        Ok(id)
    }

    pub fn submit_pcm(&mut self, voice_id: u32, samples: &[f32]) -> Result<usize, AudioError> {
        if self.channels == 0 || samples.len() % self.channels as usize != 0 || samples.iter().any(|s| !s.is_finite()) {
            return Err(AudioError::InvalidFormat("PCM must contain complete interleaved frames with finite samples"));
        }
        let v = self
            .voices
            .iter_mut()
            .find(|v| v.id == voice_id)
            .ok_or(AudioError::InvalidVoice(voice_id))?;
        Ok(v.ring.push_samples(samples))
    }

    pub fn set_voice_gain(&mut self, voice_id: u32, gain: f32) -> Result<(), AudioError> {
        let v = self
            .voices
            .iter_mut()
            .find(|v| v.id == voice_id)
            .ok_or(AudioError::InvalidVoice(voice_id))?;
        v.gain = if gain.is_finite() { gain.clamp(0.0, 4.0) } else { 0.0 };
        Ok(())
    }

    pub fn destroy_voice(&mut self, voice_id: u32) -> Result<(), AudioError> {
        let i = self.voices.iter().position(|v| v.id == voice_id).ok_or(AudioError::InvalidVoice(voice_id))?;
        self.voices.swap_remove(i);
        Ok(())
    }

    pub fn set_voice_active(&mut self, voice_id: u32, active: bool) -> Result<(), AudioError> {
        let voice = self.voices.iter_mut().find(|v| v.id == voice_id).ok_or(AudioError::InvalidVoice(voice_id))?;
        voice.active = active;
        Ok(())
    }

    /// Mix complete interleaved frames without allocating on the audio processing path.
    pub fn mix_into(&mut self, output: &mut [f32]) {
        let count = self.preview_mix_into(output);
        self.consume_mixed_samples(count);
    }

    /// Render without advancing any voice. The native backend commits consumption
    /// only after SubmitSourceBuffer accepts the block, so queue/allocation errors
    /// cannot discard audio that was never submitted.
    fn preview_mix_into(&self, output: &mut [f32]) -> usize {
        output.fill(0.0);
        if self.channels == 0 { return 0; }
        let count = output.len() / self.channels as usize * self.channels as usize;
        // Keep headroom until all voices have been combined. f32 accumulation can
        // overflow on finite PCM and turn opposite-sign voices into NaN before
        // the final clamp. A bounded stack block avoids a realtime allocation.
        const BLOCK_SAMPLES: usize = 256;
        for (block_index, block) in output[..count].chunks_mut(BLOCK_SAMPLES).enumerate() {
            let first = block_index * BLOCK_SAMPLES;
            let mut mixed = [0.0f64; BLOCK_SAMPLES];
            for voice in &self.voices {
                if !voice.active { continue; }
                for (slot, sample) in mixed[..block.len()].iter_mut()
                    .zip(voice.ring.data.iter().skip(first)) {
                    *slot += f64::from(*sample) * f64::from(voice.gain);
                }
            }
            for (sample, mixed) in block.iter_mut().zip(mixed) {
                *sample = (mixed * f64::from(self.master_gain)).clamp(-1.0, 1.0) as f32;
            }
        }
        count
    }

    fn consume_mixed_samples(&mut self, count: usize) {
        for voice in &mut self.voices {
            if voice.active {
                let consumed = count.min(voice.ring.len());
                voice.ring.data.drain(..consumed);
            }
        }
    }

    /// Explicit honest boundary for undocumented Scarlett hardware DSP/APU command packets.
    pub fn submit_scarlett_dsp_packet(&self, op_name: &'static str) -> Result<(), AudioError> {
        Err(AudioError::UnsupportedXboxHardwareDsp(op_name))
    }
}

#[derive(Debug, Clone)]
pub struct AudioBackendInfo {
    pub backend: &'static str,
    pub sample_rate: u32,
    pub channels: u16,
    pub hardware_dsp_supported: bool,
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod win_xaudio2 {
    use super::*;
    use std::marker::PhantomData;
    use std::rc::Rc;
    use windows::Win32::Media::Audio::WAVEFORMATEX;
    use windows::Win32::Media::Audio::XAudio2::{
        IXAudio2, IXAudio2MasteringVoice, IXAudio2SourceVoice, XAUDIO2_DEFAULT_PROCESSOR,
        XAUDIO2_BUFFER, XAUDIO2_VOICE_STATE, XAUDIO2_END_OF_STREAM, XAUDIO2_MAX_BUFFER_BYTES,
        XAUDIO2_MAX_QUEUED_BUFFERS, XAudio2CreateWithVersionInfo,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

    struct ComApartment { initialized: bool, _same_thread: PhantomData<Rc<()>> }
    impl Drop for ComApartment {
        fn drop(&mut self) { if self.initialized { unsafe { CoUninitialize(); } } }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PlaybackState { pub queued_buffers: u32, pub samples_played: u64 }

    pub struct NativeAudioEngine {
        xaudio2: Option<IXAudio2>,
        mastering_voice: Option<IXAudio2MasteringVoice>,
        source_voice: Option<IXAudio2SourceVoice>,
        // Data remains owned until GetState confirms consumption, or DestroyVoice returns.
        pending: VecDeque<Box<[f32]>>,
        pub mixer: SoftwareMixer,
        pub info: AudioBackendInfo,
        _apartment: ComApartment,
    }

    impl NativeAudioEngine {
        pub fn initialize() -> Result<Self, AudioError> {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_err() && hr.0 as u32 != 0x8001_0106 {
                return Err(AudioError::InitFailed(format!("CoInitializeEx failed: {hr:?}")));
            }
            let apartment = ComApartment { initialized: hr.is_ok(), _same_thread: PhantomData };
            let mut xaudio2 = None;
            unsafe { XAudio2CreateWithVersionInfo(&mut xaudio2, 0, XAUDIO2_DEFAULT_PROCESSOR, 0x0A00_0000) }
                .map_err(|e| AudioError::InitFailed(format!("XAudio2Create failed: {e}")))?;
            if xaudio2.is_none() { return Err(AudioError::InitFailed("XAudio2Create returned null".into())); }
            // Establish ownership before subsequent fallible calls, including COM balancing.
            let mut engine = Self {
                xaudio2, mastering_voice: None, source_voice: None,
                pending: VecDeque::with_capacity(XAUDIO2_MAX_QUEUED_BUFFERS as usize),
                mixer: SoftwareMixer::new(DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, 64),
                info: AudioBackendInfo { backend: "XAudio2.9 (Windows native)", sample_rate: DEFAULT_SAMPLE_RATE, channels: DEFAULT_CHANNELS, hardware_dsp_supported: false },
                _apartment: apartment,
            };
            let xaudio2 = engine.xaudio2.as_ref().expect("checked interface");
            unsafe { xaudio2.CreateMasteringVoice(&mut engine.mastering_voice,
                DEFAULT_CHANNELS as u32, DEFAULT_SAMPLE_RATE, 0, None, None,
                windows::Win32::Media::Audio::AudioCategory_GameEffects) }
                .map_err(|e| {
                    // CreateMasteringVoice documents ERROR_NOT_FOUND for a missing
                    // default endpoint. Other errors must not pass as absent hardware.
                    if e.code().0 as u32 == 0x80070490 {
                        AudioError::NoOutputDevice
                    } else {
                        AudioError::InitFailed(format!("CreateMasteringVoice failed: {e}"))
                    }
                })?;
            let wfx = WAVEFORMATEX { wFormatTag: 3, nChannels: DEFAULT_CHANNELS,
                nSamplesPerSec: DEFAULT_SAMPLE_RATE, nAvgBytesPerSec: DEFAULT_SAMPLE_RATE * DEFAULT_CHANNELS as u32 * 4,
                nBlockAlign: DEFAULT_CHANNELS * 4, wBitsPerSample: 32, cbSize: 0 };
            unsafe { xaudio2.CreateSourceVoice(&mut engine.source_voice, &wfx, 0, 2.0, None, None, None) }
                .map_err(|e| AudioError::InitFailed(format!("CreateSourceVoice failed: {e}")))?;
            if engine.mastering_voice.is_none() || engine.source_voice.is_none() {
                return Err(AudioError::InitFailed("XAudio2 returned null voice".into()));
            }
            Ok(engine)
        }

        pub fn start_playback(&self) -> Result<(), AudioError> {
            let voice = self.source_voice.as_ref().ok_or_else(|| AudioError::InitFailed("source voice missing".into()))?;
            unsafe { voice.Start(0, 0) }.map_err(|e| AudioError::InitFailed(format!("SourceVoice::Start: {e}")))
        }

        pub fn playback_state(&mut self) -> Result<PlaybackState, AudioError> {
            let voice = self.source_voice.as_ref().ok_or_else(|| AudioError::InitFailed("source voice missing".into()))?;
            let mut state = XAUDIO2_VOICE_STATE::default();
            unsafe { voice.GetState(&mut state, 0); }
            // No flush/reorder is used: XAudio2 consumes this private FIFO in submission order.
            while self.pending.len() > state.BuffersQueued as usize { self.pending.pop_front(); }
            Ok(PlaybackState { queued_buffers: state.BuffersQueued, samples_played: state.SamplesPlayed })
        }

        pub fn submit_pcm(&mut self, samples: &[f32], end_of_stream: bool) -> Result<(), AudioError> {
            if samples.is_empty() || samples.len() % DEFAULT_CHANNELS as usize != 0
                || samples.iter().any(|s| !s.is_finite()) {
                return Err(AudioError::InvalidFormat("expected complete, finite interleaved f32 frames"));
            }
            let bytes = samples.len().checked_mul(4).filter(|&n| n <= XAUDIO2_MAX_BUFFER_BYTES as usize)
                .ok_or(AudioError::AllocationFailed)?;
            if self.playback_state()?.queued_buffers >= XAUDIO2_MAX_QUEUED_BUFFERS { return Err(AudioError::QueueFull); }
            let mut copy = Vec::new();
            copy.try_reserve_exact(samples.len()).map_err(|_| AudioError::AllocationFailed)?;
            copy.extend_from_slice(samples);
            let data = copy.into_boxed_slice();
            let buffer = XAUDIO2_BUFFER { Flags: if end_of_stream { XAUDIO2_END_OF_STREAM } else { 0 },
                AudioBytes: bytes as u32, pAudioData: data.as_ptr().cast(), ..Default::default() };
            // Pending capacity was reserved at construction; no fallible allocation follows submission.
            unsafe { self.source_voice.as_ref().expect("validated voice").SubmitSourceBuffer(&buffer, None) }
                .map_err(|e| AudioError::InitFailed(format!("SubmitSourceBuffer: {e}")))?;
            self.pending.push_back(data);
            Ok(())
        }

        /// Produce one reusable caller-owned mix block and queue it for real playback.
        pub fn submit_mix_block(&mut self, block: &mut [f32]) -> Result<(), AudioError> {
            if self.mixer.channels() != DEFAULT_CHANNELS || self.mixer.sample_rate() != DEFAULT_SAMPLE_RATE
                || block.is_empty() || block.len() % DEFAULT_CHANNELS as usize != 0 {
                return Err(AudioError::InvalidFormat("mix block must contain complete frames"));
            }
            if self.playback_state()?.queued_buffers >= XAUDIO2_MAX_QUEUED_BUFFERS { return Err(AudioError::QueueFull); }
            let consumed = self.mixer.preview_mix_into(block);
            self.submit_pcm(block, false)?;
            self.mixer.consume_mixed_samples(consumed);
            Ok(())
        }
    }

    impl Drop for NativeAudioEngine {
        fn drop(&mut self) {
            unsafe {
                if let Some(voice) = self.source_voice.take() {
                    let _ = voice.Stop(0, 0);
                    voice.DestroyVoice();
                }
                // DestroyVoice synchronizes with the audio thread before freeing sample data.
                self.pending.clear();
                if let Some(voice) = self.mastering_voice.take() { voice.DestroyVoice(); }
            }
            self.xaudio2.take(); // Release engine before the COM apartment field is dropped.
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use win_xaudio2::NativeAudioEngine;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_mixer_combines_voices_and_clamps() {
        let mut mixer = SoftwareMixer::new(DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, 4);
        let v1 = mixer.create_voice(16).unwrap();
        let v2 = mixer.create_voice(16).unwrap();
        mixer.set_voice_gain(v2, 0.5).unwrap();

        mixer.submit_pcm(v1, &[0.6, -0.8, 0.9, 0.0]).unwrap();
        mixer.submit_pcm(v2, &[0.4, -0.8, 0.8, 0.2]).unwrap();

        let mut out = [0.0f32; 4];
        mixer.mix_into(&mut out);
        assert!((out[0] - 0.8).abs() < 1e-5);
        assert!((out[1] - -1.0).abs() < 1e-5); // clamped
        assert!((out[2] - 1.0).abs() < 1e-5); // clamped
        assert!((out[3] - 0.1).abs() < 1e-5);
        assert_eq!(f32_to_i16(1.5), 32767);
        assert_eq!(f32_to_i16(-1.5), -32767);
    }

    #[test]
    fn scarlett_dsp_packets_are_honestly_rejected() {
        let mixer = SoftwareMixer::new(DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, 2);
        let err = mixer
            .submit_scarlett_dsp_packet("XDspSubmitCommand")
            .expect_err("undocumented DSP packet must not pretend success");
        assert!(matches!(err, AudioError::UnsupportedXboxHardwareDsp(_)));
    }
    #[test]
    fn pcm_rejects_partial_frames_nonfinite_samples_and_overflow() {
        let mut mixer = SoftwareMixer::new(48_000, 2, 1);
        assert!(mixer.create_voice(usize::MAX).is_err());
        let voice = mixer.create_voice(2).unwrap();
        assert!(mixer.submit_pcm(voice, &[0.5]).is_err());
        assert!(mixer.submit_pcm(voice, &[f32::NAN, 0.0]).is_err());
        assert_eq!(mixer.submit_pcm(voice, &[0.25, -0.25, 0.5, -0.5]).unwrap(), 4);
        let mut odd = [9.0; 3];
        mixer.mix_into(&mut odd);
        assert_eq!(odd, [0.25, -0.25, 0.0]);
        let mut next = [0.0; 2];
        mixer.mix_into(&mut next);
        assert_eq!(next, [0.5, -0.5]);
        assert!(SoftwareMixer::new(48_000, 0, 1).create_voice(2).is_err());
    }

    #[test]
    fn paused_voice_preserves_samples_and_destroy_reclaims_slot() {
        let mut mixer = SoftwareMixer::new(48_000, 2, 1);
        let voice = mixer.create_voice(1).unwrap();
        mixer.submit_pcm(voice, &[0.2, 0.4]).unwrap();
        mixer.set_voice_active(voice, false).unwrap();
        let mut out = [1.0; 2];
        mixer.mix_into(&mut out);
        assert_eq!(out, [0.0; 2]);
        mixer.set_voice_active(voice, true).unwrap();
        mixer.mix_into(&mut out);
        assert_eq!(out, [0.2, 0.4]);
        mixer.destroy_voice(voice).unwrap();
        assert!(mixer.submit_pcm(voice, &[0.0; 2]).is_err());
        assert_ne!(mixer.create_voice(1).unwrap(), voice);
        assert_eq!(f32_to_i16(f32::NAN), 0);
    }

    #[test]
    fn mixing_preserves_headroom_and_never_overflows_finite_pcm() {
        let mut mixer = SoftwareMixer::new(48_000, 2, 3);
        let first = mixer.create_voice(300).unwrap();
        let second = mixer.create_voice(300).unwrap();
        let third = mixer.create_voice(300).unwrap();
        mixer.set_voice_gain(first, 4.0).unwrap();
        mixer.set_voice_gain(second, 4.0).unwrap();
        mixer.submit_pcm(first, &[f32::MAX; 600]).unwrap();
        mixer.submit_pcm(second, &[-f32::MAX; 600]).unwrap();
        mixer.submit_pcm(third, &[0.25; 600]).unwrap();
        let mut output = [0.0; 600];
        mixer.mix_into(&mut output);
        assert_eq!(output, [0.25; 600]);
        assert!(mixer.voices.iter().all(|voice| voice.ring.is_empty()));
    }

    #[test]
    fn uncommitted_mix_preserves_samples_for_retry() {
        let mut mixer = SoftwareMixer::new(48_000, 2, 1);
        let voice = mixer.create_voice(2).unwrap();
        mixer.submit_pcm(voice, &[0.25, -0.25, 0.5, -0.5]).unwrap();
        let mut attempt = [0.0; 2];
        let consumed = mixer.preview_mix_into(&mut attempt);
        // A failed backend submission does not commit consumption.
        let mut retry = [0.0; 2];
        assert_eq!(mixer.preview_mix_into(&mut retry), consumed);
        assert_eq!(retry, attempt);
        mixer.consume_mixed_samples(consumed);
        mixer.mix_into(&mut retry);
        assert_eq!(retry, [0.5, -0.5]);
    }

}
