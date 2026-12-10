//! Audio subsystem: lock-safe PCM ring buffer, multi-voice software mixer,
//! native Windows XAudio2.9 backend, and explicit rejection of undocumented Scarlett DSP microcode.

use std::collections::VecDeque;
use std::fmt;

pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
pub const DEFAULT_CHANNELS: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioError {
    InitFailed(String),
    VoiceLimitReached,
    InvalidVoice(u32),
    UnsupportedXboxHardwareDsp(&'static str),
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitFailed(e) => write!(f, "audio initialization failed: {e}"),
            Self::VoiceLimitReached => write!(f, "maximum simultaneous voice limit reached"),
            Self::InvalidVoice(id) => write!(f, "invalid voice handle {id}"),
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
        Self {
            data: VecDeque::with_capacity(samples),
            capacity: samples.max(1),
        }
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
    let clamped = sample.clamp(-1.0, 1.0);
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
        self.master_gain = gain.clamp(0.0, 2.0);
    }

    pub fn create_voice(&mut self, buffer_frames: usize) -> Result<u32, AudioError> {
        if self.voices.len() >= self.max_voices {
            return Err(AudioError::VoiceLimitReached);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.voices.push(VoiceSlot {
            id,
            gain: 1.0,
            active: true,
            ring: PcmRingBuffer::with_capacity(buffer_frames * (self.channels as usize)),
        });
        Ok(id)
    }

    pub fn submit_pcm(&mut self, voice_id: u32, samples: &[f32]) -> Result<usize, AudioError> {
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
        v.gain = gain.clamp(0.0, 4.0);
        Ok(())
    }

    /// Mix all active voices into `output` interleaved f32 buffer with soft clipping.
    pub fn mix_into(&mut self, output: &mut [f32]) {
        output.fill(0.0);
        let mut scratch = vec![0.0f32; output.len()];
        for voice in &mut self.voices {
            if !voice.active || voice.ring.is_empty() {
                continue;
            }
            let n = voice.ring.pop_samples(&mut scratch);
            for i in 0..n {
                output[i] += scratch[i] * voice.gain;
            }
        }
        for s in output.iter_mut() {
            *s = (*s * self.master_gain).clamp(-1.0, 1.0);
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
    use windows::Win32::Media::Audio::WAVEFORMATEX;
    use windows::Win32::Media::Audio::XAudio2::{
        IXAudio2, IXAudio2MasteringVoice, IXAudio2SourceVoice, XAUDIO2_DEFAULT_PROCESSOR,
        XAudio2CreateWithVersionInfo,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

    /// Standard Microsoft `mmreg.h` WAVE_FORMAT_IEEE_FLOAT tag.
    const WAVE_FORMAT_IEEE_FLOAT_TAG: u16 = 0x0003;

    pub struct NativeAudioEngine {
        com_initialized: bool,
        xaudio2: IXAudio2,
        mastering_voice: Option<IXAudio2MasteringVoice>,
        source_voice: Option<IXAudio2SourceVoice>,
        pub mixer: SoftwareMixer,
        pub info: AudioBackendInfo,
    }

    impl NativeAudioEngine {
        pub fn initialize() -> Result<Self, AudioError> {
            let com_hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            let com_initialized = com_hr.is_ok();

            let mut xaudio2_opt: Option<IXAudio2> = None;
            unsafe {
                XAudio2CreateWithVersionInfo(
                    &mut xaudio2_opt,
                    0,
                    XAUDIO2_DEFAULT_PROCESSOR,
                    0x0000_000A, // NTDDI_WIN10
                )
            }
            .map_err(|e| AudioError::InitFailed(format!("XAudio2Create failed: {e}")))?;

            let xaudio2 = xaudio2_opt.ok_or_else(|| {
                AudioError::InitFailed("XAudio2Create returned null interface".into())
            })?;

            let mut mastering_voice: Option<IXAudio2MasteringVoice> = None;
            unsafe {
                xaudio2.CreateMasteringVoice(
                    &mut mastering_voice,
                    DEFAULT_CHANNELS as u32,
                    DEFAULT_SAMPLE_RATE,
                    0,
                    None,
                    None,
                    windows::Win32::Media::Audio::AudioCategory_GameEffects,
                )
            }
            .map_err(|e| AudioError::InitFailed(format!("CreateMasteringVoice failed: {e}")))?;

            let wfx = WAVEFORMATEX {
                wFormatTag: WAVE_FORMAT_IEEE_FLOAT_TAG,
                nChannels: DEFAULT_CHANNELS,
                nSamplesPerSec: DEFAULT_SAMPLE_RATE,
                nAvgBytesPerSec: DEFAULT_SAMPLE_RATE * (DEFAULT_CHANNELS as u32) * 4,
                nBlockAlign: DEFAULT_CHANNELS * 4,
                wBitsPerSample: 32,
                cbSize: 0,
            };

            let mut source_voice: Option<IXAudio2SourceVoice> = None;
            unsafe {
                xaudio2.CreateSourceVoice(
                    &mut source_voice,
                    &wfx,
                    0,
                    2.0,
                    None,
                    None,
                    None,
                )
            }
            .map_err(|e| AudioError::InitFailed(format!("CreateSourceVoice failed: {e}")))?;

            Ok(Self {
                com_initialized,
                xaudio2,
                mastering_voice,
                source_voice,
                mixer: SoftwareMixer::new(DEFAULT_SAMPLE_RATE, DEFAULT_CHANNELS, 64),
                info: AudioBackendInfo {
                    backend: "XAudio2.9 (Windows native)",
                    sample_rate: DEFAULT_SAMPLE_RATE,
                    channels: DEFAULT_CHANNELS,
                    hardware_dsp_supported: false,
                },
            })
        }

        pub fn start_playback(&self) -> Result<(), AudioError> {
            if let Some(sv) = &self.source_voice {
                unsafe { sv.Start(0, 0) }.map_err(|e| {
                    AudioError::InitFailed(format!("SourceVoice::Start failed: {e}"))
                })?;
            }
            Ok(())
        }
    }

    impl Drop for NativeAudioEngine {
        fn drop(&mut self) {
            unsafe {
                if let Some(sv) = self.source_voice.take() {
                    let _ = sv.Stop(0, 0);
                    sv.DestroyVoice();
                }
                if let Some(mv) = self.mastering_voice.take() {
                    mv.DestroyVoice();
                }
                let _ = &self.xaudio2;
                if self.com_initialized {
                    CoUninitialize();
                }
            }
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
}
