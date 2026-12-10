//! Runtime x86-64 CPU capability & ISA safety detection.
//!
//! Ensures the runtime detects and respects host ISA limits (such as Intel Xeon Broadwell,
//! which supports SSE4.2, AVX, AVX2, FMA, BMI1, BMI2, F16C, POPCNT, and does NOT support AVX-512)
//! without ever executing unsupported vector instructions.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuProfile {
    pub arch: &'static str,
    pub logical_cores: usize,
    pub sse42: bool,
    pub popcnt: bool,
    pub avx: bool,
    pub avx2: bool,
    pub fma: bool,
    pub bmi1: bool,
    pub bmi2: bool,
    pub f16c: bool,
    pub avx512f: bool,
}

impl CpuProfile {
    pub fn detect() -> Self {
        let logical_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);

        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            Self {
                arch: std::env::consts::ARCH,
                logical_cores,
                sse42: std::is_x86_feature_detected!("sse4.2"),
                popcnt: std::is_x86_feature_detected!("popcnt"),
                avx: std::is_x86_feature_detected!("avx"),
                avx2: std::is_x86_feature_detected!("avx2"),
                fma: std::is_x86_feature_detected!("fma"),
                bmi1: std::is_x86_feature_detected!("bmi1"),
                bmi2: std::is_x86_feature_detected!("bmi2"),
                f16c: std::is_x86_feature_detected!("f16c"),
                avx512f: std::is_x86_feature_detected!("avx512f"),
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            Self {
                arch: std::env::consts::ARCH,
                logical_cores,
                sse42: false,
                popcnt: false,
                avx: false,
                avx2: false,
                fma: false,
                bmi1: false,
                bmi2: false,
                f16c: false,
                avx512f: false,
            }
        }
    }

    /// True if host CPU satisfies the baseline x86-64-v3 / Broadwell / Zen 2 instruction set
    /// (SSE4.2 + AVX2 + FMA + BMI1 + BMI2 + F16C + POPCNT) without requiring AVX-512.
    pub fn meets_broadwell_v3_baseline(&self) -> bool {
        self.sse42 && self.popcnt && self.avx && self.avx2 && self.fma && self.bmi1 && self.bmi2 && self.f16c
    }

    /// Recommended streaming I/O worker thread count scaled safely to the host CPU.
    pub fn recommended_streaming_workers(&self) -> usize {
        (self.logical_cores / 2).clamp(2, 8)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "arch={}, threads={}, SSE4.2={}, AVX2={}, FMA={}, BMI1/2={}/{}, F16C={}, AVX-512={} (Broadwell/x86-64-v3 safe={})",
            self.arch,
            self.logical_cores,
            self.sse42,
            self.avx2,
            self.fma,
            self.bmi1,
            self.bmi2,
            self.f16c,
            self.avx512f,
            self.meets_broadwell_v3_baseline()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_profile_detects_safely_and_scales_workers() {
        let cpu = CpuProfile::detect();
        assert!(cpu.logical_cores >= 1);
        let workers = cpu.recommended_streaming_workers();
        assert!((2..=8).contains(&workers));
        assert!(cpu.summary_line().contains("AVX-512="));
    }

    #[test]
    fn broadwell_profile_meets_v3_without_avx512() {
        let broadwell = CpuProfile {
            arch: "x86_64",
            logical_cores: 16,
            sse42: true,
            popcnt: true,
            avx: true,
            avx2: true,
            fma: true,
            bmi1: true,
            bmi2: true,
            f16c: true,
            avx512f: false,
        };
        assert!(broadwell.meets_broadwell_v3_baseline());
        assert_eq!(broadwell.recommended_streaming_workers(), 8);
    }
}
