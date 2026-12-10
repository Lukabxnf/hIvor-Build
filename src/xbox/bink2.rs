//! Static dependency screening for a possible licensed desktop Bink decoder.
//! Passing the PE import screen does not establish vendor authenticity, licensing,
//! console ABI equivalence or a working video path. No decoder is loaded here.

use crate::streaming::verify_dll_independence;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bink2ProbeStatus {
    IndependentCandidateFound(PathBuf),
    RejectedTainted { path: PathBuf, reason: String },
    Missing,
}

/// Inspect candidate `bink2w64.dll` locations without executing `DllMain`.
pub fn probe_clean_bink2(search_dirs: &[&Path]) -> Bink2ProbeStatus {
    for dir in search_dirs {
        let candidate = dir.join("bink2w64.dll");
        if candidate.is_file() {
            return match verify_dll_independence(&candidate) {
                Ok(()) => Bink2ProbeStatus::IndependentCandidateFound(candidate),
                Err(reason) => Bink2ProbeStatus::RejectedTainted {
                    path: candidate,
                    reason,
                },
            };
        }
    }
    Bink2ProbeStatus::Missing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_bink2_is_reported_honestly() {
        let tmp = std::env::temp_dir().join("gta_vi_no_bink2_here");
        assert_eq!(probe_clean_bink2(&[tmp.as_path()]), Bink2ProbeStatus::Missing);
    }
}
