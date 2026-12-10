//! Private console audio ABI boundary.
//!
//! The supplied public SDKs do not define AcpHal/SHAPE handles, XApu command
//! packets, or XDsp sessions for this executable. The former fixed handle 0x1000,
//! successful empty heap creation and fabricated ping completion were not audio
//! implementations and have been removed. Desktop playback lives in crate::audio;
//! aligned host buffers live in crate::memory. No console export is bound without
//! an authorized versioned contract and a corresponding implementation.

pub mod abi {
    pub fn resolve_symbol(_dll_lower: &str, _name: &str) -> Option<usize> { None }
}
