//! Private XMem ABI boundary.
//!
//! No authorized definition of this executable's XALLOC_ATTRIBUTES, allocation
//! hooks, page IDs, transfer operations or working-set structure is supplied.
//! Guessed bitfields and memcpy-as-XMemTransferMemory have therefore been removed
//! from import resolution. Desktop allocations, alignment, section aliasing and
//! checked page lifetimes are implemented and tested in crate::memory using its
//! project-owned Rust interface. They do not claim console ABI equivalence.

pub mod abi {
    pub fn resolve_symbol(_name: &str) -> Option<usize> { None }
}
