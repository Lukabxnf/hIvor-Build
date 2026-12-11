//! Private XMem ABI boundary.
//!
//! The original PE export __XMemAllocationHooks__ has two executable slots.
//! Native fixture-tested XMemAlloc, XMemFree, and default desktop heap
//! operations are implemented in native/xmem_bridge but are NOT shipped as
//! a complete Xbox module: physical-page ownership, virtual allocation, GPU
//! visibility, and working-set structure still lack full integration.
//! Guessed bitfields and memcpy-as-XMemTransferMemory have therefore been removed
//! from import resolution. Desktop allocations, alignment, section aliasing and
//! checked page lifetimes are implemented and tested in crate::memory using its
//! project-owned Rust interface. They do not claim console ABI equivalence.

pub mod abi {
    pub fn resolve_symbol(_name: &str) -> Option<usize> { None }
}
