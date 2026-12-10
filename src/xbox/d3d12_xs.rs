//! Private D3D12.X ABI boundary.
//!
//! Public desktop device IIDs do not validate the calling convention or layouts
//! of D3D12XboxCreateDevice or D3D12ConfigureVirtualMemoryX. Ignoring the supplied
//! adapter, inventing the configuration layout, and recording a budget without
//! applying it cannot implement these services. Their guessed bridges are removed.
//! Desktop device creation and measured adapter budgets live in crate::graphics.
//! D3D12SerializeVersionedRootSignature is a separate public API whose contract
//! must be validated at the importing binary boundary before it is forwarded.

pub mod abi {
    pub fn resolve_symbol(_name: &str) -> Option<usize> { None }
}
