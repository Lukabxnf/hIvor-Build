//! Desktop subsystems and boundaries for imports named in the original inventory.
//! Public desktop APIs are implemented using official SDKs; missing console ABI
//! definitions are explicit unresolved imports. An export name is not evidence of
//! equivalent data layouts, semantics or a working game runtime.

pub mod audio_xbox;
pub mod bink2;
pub mod bvh_builder;
pub mod d3d12_xs;
pub mod dstorage;
pub mod ffx;
pub mod http_client;
pub mod xg_xs;
pub mod xmem;

/// Resolve only a provided implementation; the loader still validates the import contract.
pub fn resolve_xbox_symbol(dll_lower: &str, symbol_name: &str) -> Option<usize> {
    match dll_lower {
        "xmem.dll" => xmem::abi::resolve_symbol(symbol_name),
        "d3d12_xs.dll" => d3d12_xs::abi::resolve_symbol(symbol_name),
        "xg_xs.dll" => xg_xs::abi::resolve_symbol(symbol_name),
        "amd_fidelityfx_loader_xbox.dll" => ffx::abi::resolve_symbol(symbol_name),
        "xcrdapi.dll" => dstorage::abi::resolve_symbol(symbol_name),
        "acphal.dll" | "xapu.dll" | "chad.dll" => {
            audio_xbox::abi::resolve_symbol(dll_lower, symbol_name)
        }
        "libhttpclient.gdk.dll" => http_client::abi::resolve_symbol(symbol_name),
        _ => None,
    }
}
