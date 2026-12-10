//! Xbox Scarlett platform interface layer translated onto native Windows x64 APIs:
//! - `xmem`: `xmem.dll` (12 symbols — XALLOC_ATTRIBUTES, OS shared-memory scatter-gather, hooks)
//! - `d3d12_xs`: `d3d12_xs.dll` (3 symbols — shared D3D12 device, virtual memory budget, root sig)
//! - `xg_xs`: `xg_xs.dll` (2 symbols — texture address computer, BCn mip layouts, 64KB Morton swizzle)
//! - `bvh_builder`: `XboxBvhBuilder.dll` (7 symbols — 30/64-bit Morton BVH, DXR 1.1 dispatch)
//! - `ffx`: `amd_fidelityfx_loader_xbox.dll` (4 symbols — FidelityFX context/dispatch/query ABI)
//! - `dstorage`: `XCRDAPI.dll` (1 symbol — DirectStorage factory, priority queue, software fallback)
//! - `audio_xbox`: `AcpHal.dll`, `xapu.dll`, `chad.dll` (19 symbols — APU heap, SHAPE contexts, rings)
//! - `http_client`: `libHttpClient.GDK.dll` (38 symbols — independent WinHTTP-backed C API)
//! - `bink2`: `Bink2Scarlett.dll` (23 symbols — provenance-checked RAD Bink2 guard)

pub mod audio_xbox;
pub mod bink2;
pub mod bvh_builder;
pub mod d3d12_xs;
pub mod dstorage;
pub mod ffx;
pub mod http_client;
pub mod xg_xs;
pub mod xmem;

/// Resolve a C ABI entry point exported by our independent Xbox platform compatibility layer.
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
