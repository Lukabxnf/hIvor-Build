//! Compiles D3D12 Memory Allocator and the layer's two C functions over it (`d3d12ma/`), for
//! `src/texheap.rs`. Only a Windows target has D3D12.

fn main() {
    println!("cargo:rerun-if-changed=d3d12ma");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let sdk = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../../../sdk");
    let d3d12ma = sdk.join("D3D12MemoryAllocator");
    println!("cargo:rerun-if-changed={}", d3d12ma.display());
    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .include(d3d12ma.join("include"))
        .include(sdk.join("DirectX-Headers/include/directx"))
        .include(sdk.join("DirectX-Headers/include"))
        .file(d3d12ma.join("src/D3D12MemAlloc.cpp"))
        .file("d3d12ma/shim.cpp")
        .warnings(false)
        .compile("larp_d3d12ma");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        println!("cargo:rustc-link-lib=uuid");
    }
}
