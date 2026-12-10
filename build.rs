#[cfg(windows)]
use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_native_sdk_bridge)");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
    {
        // The final executable, rather than the linked library, must export these.
        println!("cargo:rustc-link-arg-bin=hIvor=/EXPORT:D3D12SDKVersion,DATA");
        println!("cargo:rustc-link-arg-bin=hIvor=/EXPORT:D3D12SDKPath,DATA");
        println!("cargo:rustc-link-arg-bin=hIvor=/DELAYLOAD:d3d12.dll");
        println!("cargo:rustc-link-arg-bin=hIvor=/DELAYLOAD:winmm.dll");
        println!("cargo:rustc-link-arg-bin=hIvor=delayimp.lib");
    }
    println!("cargo:rerun-if-changed=native/sdk_bridge.cpp");
    println!("cargo:rerun-if-changed=reference/sdk/DirectX-Headers/include/directx/d3d12.h");
    println!("cargo:rerun-if-changed=reference/sdk/DirectX-Headers/include/directx/d3dx12.h");
    println!("cargo:rerun-if-changed=reference/sdk/DirectStorage/include/dstorage.h");
    println!("cargo:rerun-if-changed=reference/sdk/FidelityFX/api/include/ffx_api.h");
    println!("cargo:rerun-if-changed=reference/sdk/libHttpClient/Include/httpClient/httpClient.h");

    #[cfg(windows)]
    compile_native_sdk_bridge();
}

#[cfg(windows)]
fn compile_native_sdk_bridge() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    let bridge_cpp = Path::new("native/sdk_bridge.cpp");
    let dx_headers = Path::new("reference/sdk/DirectX-Headers/include/directx");
    let ds_headers = Path::new("reference/sdk/DirectStorage/include");
    let ffx_api = Path::new("reference/sdk/FidelityFX/api/include");
    let ffx_upscale = Path::new("reference/sdk/FidelityFX/upscalers/include");
    let ffx_fg = Path::new("reference/sdk/FidelityFX/framegeneration/include");
    let http_headers = Path::new("reference/sdk/libHttpClient/Include");

    if !bridge_cpp.is_file()
        || !dx_headers.is_dir()
        || !ds_headers.is_dir()
        || !ffx_api.is_dir()
        || !http_headers.is_dir()
    {
        println!(
            "cargo:warning=Official SDK headers not all present; skipping native/sdk_bridge.cpp compilation"
        );
        return;
    }

    let mut build = cc::Build::new();
    build
        .cpp(true)
        .file(bridge_cpp)
        .include(dx_headers)
        .include("reference/sdk/DirectX-Headers/include")
        .include(ds_headers)
        .include(ffx_api)
        .include(ffx_upscale)
        .include(ffx_fg)
        .include(http_headers)
        .define("WIN32_LEAN_AND_MEAN", None)
        .define("NOMINMAX", None)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .warnings(false);

    if build.get_compiler().is_like_msvc() {
        build.flag("/std:c++20").flag("/EHsc");
    } else {
        build.flag("-std=c++20");
    }

    build.compile("gta_vi_sdk_bridge");
    println!("cargo:rustc-cfg=has_native_sdk_bridge");
}
