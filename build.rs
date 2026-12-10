#[cfg(windows)]
use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_native_sdk_bridge)");
    for path in [
        "native", "reference/sdk/DirectX-Headers", "reference/sdk/DirectXTex",
        "reference/sdk/DirectXMath", "reference/sdk/D3D12MemoryAllocator",
        "reference/sdk/DirectStorage/include", "reference/sdk/FidelityFX/api/include",
        "reference/sdk/FidelityFX/upscalers/include", "reference/sdk/FidelityFX/framegeneration/include",
        "reference/sdk/libHttpClient/Include",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    #[cfg(windows)]
    compile_native_sdk_bridge();
}

#[cfg(windows)]
fn native_build() -> cc::Build {
    let mut build = cc::Build::new();
    build.cpp(true)
        .include("native")
        .include("reference/sdk/DirectX-Headers/include/directx")
        .include("reference/sdk/DirectX-Headers/include")
        .include("reference/sdk/DirectXTex/DirectXTex")
        .include("reference/sdk/DirectXMath/Inc")
        .include("reference/sdk/D3D12MemoryAllocator/include")
        .include("reference/sdk/DirectStorage/include")
        .include("reference/sdk/FidelityFX/api/include")
        .include("reference/sdk/FidelityFX/upscalers/include")
        .include("reference/sdk/FidelityFX/framegeneration/include")
        .include("reference/sdk/libHttpClient/Include")
        .define("WIN32_LEAN_AND_MEAN", None)
        .define("NOMINMAX", None)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .define("_WIN32_WINNT", "0x0A00")
        .define("USING_DIRECTX_HEADERS", None)
        .define("D3D12MA_USING_DIRECTX_HEADERS", None);
    if build.get_compiler().is_like_msvc() {
        build.flag("/std:c++20").flag("/EHsc").flag("/utf-8").flag("/Zc:__cplusplus");
        // Default x64 SSE2 baseline: no /arch:AVX512 or build-host CPU tuning.
    } else {
        build.flag("-std=c++20");
    }
    build
}

#[cfg(windows)]
fn compile_native_sdk_bridge() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64")
    {
        return;
    }
    // Upstream DirectXTex CPU and DX12 source set (without optional DX11 GPU
    // compressors, tools or proprietary console extensions). This is linked code,
    // not merely an include-path check.
    let texture_sources = [
        "BC.cpp", "BC4BC5.cpp", "BC6HBC7.cpp", "DirectXTexCompress.cpp",
        "DirectXTexConvert.cpp", "DirectXTexDDS.cpp", "DirectXTexHDR.cpp",
        "DirectXTexImage.cpp", "DirectXTexMipmaps.cpp", "DirectXTexMisc.cpp",
        "DirectXTexNormalMaps.cpp", "DirectXTexPMAlpha.cpp", "DirectXTexResize.cpp",
        "DirectXTexTGA.cpp", "DirectXTexUtil.cpp", "DirectXTexFlipRotate.cpp",
        "DirectXTexWIC.cpp", "DirectXTexD3D12.cpp",
    ];
    let mut upstream = native_build();
    upstream.warnings(false);
    for source in texture_sources {
        let file = Path::new("reference/sdk/DirectXTex/DirectXTex").join(source);
        assert!(file.is_file(), "Missing official SDK source: {}", file.display());
        upstream.file(file);
    }
    upstream.file("reference/sdk/D3D12MemoryAllocator/src/D3D12MemAlloc.cpp")
        .file("reference/sdk/DirectX-Headers/src/dxguids.cpp");
    // Compile bridges first so static-library ordering also works with clang-cl.
    native_build()
        .file("native/sdk_bridge.cpp")
        .file("native/d3d12ma_bridge.cpp")
        .file("native/directxtex_bridge.cpp")
        .file("native/dstorage_bridge.cpp")
        .file("native/ffx_bridge.cpp")
        .compile("gta_vi_sdk_bridge");
    upstream.compile("gta_vi_official_graphics");
    for library in ["d3d12", "dxgi", "dxguid", "windowscodecs", "ole32"] {
        println!("cargo:rustc-link-lib={library}");
    }
    println!("cargo:rustc-cfg=has_native_sdk_bridge");
}
