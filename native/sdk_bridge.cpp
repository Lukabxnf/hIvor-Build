// Official SDK C++20 native bridge compiled on Windows x64 (MSVC) against the
// repository's official Microsoft & AMD reference SDK headers:
// - reference/sdk/DirectX-Headers/include/directx/ (d3d12.h, d3dx12.h)
// - reference/sdk/DirectStorage/include/           (dstorage.h, dstorageerr.h)
// - reference/sdk/FidelityFX/api/include/          (ffx_api.h, dx12/ffx_api_dx12.h)
// - reference/sdk/FidelityFX/upscalers/include/    (ffx_upscale.h)
// - reference/sdk/FidelityFX/framegeneration/include/ (ffx_framegeneration.h)
// - reference/sdk/libHttpClient/include/           (httpClient/httpClient.h, httpProvider.h, XAsync.h)

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <unknwn.h>
#include <cstdint>
#include <cstring>
#include <string>

// Official DirectX-Headers (must precede dstorage.h so <d3d12.h> resolves to repo SDK)
#include <d3d12.h>
#include <d3dx12.h>

// Official Microsoft DirectStorage 1.4.0 headers
#include <dstorage.h>
#include <dstorageerr.h>

// Official AMD FidelityFX API headers
#include <ffx_api.h>
#include <dx12/ffx_api_dx12.h>
#include <ffx_upscale.h>
#include <ffx_framegeneration.h>

// Official Microsoft libHttpClient headers (compile-time ABI verification)
#include <XAsync.h>
#include <XTaskQueue.h>
#include <httpClient/httpClient.h>
#include <httpClient/httpProvider.h>

// -----------------------------------------------------------------------------
// Compile-time ABI assertions verifying Rust FFI structs match official headers
// -----------------------------------------------------------------------------
static_assert(DSTORAGE_SDK_VERSION == 400, "Expected DirectStorage 1.4.0 (SDK 400)");
static_assert(sizeof(DSTORAGE_REQUEST_SOURCE_TYPE) == 8, "DSTORAGE_REQUEST_SOURCE_TYPE must be 64-bit");
static_assert(sizeof(DSTORAGE_REQUEST_DESTINATION_TYPE) == 8, "DSTORAGE_REQUEST_DESTINATION_TYPE must be 64-bit");
static_assert(sizeof(XAsyncBlock) == sizeof(void*) * 7, "XAsyncBlock layout mismatch");
static_assert(sizeof(ffxApiHeader) == 16, "ffxApiHeader must be 16 bytes");
static_assert(sizeof(ffxCreateBackendDX12Desc) == 24, "ffxCreateBackendDX12Desc must be 24 bytes");
static_assert(FFX_API_BACKEND_ID_XBOX == 0x02000000u, "FFX_API_BACKEND_ID_XBOX mismatch");
static_assert(FFX_API_RETURN_NO_PROVIDER == 4, "FFX_API_RETURN_NO_PROVIDER mismatch");

extern "C" {

// -----------------------------------------------------------------------------
// 1. DirectX-Headers Extended GPU Capability Probe (CD3DX12FeatureSupport)
// -----------------------------------------------------------------------------
struct GtaD3D12ExtendedCaps {
    uint32_t valid;
    uint32_t wave_ops;
    uint32_t wave_lane_count_min;
    uint32_t wave_lane_count_max;
    uint32_t standard_swizzle_64kb;
    uint32_t sampler_feedback_tier;
    uint32_t vrs_tier;
    uint32_t gpu_upload_heap_supported;
    uint32_t work_graphs_tier;
    uint32_t max_gpu_va_bits_per_resource;
    uint32_t max_gpu_va_bits_per_process;
    uint32_t tight_alignment_tier;
};

int32_t gta_d3d12_probe_extended(void* device_ptr, GtaD3D12ExtendedCaps* out_caps) {
    if (!device_ptr || !out_caps) {
        return E_INVALIDARG;
    }
    std::memset(out_caps, 0, sizeof(*out_caps));
    auto* device = static_cast<ID3D12Device*>(device_ptr);

    CD3DX12FeatureSupport features;
    HRESULT hr = features.Init(device);
    if (FAILED(hr)) {
        return static_cast<int32_t>(hr);
    }

    out_caps->valid = 1;
    out_caps->wave_ops = features.WaveOps() ? 1u : 0u;
    out_caps->wave_lane_count_min = features.WaveLaneCountMin();
    out_caps->wave_lane_count_max = features.WaveLaneCountMax();
    out_caps->standard_swizzle_64kb = features.StandardSwizzle64KBSupported() ? 1u : 0u;
    out_caps->sampler_feedback_tier = static_cast<uint32_t>(features.SamplerFeedbackTier());
    out_caps->vrs_tier = static_cast<uint32_t>(features.VariableShadingRateTier());
    out_caps->gpu_upload_heap_supported = features.GPUUploadHeapSupported() ? 1u : 0u;
#if defined(D3D12_SDK_VERSION) && (D3D12_SDK_VERSION >= 612)
    out_caps->work_graphs_tier = static_cast<uint32_t>(features.WorkGraphsTier());
#else
    out_caps->work_graphs_tier = 0;
#endif
    out_caps->max_gpu_va_bits_per_resource = features.MaxGPUVirtualAddressBitsPerResource();
    out_caps->max_gpu_va_bits_per_process = features.MaxGPUVirtualAddressBitsPerProcess();
#if defined(D3D12_SDK_VERSION) && (D3D12_SDK_VERSION >= 617)
    out_caps->tight_alignment_tier = static_cast<uint32_t>(features.TightAlignmentSupportTier());
#else
    out_caps->tight_alignment_tier = 0;
#endif
    return S_OK;
}

// DirectStorage operations are implemented in dstorage_bridge.cpp using the
// official 1.4.0 interfaces, retained runtime ownership and queue Close on cancel.

// -----------------------------------------------------------------------------
// 3. AMD FidelityFX API Xbox -> DX12 Descriptor Chain Translator
// -----------------------------------------------------------------------------
uint32_t gta_ffx_is_xbox_backend_desc(uint64_t desc_type) {
    return ((desc_type & FFX_API_BACKEND_MASK) == FFX_API_BACKEND_ID_XBOX) ? 1u : 0u;
}

uint32_t gta_ffx_init_dx12_backend_desc(void* out_desc_24b, void* d3d12_device, void* p_next) {
    if (!out_desc_24b || !d3d12_device) {
        return FFX_API_RETURN_ERROR_PARAMETER;
    }
    auto* desc = static_cast<ffxCreateBackendDX12Desc*>(out_desc_24b);
    desc->header.type = FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12;
    desc->header.pNext = static_cast<ffxApiHeader*>(p_next);
    desc->device = static_cast<ID3D12Device*>(d3d12_device);
    return FFX_API_RETURN_OK;
}

} // extern "C"

#endif // _WIN32
