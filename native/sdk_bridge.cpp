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

// -----------------------------------------------------------------------------
// 2. DirectStorage 1.4.0 Native Probe, Staging Budget, Codecs & Live Queue Test
// -----------------------------------------------------------------------------
struct GtaDirectStorageReport {
    uint32_t available;
    uint32_t factory1_available;
    uint32_t core_loaded;
    uint32_t used_fallback_config;
    uint32_t gdeflate_codec_available;
    uint32_t zstd_codec_available;
    uint32_t live_queue_verified;
    uint32_t staging_buffer_mb;
    int32_t factory_hresult;
    int32_t queue_hresult;
};

using PFN_DStorageGetFactory = HRESULT(WINAPI*)(REFIID riid, void** ppv);
using PFN_DStorageSetConfiguration = HRESULT(WINAPI*)(DSTORAGE_CONFIGURATION const* cfg);
using PFN_DStorageSetConfiguration1 = HRESULT(WINAPI*)(DSTORAGE_CONFIGURATION1 const* cfg);
using PFN_DStorageCreateCompressionCodec = HRESULT(WINAPI*)(
    DSTORAGE_COMPRESSION_FORMAT format,
    UINT32 numThreads,
    REFIID riid,
    void** ppv);

static HMODULE load_dll_from_dir(const wchar_t* dir, const wchar_t* dll_name) {
    if (dir && dir[0] != L'\0') {
        std::wstring full(dir);
        if (!full.empty() && full.back() != L'\\' && full.back() != L'/') {
            full.push_back(L'\\');
        }
        full.append(dll_name);
        HMODULE h = LoadLibraryExW(
            full.c_str(),
            nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (h) {
            return h;
        }
    }
    return LoadLibraryExW(dll_name, nullptr, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
}

int32_t gta_ds_probe_and_self_test(
    const uint16_t* game_dir_w,
    void* device_ptr,
    uint32_t staging_mb,
    GtaDirectStorageReport* out_report)
{
    if (!out_report) {
        return E_INVALIDARG;
    }
    std::memset(out_report, 0, sizeof(*out_report));
    out_report->factory_hresult = E_FAIL;
    out_report->queue_hresult = E_NOTIMPL;

    const wchar_t* dir = reinterpret_cast<const wchar_t*>(game_dir_w);
    if (dir && dir[0] != L'\0') {
        AddDllDirectory(dir);
        SetDllDirectoryW(dir);
    }

    // Pre-load dstoragecore.dll before dstorage.dll to prevent E_NOTIMPL when exe & DLLs are separated.
    HMODULE core_mod = load_dll_from_dir(dir, L"dstoragecore.dll");
    out_report->core_loaded = core_mod ? 1u : 0u;

    HMODULE ds_mod = load_dll_from_dir(dir, L"dstorage.dll");
    if (!ds_mod) {
        out_report->factory_hresult = HRESULT_FROM_WIN32(GetLastError());
        if (core_mod) FreeLibrary(core_mod);
        return out_report->factory_hresult;
    }

    auto pfnGetFactory = reinterpret_cast<PFN_DStorageGetFactory>(
        GetProcAddress(ds_mod, "DStorageGetFactory"));
    if (!pfnGetFactory) {
        out_report->factory_hresult = E_NOINTERFACE;
        FreeLibrary(ds_mod);
        if (core_mod) FreeLibrary(core_mod);
        return out_report->factory_hresult;
    }

    IDStorageFactory* factory = nullptr;
    HRESULT hr = pfnGetFactory(__uuidof(IDStorageFactory), reinterpret_cast<void**>(&factory));

    // If default init returns E_NOTIMPL (e.g., storage filter/BypassIO incompatibility),
    // retry once with ForceMappingLayer + DisableBypassIO via DStorageSetConfiguration1/0.
    if (hr == E_NOTIMPL) {
        auto pfnSetCfg1 = reinterpret_cast<PFN_DStorageSetConfiguration1>(
            GetProcAddress(ds_mod, "DStorageSetConfiguration1"));
        if (pfnSetCfg1) {
            DSTORAGE_CONFIGURATION1 cfg1{};
            cfg1.ForceMappingLayer = TRUE;
            cfg1.DisableBypassIO = TRUE;
            cfg1.DisableTelemetry = TRUE;
            cfg1.ForceFileBuffering = TRUE;
            pfnSetCfg1(&cfg1);
            out_report->used_fallback_config = 1;
        } else if (auto pfnSetCfg = reinterpret_cast<PFN_DStorageSetConfiguration>(
                       GetProcAddress(ds_mod, "DStorageSetConfiguration"))) {
            DSTORAGE_CONFIGURATION cfg{};
            cfg.ForceMappingLayer = TRUE;
            cfg.DisableBypassIO = TRUE;
            cfg.DisableTelemetry = TRUE;
            pfnSetCfg(&cfg);
            out_report->used_fallback_config = 1;
        }
        hr = pfnGetFactory(__uuidof(IDStorageFactory), reinterpret_cast<void**>(&factory));
    }

    out_report->factory_hresult = static_cast<int32_t>(hr);
    if (FAILED(hr) || !factory) {
        FreeLibrary(ds_mod);
        if (core_mod) FreeLibrary(core_mod);
        return out_report->factory_hresult;
    }

    out_report->available = 1;

    // Tune staging buffer budget conservatively for target GPU VRAM (e.g., 32 MiB on 8 GB RTX 5060).
    const uint32_t clamped_mb = (staging_mb < 16) ? 16 : ((staging_mb > 256) ? 256 : staging_mb);
    if (SUCCEEDED(factory->SetStagingBufferSize(clamped_mb * 1024u * 1024u))) {
        out_report->staging_buffer_mb = clamped_mb;
    }

    // Check DirectStorage 1.4.0 IDStorageFactory1 support.
    IDStorageFactory1* factory1 = nullptr;
    if (SUCCEEDED(factory->QueryInterface(__uuidof(IDStorageFactory1), reinterpret_cast<void**>(&factory1))) && factory1) {
        out_report->factory1_available = 1;
        factory1->Release();
    }

    // Probe built-in GDeflate & Zstd compression codecs.
    if (auto pfnCodec = reinterpret_cast<PFN_DStorageCreateCompressionCodec>(
            GetProcAddress(ds_mod, "DStorageCreateCompressionCodec"))) {
        IDStorageCompressionCodec* codec = nullptr;
        if (SUCCEEDED(pfnCodec(DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, 0, __uuidof(IDStorageCompressionCodec), reinterpret_cast<void**>(&codec))) && codec) {
            out_report->gdeflate_codec_available = 1;
            codec->Release();
        }
        codec = nullptr;
        if (SUCCEEDED(pfnCodec(DSTORAGE_COMPRESSION_FORMAT_ZSTD, 0, __uuidof(IDStorageCompressionCodec), reinterpret_cast<void**>(&codec))) && codec) {
            out_report->zstd_codec_available = 1;
            codec->Release();
        }
    }

    // Run a real live Memory -> Memory DirectStorage queue & status array round-trip.
    {
        DSTORAGE_QUEUE_DESC qdesc{};
        qdesc.SourceType = DSTORAGE_REQUEST_SOURCE_MEMORY;
        qdesc.Capacity = DSTORAGE_MIN_QUEUE_CAPACITY;
        qdesc.Priority = DSTORAGE_PRIORITY_NORMAL;
        qdesc.Name = "gta-vi-native-self-test";
        qdesc.Device = nullptr; // Memory->Memory request does not consume GPU VRAM

        IDStorageQueue* queue = nullptr;
        HRESULT qhr = factory->CreateQueue(&qdesc, __uuidof(IDStorageQueue), reinterpret_cast<void**>(&queue));
        if (SUCCEEDED(qhr) && queue) {
            IDStorageStatusArray* status = nullptr;
            qhr = factory->CreateStatusArray(1, "gta-vi-native-status", __uuidof(IDStorageStatusArray), reinterpret_cast<void**>(&status));
            if (SUCCEEDED(qhr) && status) {
                static const uint8_t kPayload[64] = {
                    'D','S','1','4','_','G','T','A','V','I','_','N','A','T','I','V',
                    'E','_','V','E','R','I','F','Y','_','0','1','2','3','4','5','6',
                    '7','8','9','A','B','C','D','E','F','_','D','I','R','E','C','T',
                    'S','T','O','R','A','G','E','_','R','T','X','5','0','6','0','!'
                };
                uint8_t dest[64] = {};

                DSTORAGE_REQUEST req{};
                req.Options.CompressionFormat = DSTORAGE_COMPRESSION_FORMAT_NONE;
                req.Options.SourceType = DSTORAGE_REQUEST_SOURCE_MEMORY;
                req.Options.DestinationType = DSTORAGE_REQUEST_DESTINATION_MEMORY;
                req.Source.Memory.Source = kPayload;
                req.Source.Memory.Size = sizeof(kPayload);
                req.Destination.Memory.Buffer = dest;
                req.Destination.Memory.Size = sizeof(dest);
                req.UncompressedSize = sizeof(kPayload);

                queue->EnqueueRequest(&req);
                queue->EnqueueStatus(status, 0);
                queue->Submit();

                // Poll with a bounded timeout (up to 2 seconds) to avoid hanging on broken drivers.
                for (int attempt = 0; attempt < 200; ++attempt) {
                    if (status->IsComplete(0)) {
                        break;
                    }
                    Sleep(10);
                }

                if (status->IsComplete(0)) {
                    qhr = status->GetHResult(0);
                    if (SUCCEEDED(qhr) && std::memcmp(kPayload, dest, sizeof(kPayload)) == 0) {
                        out_report->live_queue_verified = 1;
                    }
                } else {
                    qhr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
                }
                status->Release();
            }
            queue->Release();
        }
        out_report->queue_hresult = static_cast<int32_t>(qhr);
    }

    (void)device_ptr;
    factory->Release();
    FreeLibrary(ds_mod);
    if (core_mod) FreeLibrary(core_mod);
    return S_OK;
}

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
