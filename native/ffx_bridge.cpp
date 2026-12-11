#include "gta_native_bridge.h"
#include <windows.h>
#include <d3d12.h>
#include <d3dx12.h>
#include <dx12/ffx_api_dx12.h>
#define PLATFORM_WINDOWS 1
#include <ffx_api_loader.h>
#include <ffx_upscale.h>
#include <wrl/client.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

using Microsoft::WRL::ComPtr;
static_assert(sizeof(GtaFfxSelfTestReport) == 64, "C/Rust FFX report ABI");
static_assert(sizeof(ffxFunctions) == 5 * sizeof(void*), "Official desktop API table ABI");

namespace {
constexpr UINT render_size = 64;
constexpr UINT output_size = 128;
// The SDK's fsr3/include/ffx_fsr3upscaler.h and provider constructor identify
// this exact FSR 3.1.6 provider. Never allow selection of the default FSR 4 path.
constexpr uint64_t fsr3_version = 0xF5A5CA1E00C01006ULL;

void trace(const char* step) {
    if (GetEnvironmentVariableW(L"HIVORBUILD_TRACE", nullptr, 0)) {
        std::fprintf(stderr, "[TRACE] FidelityFX: %s\n", step);
        std::fflush(stderr);
    }
}

void ffx_message(uint32_t type, const wchar_t* message) {
    if (!message) return;
    char text[2048]{};
    if (WideCharToMultiByte(CP_UTF8, 0, message, -1, text, sizeof(text), nullptr, nullptr)) {
        std::fprintf(stderr, "[FFX:%u] %s\n", type, text);
        std::fflush(stderr);
    }
}

struct GpuTest {
    const ffxFunctions* api;
    ComPtr<ID3D12Device> device;
    ComPtr<ID3D12CommandQueue> queue;
    ComPtr<ID3D12CommandAllocator> allocator;
    ComPtr<ID3D12GraphicsCommandList> commands;
    ComPtr<ID3D12Fence> fence;
    std::array<ComPtr<ID3D12Resource>, 5> textures;
    std::array<ComPtr<ID3D12Resource>, 5> uploads;
    ComPtr<ID3D12Resource> readback;
    HANDLE event = nullptr;
    ffxContext context = nullptr;
    ffxCreateContextDescUpscale create{};
    ffxCreateBackendDX12Desc backend{};
    ffxCreateContextDescUpscaleVersion api_version{};
    ffxOverrideVersion version_override{};
    bool safe_to_release = true;

    GpuTest(ID3D12Device* supplied, const ffxFunctions* functions) : api(functions), device(supplied) {}
    ~GpuTest() {
        (void)destroy_context();
        if (event) CloseHandle(event);
    }

    ffxReturnCode_t destroy_context() {
        if (!context) return FFX_API_RETURN_OK;
        // The official FSR 3 provider deallocates its context without clearing
        // *context. It may also return after partially destroying resources.
        // Consume our ownership before the call so cleanup cannot repeat either
        // a successful destroy or a failed, partially completed destroy.
        ffxContext owned = context;
        context = nullptr;
        trace("destroy official FSR 3 context");
        return api->DestroyContext(&owned, nullptr);
    }

    HRESULT drain(UINT64 value) {
        HRESULT hr = queue->Signal(fence.Get(), value);
        if (FAILED(hr)) {
            // If a signal fails without device removal, the last command may
            // still be using every resource. Retain this entire owner until
            // process exit instead of freeing live GPU memory on the error path.
            safe_to_release = FAILED(device->GetDeviceRemovedReason());
            return hr;
        }
        const bool event_registered = SUCCEEDED(fence->SetEventOnCompletion(value, event));
        for (;;) {
            const UINT64 completed = fence->GetCompletedValue();
            if (completed == UINT64_MAX) {
                hr = device->GetDeviceRemovedReason();
                return FAILED(hr) ? hr : DXGI_ERROR_DEVICE_REMOVED;
            }
            if (completed >= value) return S_OK;
            hr = device->GetDeviceRemovedReason();
            if (FAILED(hr)) return hr;
            // An event registration/wait failure must not release in-flight
            // work. Fence polling still establishes completion. The outer test
            // process watchdog handles a GPU which neither completes nor resets.
            if (!event_registered || WaitForSingleObject(event, 1000) == WAIT_FAILED) Sleep(1);
        }
    }
};

HRESULT make_buffer(GpuTest& test, UINT64 bytes, D3D12_HEAP_TYPE heap_type,
    D3D12_RESOURCE_STATES state, ComPtr<ID3D12Resource>& result) {
    const auto heap = CD3DX12_HEAP_PROPERTIES(heap_type);
    const auto desc = CD3DX12_RESOURCE_DESC::Buffer(bytes);
    return test.device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE,
        &desc, state, nullptr, IID_PPV_ARGS(&result));
}

HRESULT upload_texture(GpuTest& test, size_t index, UINT size, DXGI_FORMAT format,
    UINT channels, const std::vector<float>& pixels, bool output = false) {
    const auto heap = CD3DX12_HEAP_PROPERTIES(D3D12_HEAP_TYPE_DEFAULT);
    const auto desc = CD3DX12_RESOURCE_DESC::Tex2D(format, size, size, 1, 1, 1, 0,
        output ? D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS : D3D12_RESOURCE_FLAG_NONE);
    HRESULT hr = test.device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE,
        &desc, D3D12_RESOURCE_STATE_COPY_DEST, nullptr, IID_PPV_ARGS(&test.textures[index]));
    if (FAILED(hr)) return hr;
    const UINT64 bytes = GetRequiredIntermediateSize(test.textures[index].Get(), 0, 1);
    hr = make_buffer(test, bytes, D3D12_HEAP_TYPE_UPLOAD, D3D12_RESOURCE_STATE_GENERIC_READ, test.uploads[index]);
    if (FAILED(hr)) return hr;
    D3D12_SUBRESOURCE_DATA data{};
    data.pData = pixels.data();
    data.RowPitch = static_cast<LONG_PTR>(size * channels * sizeof(float));
    data.SlicePitch = data.RowPitch * size;
    if (!UpdateSubresources(test.commands.Get(), test.textures[index].Get(),
        test.uploads[index].Get(), 0, 0, 1, &data)) return E_FAIL;
    const auto barrier = CD3DX12_RESOURCE_BARRIER::Transition(test.textures[index].Get(),
        D3D12_RESOURCE_STATE_COPY_DEST,
        output ? D3D12_RESOURCE_STATE_UNORDERED_ACCESS : D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE);
    test.commands->ResourceBarrier(1, &barrier);
    return S_OK;
}

HRESULT run(GpuTest& test, GtaFfxSelfTestReport& report) {
    report.stage = 1;
    D3D12_FEATURE_DATA_SHADER_MODEL shader{};
    HRESULT hr = E_INVALIDARG;
    // Older D3D12 runtimes reject an unrecognized requested shader-model enum.
    // Probe down to a recognized model before deciding whether FSR is supported.
    for (const auto model : {D3D_SHADER_MODEL_6_6, D3D_SHADER_MODEL_6_5,
             D3D_SHADER_MODEL_6_4, D3D_SHADER_MODEL_6_3, D3D_SHADER_MODEL_6_2,
             D3D_SHADER_MODEL_6_1, D3D_SHADER_MODEL_6_0, D3D_SHADER_MODEL_5_1}) {
        shader.HighestShaderModel = model;
        hr = test.device->CheckFeatureSupport(D3D12_FEATURE_SHADER_MODEL, &shader, sizeof(shader));
        if (hr != E_INVALIDARG) break;
    }
    if (FAILED(hr)) return hr;
    D3D12_FEATURE_DATA_D3D12_OPTIONS1 wave{};
    hr = test.device->CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS1, &wave, sizeof(wave));
    if (FAILED(hr)) return hr;
    report.shader_model = shader.HighestShaderModel;
    report.wave_ops = wave.WaveOps ? 1 : 0;
    report.wave_lane_min = wave.WaveLaneCountMin;
    report.wave_lane_max = wave.WaveLaneCountMax;
    // A lower reported lane count alone does not reject this provider. Keep
    // actual context creation, dispatch and GPU readback as the verification.
    if (shader.HighestShaderModel < D3D_SHADER_MODEL_6_2 || !wave.WaveOps) return DXGI_ERROR_UNSUPPORTED;
    D3D12_FEATURE_DATA_FORMAT_SUPPORT typed_uav{};
    typed_uav.Format = DXGI_FORMAT_R16G16B16A16_UNORM;
    hr = test.device->CheckFeatureSupport(D3D12_FEATURE_FORMAT_SUPPORT, &typed_uav, sizeof(typed_uav));
    if (FAILED(hr)) return hr;
    if (!(typed_uav.Support2 & D3D12_FORMAT_SUPPORT2_UAV_TYPED_LOAD) ||
        !(typed_uav.Support2 & D3D12_FORMAT_SUPPORT2_UAV_TYPED_STORE)) return DXGI_ERROR_UNSUPPORTED;

    report.stage = 2;
    trace("query packaged upscaler versions");
    ffxQueryDescGetVersions versions{};
    versions.header.type = FFX_API_QUERY_DESC_TYPE_GET_VERSIONS;
    versions.createDescType = FFX_API_CREATE_CONTEXT_DESC_TYPE_UPSCALE;
    versions.device = test.device.Get();
    versions.outputCount = &report.provider_count;
    report.ffx_return_code = test.api->Query(nullptr, &versions.header);
    if (report.ffx_return_code != FFX_API_RETURN_OK) return E_FAIL;
    if (!report.provider_count || report.provider_count > 64) return E_NOINTERFACE;
    std::vector<uint64_t> ids(static_cast<size_t>(report.provider_count));
    std::vector<const char*> names(static_cast<size_t>(report.provider_count));
    versions.versionIds = ids.data();
    versions.versionNames = names.data();
    report.ffx_return_code = test.api->Query(nullptr, &versions.header);
    if (report.ffx_return_code != FFX_API_RETURN_OK || report.provider_count > ids.size()) return E_FAIL;
    bool found = false;
    for (size_t i = 0; i < report.provider_count; ++i) {
        if (GetEnvironmentVariableW(L"HIVORBUILD_TRACE", nullptr, 0)) {
            std::fprintf(stderr, "[TRACE] FidelityFX provider: 0x%016llX %s\n",
                static_cast<unsigned long long>(ids[i]), names[i] ? names[i] : "(unnamed)");
            std::fflush(stderr);
        }
        found |= ids[i] == fsr3_version;
    }
    if (!found) return E_NOINTERFACE;

    report.stage = 3;
    trace("create official FSR 3.1.6 desktop context");
    test.create.header.type = FFX_API_CREATE_CONTEXT_DESC_TYPE_UPSCALE;
    test.create.header.pNext = &test.backend.header;
    test.create.flags = FFX_UPSCALE_ENABLE_HIGH_DYNAMIC_RANGE | FFX_UPSCALE_ENABLE_DEBUG_CHECKING;
    test.create.maxRenderSize = {render_size, render_size};
    test.create.maxUpscaleSize = {output_size, output_size};
    test.create.fpMessage = ffx_message;
    test.backend.header.type = FFX_API_CREATE_CONTEXT_DESC_TYPE_BACKEND_DX12;
    test.backend.header.pNext = &test.api_version.header;
    test.backend.device = test.device.Get();
    test.api_version.header.type = FFX_API_CREATE_CONTEXT_DESC_TYPE_UPSCALE_VERSION;
    test.api_version.header.pNext = &test.version_override.header;
    test.api_version.version = FFX_UPSCALER_VERSION;
    test.version_override.header.type = FFX_API_DESC_TYPE_OVERRIDE_VERSION;
    test.version_override.versionId = fsr3_version;
    report.ffx_return_code = test.api->CreateContext(&test.context, &test.create.header, nullptr);
    if (report.ffx_return_code != FFX_API_RETURN_OK || !test.context) return E_FAIL;
    report.context_created = 1;
    ffxQueryGetProviderVersion selected{};
    selected.header.type = FFX_API_QUERY_DESC_TYPE_GET_PROVIDER_VERSION;
    report.ffx_return_code = test.api->Query(&test.context, &selected.header);
    if (report.ffx_return_code != FFX_API_RETURN_OK || selected.versionId != fsr3_version) return E_FAIL;
    report.provider_version = selected.versionId;

    report.stage = 4;
    D3D12_COMMAND_QUEUE_DESC queue_desc{};
    queue_desc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    hr = test.device->CreateCommandQueue(&queue_desc, IID_PPV_ARGS(&test.queue));
    if (FAILED(hr)) return hr;
    hr = test.device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&test.allocator));
    if (FAILED(hr)) return hr;
    hr = test.device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, test.allocator.Get(), nullptr, IID_PPV_ARGS(&test.commands));
    if (FAILED(hr)) return hr;
    hr = test.device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&test.fence));
    if (FAILED(hr)) return hr;
    test.event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!test.event) return HRESULT_FROM_WIN32(GetLastError());

    constexpr std::array<float, 4> expected = {0.25f, 0.5f, 0.75f, 1.0f};
    std::vector<float> color(render_size * render_size * 4);
    for (size_t i = 0; i < color.size(); ++i) color[i] = expected[i % 4];
    const std::vector<float> depth(render_size * render_size, 0.5f);
    const std::vector<float> motion(render_size * render_size * 2, 0.0f);
    const std::vector<float> exposure{1.0f};
    // A defined, incorrect sentinel ensures an unwritten output cannot pass.
    const std::vector<float> sentinel(output_size * output_size * 4, -7.0f);
    hr = upload_texture(test, 0, render_size, DXGI_FORMAT_R32G32B32A32_FLOAT, 4, color);
    if (FAILED(hr)) return hr;
    hr = upload_texture(test, 1, render_size, DXGI_FORMAT_R32_FLOAT, 1, depth);
    if (FAILED(hr)) return hr;
    hr = upload_texture(test, 2, render_size, DXGI_FORMAT_R32G32_FLOAT, 2, motion);
    if (FAILED(hr)) return hr;
    hr = upload_texture(test, 3, 1, DXGI_FORMAT_R32_FLOAT, 1, exposure);
    if (FAILED(hr)) return hr;
    hr = upload_texture(test, 4, output_size, DXGI_FORMAT_R32G32B32A32_FLOAT, 4, sentinel, true);
    if (FAILED(hr)) return hr;
    D3D12_PLACED_SUBRESOURCE_FOOTPRINT footprint{};
    UINT rows = 0;
    UINT64 row_bytes = 0, total_bytes = 0;
    const auto output_desc = test.textures[4]->GetDesc();
    test.device->GetCopyableFootprints(&output_desc, 0, 1, 0, &footprint, &rows, &row_bytes, &total_bytes);
    if (rows != output_size || row_bytes != output_size * sizeof(float) * 4) return E_FAIL;
    hr = make_buffer(test, total_bytes, D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST, test.readback);
    if (FAILED(hr)) return hr;

    for (UINT frame = 0; frame < 2; ++frame) {
        if (frame) {
            hr = test.allocator->Reset();
            if (FAILED(hr)) return hr;
            hr = test.commands->Reset(test.allocator.Get(), nullptr);
            if (FAILED(hr)) return hr;
            // Restore the incorrect sentinel after the previous frame's fence.
            // Otherwise an unchanged output could falsely verify a second
            // dispatch because this test deliberately uses constant input.
            const auto to_copy = CD3DX12_RESOURCE_BARRIER::Transition(test.textures[4].Get(),
                D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_COPY_DEST);
            test.commands->ResourceBarrier(1, &to_copy);
            D3D12_SUBRESOURCE_DATA reset_output{};
            reset_output.pData = sentinel.data();
            reset_output.RowPitch = static_cast<LONG_PTR>(output_size * sizeof(float) * 4);
            reset_output.SlicePitch = reset_output.RowPitch * output_size;
            if (!UpdateSubresources(test.commands.Get(), test.textures[4].Get(),
                test.uploads[4].Get(), 0, 0, 1, &reset_output)) return E_FAIL;
            const auto to_uav = CD3DX12_RESOURCE_BARRIER::Transition(test.textures[4].Get(),
                D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_UNORDERED_ACCESS);
            test.commands->ResourceBarrier(1, &to_uav);
        }
        report.stage = 5;
        trace(frame ? "dispatch temporal FSR 3 frame" : "dispatch reset FSR 3 frame");
        ffxDispatchDescUpscale dispatch{};
        dispatch.header.type = FFX_API_DISPATCH_DESC_TYPE_UPSCALE;
        dispatch.commandList = test.commands.Get();
        dispatch.color = ffxApiGetResourceDX12(test.textures[0].Get());
        dispatch.depth = ffxApiGetResourceDX12(test.textures[1].Get());
        dispatch.motionVectors = ffxApiGetResourceDX12(test.textures[2].Get());
        dispatch.exposure = ffxApiGetResourceDX12(test.textures[3].Get());
        dispatch.output = ffxApiGetResourceDX12(test.textures[4].Get(), FFX_API_RESOURCE_STATE_UNORDERED_ACCESS);
        dispatch.motionVectorScale = {1.0f, 1.0f};
        dispatch.renderSize = {render_size, render_size};
        dispatch.upscaleSize = {output_size, output_size};
        dispatch.frameTimeDelta = 1000.0f / 60.0f;
        dispatch.preExposure = 1.0f;
        dispatch.reset = frame == 0;
        dispatch.cameraNear = 0.1f;
        dispatch.cameraFar = 100.0f;
        dispatch.cameraFovAngleVertical = 1.04719755f;
        dispatch.viewSpaceToMetersFactor = 1.0f;
        report.ffx_return_code = test.api->Dispatch(&test.context, &dispatch.header);
        if (report.ffx_return_code != FFX_API_RETURN_OK) return E_FAIL;
        const auto to_copy = CD3DX12_RESOURCE_BARRIER::Transition(test.textures[4].Get(),
            D3D12_RESOURCE_STATE_UNORDERED_ACCESS, D3D12_RESOURCE_STATE_COPY_SOURCE);
        test.commands->ResourceBarrier(1, &to_copy);
        const auto destination = CD3DX12_TEXTURE_COPY_LOCATION(test.readback.Get(), footprint);
        const auto source = CD3DX12_TEXTURE_COPY_LOCATION(test.textures[4].Get(), 0);
        test.commands->CopyTextureRegion(&destination, 0, 0, 0, &source, nullptr);
        hr = test.commands->Close();
        if (FAILED(hr)) return hr;
        report.stage = 6;
        ID3D12CommandList* lists[] = {test.commands.Get()};
        test.queue->ExecuteCommandLists(1, lists);
        hr = test.drain(frame + 1);
        if (FAILED(hr)) return hr;

        report.stage = 7;
        trace("compare completed GPU output with synthetic input");
        void* mapped = nullptr;
        const D3D12_RANGE read_range{0, static_cast<SIZE_T>(total_bytes)};
        hr = test.readback->Map(0, &read_range, &mapped);
        if (FAILED(hr)) return hr;
        bool valid = true;
        for (UINT y = 0; y < output_size; ++y) {
            const auto* row = reinterpret_cast<const float*>(static_cast<const uint8_t*>(mapped)
                + footprint.Offset + static_cast<size_t>(y) * footprint.Footprint.RowPitch);
            for (UINT x = 0; x < output_size; ++x) {
                for (UINT channel = 0; channel < 4; ++channel) {
                    const float value = row[x * 4 + channel];
                    const float error = std::abs(value - expected[channel]);
                    valid &= std::isfinite(value) && error <= 0.05f;
                    if (std::isfinite(error)) report.max_absolute_error = std::max(report.max_absolute_error, error);
                }
            }
        }
        const D3D12_RANGE no_writes{0, 0};
        test.readback->Unmap(0, &no_writes);
        if (!valid) return HRESULT_FROM_WIN32(ERROR_CRC);
        ++report.dispatches_verified;
        report.readback_bytes += row_bytes * rows;
    }
    report.stage = 8;
    report.ffx_return_code = test.destroy_context();
    if (report.ffx_return_code != FFX_API_RETURN_OK) return E_FAIL;
    report.stage = 9;
    return S_OK;
}
} // namespace

extern "C" int32_t gta_ffx_upscale_self_test(void* device, const void* functions,
    GtaFfxSelfTestReport* report) {
    if (!device || !functions || !report) return E_INVALIDARG;
    *report = {};
    const auto* api = static_cast<const ffxFunctions*>(functions);
    if (!api->CreateContext || !api->DestroyContext || !api->Configure || !api->Query || !api->Dispatch)
        return E_INVALIDARG;
    std::unique_ptr<GpuTest> test;
    HRESULT result = E_FAIL;
    try {
        test = std::make_unique<GpuTest>(static_cast<ID3D12Device*>(device), api);
        result = run(*test, *report);
    } catch (const std::bad_alloc&) {
        result = E_OUTOFMEMORY;
    } catch (...) {
        result = E_FAIL;
    }
    if (test && !test->safe_to_release) {
        trace("queue signal failed with live device; retaining resources until process exit");
        (void)test.release();
    }
    return result;
}
