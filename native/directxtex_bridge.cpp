#include "gta_native_bridge.h"
#include <windows.h>
#include <d3d12.h>
#include <d3dx12.h>
#include <DirectXTex.h>
#include <D3D12MemAlloc.h>
#include <wrl/client.h>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <vector>

using namespace DirectX;
using Microsoft::WRL::ComPtr;
static_assert(sizeof(GtaTextureInfo) == 56, "C/Rust texture metadata ABI");
static_assert(sizeof(GtaNativeTextureTestReport) == 24, "C/Rust test report ABI");

namespace {
struct Texture { ScratchImage image; };
struct OwnedGpuResource {
    ComPtr<D3D12MA::Allocation> allocation;
    ComPtr<ID3D12Resource> resource; // destroyed before allocation
};

HRESULT allocate_resource(void* allocator, const D3D12_RESOURCE_DESC& desc,
    D3D12_HEAP_TYPE heap, D3D12_RESOURCE_STATES state, OwnedGpuResource& result) {
    void* allocation = nullptr;
    void* resource = nullptr;
    const HRESULT hr = gta_gpu_create_resource(allocator, &desc, heap, state, nullptr,
        &allocation, &resource);
    if (SUCCEEDED(hr)) {
        result.allocation.Attach(static_cast<D3D12MA::Allocation*>(allocation));
        result.resource.Attach(static_cast<ID3D12Resource*>(resource));
    }
    return hr;
}

HRESULT make_desc(const ScratchImage& image, D3D12_RESOURCE_DESC& desc) {
    const auto& m = image.GetMetadata();
    if (!m.width || !m.height || !m.depth || !m.arraySize || !m.mipLevels ||
        m.height > UINT32_MAX || m.mipLevels > UINT16_MAX ||
        m.depth > UINT16_MAX || m.arraySize > UINT16_MAX) return E_INVALIDARG;
    desc = {};
    desc.Dimension = static_cast<D3D12_RESOURCE_DIMENSION>(m.dimension);
    desc.Width = m.width;
    desc.Height = static_cast<UINT>(m.height);
    desc.DepthOrArraySize = static_cast<UINT16>(m.dimension == TEX_DIMENSION_TEXTURE3D ? m.depth : m.arraySize);
    desc.MipLevels = static_cast<UINT16>(m.mipLevels);
    desc.Format = m.format;
    desc.SampleDesc.Count = 1;
    desc.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    return S_OK;
}

HRESULT record_upload(const Texture& texture, ID3D12Device* device, void* allocator,
    ID3D12GraphicsCommandList* commands, OwnedGpuResource& gpu, OwnedGpuResource& upload) {
    if (!IsSupportedTexture(device, texture.image.GetMetadata())) return E_INVALIDARG;
    D3D12_RESOURCE_DESC desc{};
    HRESULT hr = make_desc(texture.image, desc);
    if (FAILED(hr)) return hr;
    std::vector<D3D12_SUBRESOURCE_DATA> subresources;
    hr = PrepareUpload(device, texture.image.GetImages(), texture.image.GetImageCount(),
        texture.image.GetMetadata(), subresources);
    if (FAILED(hr)) return hr;
    if (subresources.empty() || subresources.size() > D3D12_REQ_SUBRESOURCES) return E_INVALIDARG;
    hr = allocate_resource(allocator, desc, D3D12_HEAP_TYPE_DEFAULT, D3D12_RESOURCE_STATE_COPY_DEST, gpu);
    if (FAILED(hr)) return hr;
    const UINT count = static_cast<UINT>(subresources.size());
    const UINT64 required = GetRequiredIntermediateSize(gpu.resource.Get(), 0, count);
    if (!required || required == UINT64_MAX) return E_INVALIDARG;
    const auto buffer_desc = CD3DX12_RESOURCE_DESC::Buffer(required);
    hr = allocate_resource(allocator, buffer_desc, D3D12_HEAP_TYPE_UPLOAD, D3D12_RESOURCE_STATE_GENERIC_READ, upload);
    if (FAILED(hr)) return hr;
    // DirectXTex prepares plane/subresource order; Microsoft's D3DX12 helper uses
    // GetCopyableFootprints for 256-byte rows and 512-byte placed alignment.
    return UpdateSubresources(commands, gpu.resource.Get(), upload.resource.Get(), 0, 0,
        count, subresources.data()) ? S_OK : E_FAIL;
}

HRESULT compare_images(const ScratchImage& a, const ScratchImage& b, uint64_t& bytes) {
    if (a.GetImageCount() != b.GetImageCount()) return E_FAIL;
    bytes = 0;
    for (size_t i = 0; i < a.GetImageCount(); ++i) {
        const auto& left = a.GetImages()[i];
        const auto& right = b.GetImages()[i];
        if (left.width != right.width || left.height != right.height || left.format != right.format) return E_FAIL;
        size_t row_bytes = 0, slice_bytes = 0;
        HRESULT hr = ComputePitch(left.format, left.width, left.height, row_bytes, slice_bytes);
        if (FAILED(hr)) return hr;
        const size_t rows = ComputeScanlines(left.format, left.height);
        if (left.rowPitch < row_bytes || right.rowPitch < row_bytes) return E_FAIL;
        for (size_t y = 0; y < rows; ++y) {
            if (std::memcmp(left.pixels + y * left.rowPitch, right.pixels + y * right.rowPitch, row_bytes))
                return HRESULT_FROM_WIN32(ERROR_CRC);
            bytes += row_bytes;
        }
    }
    return S_OK;
}

struct EventHandle {
    HANDLE value = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    ~EventHandle() { if (value) CloseHandle(value); }
};

HRESULT wait_gpu(ID3D12Device* device, ID3D12Fence* fence, HANDLE event, uint64_t value) {
    // An exhausted event-registration list is not evidence of GPU completion.
    // Fall back to polling rather than destroying resources still in flight.
    bool event_registered = SUCCEEDED(fence->SetEventOnCompletion(value, event));
    for (;;) {
        const UINT64 completed = fence->GetCompletedValue();
        if (completed == UINT64_MAX) {
            const HRESULT reason = device->GetDeviceRemovedReason();
            return FAILED(reason) ? reason : DXGI_ERROR_DEVICE_REMOVED;
        }
        if (completed >= value) return S_OK;
        const HRESULT hr = device->GetDeviceRemovedReason();
        if (FAILED(hr)) return hr;
        if (event_registered) {
            if (WaitForSingleObject(event, 1000) == WAIT_FAILED) event_registered = false;
        } else {
            Sleep(1);
        }
    }
}

// Own every object referenced by a submitted texture copy, including the parent
// allocator. A failed queue Signal on a live device has no completed fence to
// authorize destruction; retain this owner on that exceptional error path.
struct TextureGpuCheck {
    ComPtr<D3D12MA::Allocator> allocator;
    ComPtr<ID3D12Device> device;
    ComPtr<ID3D12CommandQueue> queue;
    ComPtr<ID3D12CommandAllocator> command_allocator;
    ComPtr<ID3D12GraphicsCommandList> commands;
    ComPtr<ID3D12Fence> fence;
    OwnedGpuResource gpu, upload, readback;
    EventHandle event;
    bool pending = false;

    TextureGpuCheck(ID3D12Device* supplied_device, void* supplied_allocator, ID3D12CommandQueue* supplied_queue)
        : allocator(static_cast<D3D12MA::Allocator*>(supplied_allocator)),
          device(supplied_device), queue(supplied_queue) {}
};

HRESULT check_gpu_copy(const Texture& texture, TextureGpuCheck& test, uint64_t& checked_bytes) {
    if (!test.event.value) return HRESULT_FROM_WIN32(GetLastError());
    HRESULT hr = test.device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT,
        IID_PPV_ARGS(test.command_allocator.GetAddressOf()));
    if (FAILED(hr)) return hr;
    hr = test.device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, test.command_allocator.Get(),
        nullptr, IID_PPV_ARGS(test.commands.GetAddressOf()));
    if (FAILED(hr)) return hr;
    hr = test.device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(test.fence.GetAddressOf()));
    if (FAILED(hr)) return hr;
    hr = record_upload(texture, test.device.Get(), test.allocator.Get(), test.commands.Get(), test.gpu, test.upload);
    if (FAILED(hr)) return hr;

    const auto& metadata = texture.image.GetMetadata();
    // This byte-comparison test covers single-plane RGBA and BCn desktop formats.
    // The upload implementation continues to use DirectXTex's plane-aware preparation.
    if (D3D12GetFormatPlaneCount(test.device.Get(), metadata.format) != 1) return E_INVALIDARG;
    const UINT array_size = metadata.IsVolumemap() ? 1u : static_cast<UINT>(metadata.arraySize);
    const UINT count = array_size * static_cast<UINT>(metadata.mipLevels);
    std::vector<D3D12_PLACED_SUBRESOURCE_FOOTPRINT> footprints(count);
    std::vector<UINT> rows(count);
    std::vector<UINT64> row_bytes(count);
    UINT64 total = 0;
    const auto desc = test.gpu.resource->GetDesc();
    test.device->GetCopyableFootprints(&desc, 0, count, 0, footprints.data(), rows.data(), row_bytes.data(), &total);
    if (!total || total == UINT64_MAX || total > SIZE_MAX) return E_INVALIDARG;
    hr = allocate_resource(test.allocator.Get(), CD3DX12_RESOURCE_DESC::Buffer(total),
        D3D12_HEAP_TYPE_READBACK, D3D12_RESOURCE_STATE_COPY_DEST, test.readback);
    if (FAILED(hr)) return hr;
    const auto barrier = CD3DX12_RESOURCE_BARRIER::Transition(test.gpu.resource.Get(),
        D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE);
    test.commands->ResourceBarrier(1, &barrier);
    for (UINT i = 0; i < count; ++i) {
        const auto destination = CD3DX12_TEXTURE_COPY_LOCATION(test.readback.resource.Get(), footprints[i]);
        const auto source = CD3DX12_TEXTURE_COPY_LOCATION(test.gpu.resource.Get(), i);
        test.commands->CopyTextureRegion(&destination, 0, 0, 0, &source, nullptr);
    }
    hr = test.commands->Close();
    if (FAILED(hr)) return hr;
    ID3D12CommandList* lists[] = {test.commands.Get()};
    test.pending = true;
    test.queue->ExecuteCommandLists(1, lists);
    hr = test.queue->Signal(test.fence.Get(), 1);
    if (FAILED(hr)) {
        test.pending = SUCCEEDED(test.device->GetDeviceRemovedReason());
        return hr;
    }
    hr = wait_gpu(test.device.Get(), test.fence.Get(), test.event.value, 1);
    // wait_gpu returns only after completion or device removal.
    test.pending = false;
    if (FAILED(hr)) return hr;

    void* mapped = nullptr;
    const D3D12_RANGE read_range{0, static_cast<SIZE_T>(total)};
    hr = test.readback.resource->Map(0, &read_range, &mapped);
    if (FAILED(hr)) return hr;
    uint64_t bytes = 0;
    bool equal = true;
    // Compute the expected image independently of PrepareUpload's subresource
    // vector, so reordered array layers or volume slices cannot pass this test.
    for (UINT item = 0; item < array_size && equal; ++item) {
        for (UINT mip = 0; mip < metadata.mipLevels && equal; ++mip) {
            const UINT i = D3D12CalcSubresource(mip, item, 0, static_cast<UINT>(metadata.mipLevels), array_size);
            const auto& footprint = footprints[i];
            for (UINT slice = 0; slice < footprint.Footprint.Depth && equal; ++slice) {
                const Image* expected = texture.image.GetImage(mip, item, slice);
                if (!expected || expected->rowPitch < row_bytes[i] ||
                    ComputeScanlines(expected->format, expected->height) != rows[i]) {
                    equal = false;
                    break;
                }
                const auto* actual = static_cast<const uint8_t*>(mapped) + footprint.Offset
                    + static_cast<size_t>(slice) * footprint.Footprint.RowPitch * rows[i];
                for (UINT y = 0; y < rows[i]; ++y) {
                    if (std::memcmp(expected->pixels + static_cast<size_t>(y) * expected->rowPitch,
                        actual + static_cast<size_t>(y) * footprint.Footprint.RowPitch,
                        static_cast<size_t>(row_bytes[i]))) {
                        equal = false;
                        break;
                    }
                    bytes += row_bytes[i];
                }
            }
        }
    }
    const D3D12_RANGE no_writes{0, 0};
    test.readback.resource->Unmap(0, &no_writes);
    if (!equal) return HRESULT_FROM_WIN32(ERROR_CRC);
    checked_bytes += bytes;
    return S_OK;
}

HRESULT verify_gpu_texture(const Texture& texture, ID3D12Device* device, void* allocator,
    ID3D12CommandQueue* queue, uint64_t& checked_bytes) {
    auto test = std::make_unique<TextureGpuCheck>(device, allocator, queue);
    const HRESULT hr = check_gpu_copy(texture, *test, checked_bytes);
    if (test->pending) (void)test.release();
    return hr;
}

void fill_rgba_pattern(ScratchImage& image) {
    for (size_t i = 0; i < image.GetImageCount(); ++i) {
        const auto& subimage = image.GetImages()[i];
        for (size_t y = 0; y < subimage.height; ++y) {
            for (size_t x = 0; x < subimage.width; ++x) {
                auto* pixel = subimage.pixels + y * subimage.rowPitch + x * 4;
                pixel[0] = static_cast<uint8_t>(x * 29 + i * 13);
                pixel[1] = static_cast<uint8_t>(y * 47 + i * 31);
                pixel[2] = static_cast<uint8_t>((x + y) * 19 + i * 53);
                pixel[3] = 255;
            }
        }
    }
}
} // namespace

extern "C" int32_t gta_texture_load_dds(const void* bytes, size_t size, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!bytes || !size) return E_INVALIDARG;
    try {
        auto texture = std::make_unique<Texture>();
        const HRESULT hr = LoadFromDDSMemory(static_cast<const uint8_t*>(bytes), size, DDS_FLAGS_NONE,
            nullptr, texture->image);
        if (FAILED(hr)) return hr;
        *out = texture.release();
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_texture_create_rgba8(uint32_t width, uint32_t height,
    const uint8_t* pixels, size_t size, size_t row_pitch, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    const size_t row_bytes = static_cast<size_t>(width) * 4;
    if (!width || !height || !pixels || row_pitch < row_bytes ||
        (height > 1 && row_pitch > (std::numeric_limits<size_t>::max() - row_bytes) / (height - 1)) ||
        size < row_pitch * (height - 1) + row_bytes) return E_INVALIDARG;
    try {
        auto texture = std::make_unique<Texture>();
        const HRESULT hr = texture->image.Initialize2D(DXGI_FORMAT_R8G8B8A8_UNORM, width, height, 1, 1);
        if (FAILED(hr)) return hr;
        const Image* image = texture->image.GetImage(0, 0, 0);
        for (size_t y = 0; y < height; ++y) std::memcpy(image->pixels + y * image->rowPitch, pixels + y * row_pitch, row_bytes);
        *out = texture.release();
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" void gta_texture_destroy(void* texture) { delete static_cast<Texture*>(texture); }

extern "C" int32_t gta_texture_info(void* texture, GtaTextureInfo* out) {
    if (!texture || !out) return E_INVALIDARG;
    const auto& image = static_cast<Texture*>(texture)->image;
    const auto& m = image.GetMetadata();
    *out = { m.width, m.height, m.depth, m.arraySize, m.mipLevels, image.GetImageCount(),
        static_cast<uint32_t>(m.format), static_cast<uint32_t>(m.dimension) };
    return S_OK;
}

extern "C" int32_t gta_texture_generate_mips(void* raw) {
    if (!raw) return E_INVALIDARG;
    try {
        auto& image = static_cast<Texture*>(raw)->image;
        ScratchImage mipmaps;
        // Keep the CPU path independent of WIC/COM, and let DirectXTex select
        // its default filter: BOX requires power-of-two dimensions; other
        // dimensions use LINEAR for 2D and TRIANGLE for 3D.
        const auto flags = TEX_FILTER_FORCE_NON_WIC;
        const HRESULT hr = image.GetMetadata().dimension == TEX_DIMENSION_TEXTURE3D
            ? GenerateMipMaps3D(image.GetImages(), image.GetImageCount(), image.GetMetadata(), flags, 0, mipmaps)
            : GenerateMipMaps(image.GetImages(), image.GetImageCount(), image.GetMetadata(), flags, 0, mipmaps);
        if (SUCCEEDED(hr)) image = std::move(mipmaps);
        return hr;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_texture_convert(void* raw, uint32_t format) {
    if (!raw || !IsValid(static_cast<DXGI_FORMAT>(format))) return E_INVALIDARG;
    try {
        auto& image = static_cast<Texture*>(raw)->image;
        if (image.GetMetadata().format == static_cast<DXGI_FORMAT>(format)) return S_OK;
        ScratchImage result;
        const HRESULT hr = IsCompressed(image.GetMetadata().format)
            ? Decompress(image.GetImages(), image.GetImageCount(), image.GetMetadata(), static_cast<DXGI_FORMAT>(format), result)
            : Convert(image.GetImages(), image.GetImageCount(), image.GetMetadata(), static_cast<DXGI_FORMAT>(format),
                TEX_FILTER_DEFAULT, TEX_THRESHOLD_DEFAULT, result);
        if (SUCCEEDED(hr)) image = std::move(result);
        return hr;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_texture_compress(void* raw, uint32_t format) {
    if (!raw || !IsCompressed(static_cast<DXGI_FORMAT>(format))) return E_INVALIDARG;
    try {
        auto& image = static_cast<Texture*>(raw)->image;
        ScratchImage result;
        const HRESULT hr = Compress(image.GetImages(), image.GetImageCount(), image.GetMetadata(),
            static_cast<DXGI_FORMAT>(format), TEX_COMPRESS_DEFAULT, TEX_THRESHOLD_DEFAULT, result);
        if (SUCCEEDED(hr)) image = std::move(result);
        return hr;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_texture_resource_desc(void* raw, void* desc) {
    if (!raw || !desc) return E_INVALIDARG;
    return make_desc(static_cast<Texture*>(raw)->image, *static_cast<D3D12_RESOURCE_DESC*>(desc));
}

extern "C" int32_t gta_texture_record_upload(void* texture, void* device, void* allocator,
    void* commands, void** texture_allocation, void** texture_resource, void** upload_allocation, void** upload_resource) {
    if (!texture_allocation || !texture_resource || !upload_allocation || !upload_resource) return E_POINTER;
    *texture_allocation = *texture_resource = *upload_allocation = *upload_resource = nullptr;
    if (!texture || !device || !allocator || !commands) return E_INVALIDARG;
    try {
        OwnedGpuResource gpu, upload;
        const HRESULT hr = record_upload(*static_cast<Texture*>(texture), static_cast<ID3D12Device*>(device), allocator,
            static_cast<ID3D12GraphicsCommandList*>(commands), gpu, upload);
        if (FAILED(hr)) return hr;
        *texture_allocation = gpu.allocation.Detach();
        *texture_resource = gpu.resource.Detach();
        *upload_allocation = upload.allocation.Detach();
        *upload_resource = upload.resource.Detach();
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_texture_gpu_self_test(void* raw_device, void* allocator, void* raw_queue,
    GtaNativeTextureTestReport* report) {
    if (!report) return E_POINTER;
    *report = {};
    if (!raw_device || !allocator || !raw_queue) return E_INVALIDARG;
    try {
        auto* device = static_cast<ID3D12Device*>(raw_device);
        auto* queue = static_cast<ID3D12CommandQueue*>(raw_queue);
        Texture texture;
        HRESULT hr = texture.image.Initialize2D(DXGI_FORMAT_R8G8B8A8_UNORM, 7, 5, 1, 1);
        if (FAILED(hr)) return hr;
        fill_rgba_pattern(texture.image);
        hr = gta_texture_generate_mips(&texture);
        if (FAILED(hr)) return hr;
        hr = verify_gpu_texture(texture, device, allocator, queue, report->roundtrip_bytes);
        if (FAILED(hr)) return hr;
        report->mip_levels = static_cast<uint32_t>(texture.image.GetMetadata().mipLevels);

        // Distinct data in every image detects array-layer and 3D-slice mistakes,
        // including tiny mips whose rows occupy only a few bytes of a 256-byte pitch.
        Texture array, volume, cube, block_aligned;
        hr = array.image.Initialize2D(DXGI_FORMAT_R8G8B8A8_UNORM, 7, 5, 3, 3);
        if (FAILED(hr)) return hr;
        hr = volume.image.Initialize3D(DXGI_FORMAT_R8G8B8A8_UNORM, 7, 5, 3, 3);
        if (FAILED(hr)) return hr;
        hr = cube.image.InitializeCube(DXGI_FORMAT_R8G8B8A8_UNORM, 8, 8, 1, 4);
        if (FAILED(hr)) return hr;
        hr = block_aligned.image.Initialize2D(DXGI_FORMAT_R8G8B8A8_UNORM, 8, 8, 1, 4);
        if (FAILED(hr)) return hr;
        for (Texture* next : { &array, &volume, &cube, &block_aligned }) {
            fill_rgba_pattern(next->image);
            hr = verify_gpu_texture(*next, device, allocator, queue, report->roundtrip_bytes);
            if (FAILED(hr)) return hr;
        }
        // Non-multiple-of-four dimensions and the 1x1 mip exercise BC edge blocks.
        for (const DXGI_FORMAT format : { DXGI_FORMAT_BC1_UNORM, DXGI_FORMAT_BC3_UNORM,
            DXGI_FORMAT_BC5_UNORM, DXGI_FORMAT_BC7_UNORM }) {
            ScratchImage compressed, decoded, loaded;
            hr = Compress(texture.image.GetImages(), texture.image.GetImageCount(), texture.image.GetMetadata(),
                format, TEX_COMPRESS_DEFAULT, TEX_THRESHOLD_DEFAULT, compressed);
            if (FAILED(hr)) return hr;
            hr = Decompress(compressed.GetImages(), compressed.GetImageCount(), compressed.GetMetadata(),
                DXGI_FORMAT_R8G8B8A8_UNORM, decoded);
            if (FAILED(hr) || decoded.GetImageCount() != texture.image.GetImageCount()) return FAILED(hr) ? hr : E_FAIL;
            Blob dds;
            hr = SaveToDDSMemory(compressed.GetImages(), compressed.GetImageCount(), compressed.GetMetadata(), DDS_FLAGS_NONE, dds);
            if (FAILED(hr)) return hr;
            hr = LoadFromDDSMemory(dds.GetBufferPointer(), dds.GetBufferSize(), DDS_FLAGS_NONE, nullptr, loaded);
            if (FAILED(hr)) return hr;
            uint64_t checked = 0;
            hr = compare_images(compressed, loaded, checked);
            if (FAILED(hr)) return hr;

            // Desktop BC resources require block-aligned top-level dimensions.
            // Validate actual GPU transfers too, retaining the 2x2 and 1x1 mips.
            Texture gpu_compressed;
            hr = Compress(block_aligned.image.GetImages(), block_aligned.image.GetImageCount(),
                block_aligned.image.GetMetadata(), format, TEX_COMPRESS_DEFAULT,
                TEX_THRESHOLD_DEFAULT, gpu_compressed.image);
            if (FAILED(hr)) return hr;
            hr = verify_gpu_texture(gpu_compressed, device, allocator, queue, report->roundtrip_bytes);
            if (FAILED(hr)) return hr;
        }
        report->bcn_verified = 1;
        GtaGpuBudget budget{};
        hr = gta_gpu_allocator_budget(allocator, 0, &budget);
        if (FAILED(hr)) return hr;
        report->allocator_budget_bytes = budget.local_budget_bytes;
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}
