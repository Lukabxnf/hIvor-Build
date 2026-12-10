#include "gta_native_bridge.h"
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_6.h>
#include <D3D12MemAlloc.h>

static_assert(sizeof(D3D12_RESOURCE_DESC) == 56, "desktop x64 resource descriptor ABI");
static_assert(sizeof(D3D12_CLEAR_VALUE) == 20, "desktop x64 clear value ABI");
static_assert(sizeof(GtaGpuBudget) == 48, "C/Rust budget ABI");

extern "C" int32_t gta_gpu_allocator_create(void* device, void* adapter, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!device || !adapter) return E_INVALIDARG;
    D3D12MA::ALLOCATOR_DESC desc{};
    desc.pDevice = static_cast<ID3D12Device*>(device);
    desc.pAdapter = static_cast<IDXGIAdapter*>(adapter);
    // Normal thread-safe allocator. Capability detection and heap alignment are
    // performed by D3D12MA, without assuming UMA or GPU_UPLOAD support.
    D3D12MA::Allocator* allocator = nullptr;
    const HRESULT hr = D3D12MA::CreateAllocator(&desc, &allocator);
    if (SUCCEEDED(hr)) *out = allocator;
    return hr;
}

extern "C" void gta_gpu_allocator_destroy(void* allocator) {
    if (allocator) static_cast<D3D12MA::Allocator*>(allocator)->Release();
}

extern "C" int32_t gta_gpu_allocator_budget(void* raw, uint32_t frame, GtaGpuBudget* out) {
    if (!raw || !out) return E_INVALIDARG;
    auto* allocator = static_cast<D3D12MA::Allocator*>(raw);
    allocator->SetCurrentFrameIndex(frame);
    D3D12MA::Budget local{}, nonlocal{};
    allocator->GetBudget(&local, &nonlocal);
    *out = { local.BudgetBytes, local.UsageBytes, nonlocal.BudgetBytes, nonlocal.UsageBytes,
             local.Stats.AllocationBytes + nonlocal.Stats.AllocationBytes,
             local.Stats.BlockBytes + nonlocal.Stats.BlockBytes };
    return S_OK;
}

extern "C" int32_t gta_gpu_create_resource(void* raw, const void* resource_desc,
    uint32_t heap_type, uint32_t initial_state, const void* clear_value,
    void** allocation, void** resource) {
    if (!allocation || !resource) return E_POINTER;
    *allocation = nullptr;
    *resource = nullptr;
    if (!raw || !resource_desc) return E_INVALIDARG;
    if (heap_type != D3D12_HEAP_TYPE_DEFAULT && heap_type != D3D12_HEAP_TYPE_UPLOAD &&
        heap_type != D3D12_HEAP_TYPE_READBACK) return E_INVALIDARG;
    auto* allocator = static_cast<D3D12MA::Allocator*>(raw);
    const auto* desc = static_cast<const D3D12_RESOURCE_DESC*>(resource_desc);
    D3D12MA::ALLOCATION_DESC alloc_desc{};
    alloc_desc.HeapType = static_cast<D3D12_HEAP_TYPE>(heap_type);
    // Reject allocations requiring new heap blocks beyond the current DXGI
    // budget, instead of relying on the GPU's advertised dedicated capacity.
    alloc_desc.Flags = D3D12MA::ALLOCATION_FLAG_WITHIN_BUDGET;
    if (heap_type == D3D12_HEAP_TYPE_DEFAULT && !allocator->IsUMA()) {
        D3D12MA::Budget local{};
        allocator->GetBudget(&local, nullptr);
        const UINT64 hard_cap = (local.BudgetBytes / 100) * 92;
        if (hard_cap && local.UsageBytes >= hard_cap) {
            // Under pressure, allow reuse of existing heaps, but do not grow
            // VRAM residency. The caller can retire completed streaming assets
            // and retry. No arbitrary eviction of live GPU resources occurs.
            alloc_desc.Flags = static_cast<D3D12MA::ALLOCATION_FLAGS>(
                alloc_desc.Flags | D3D12MA::ALLOCATION_FLAG_NEVER_ALLOCATE);
        }
    }
    D3D12MA::Allocation* result = nullptr;
    const HRESULT hr = allocator->CreateResource(&alloc_desc, desc,
        static_cast<D3D12_RESOURCE_STATES>(initial_state),
        static_cast<const D3D12_CLEAR_VALUE*>(clear_value), &result,
        __uuidof(ID3D12Resource), resource);
    if (SUCCEEDED(hr)) *allocation = result;
    return hr;
}

extern "C" void gta_gpu_allocation_destroy(void* allocation) {
    if (allocation) static_cast<D3D12MA::Allocation*>(allocation)->Release();
}
