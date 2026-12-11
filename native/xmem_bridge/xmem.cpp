// HivorBuild-owned Win64 adapter for the original executable's exported
// XMemAllocationHooks table. Does not borrow or implement another port.
// The verified PE exports __XMemAllocationHooks__ at RVA 0x06844380;
// its first two slots point to in-image functions (alloc and free).
#define NOMINMAX
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <type_traits>
#include <malloc.h>
#include <cstring>
#include <algorithm>
#include <limits>

namespace {
using AllocFn = void* (WINAPI*)(std::size_t, std::uint64_t);
using FreeFn = void (WINAPI*)(void*, std::uint64_t);
struct HookTable { AllocFn alloc; FreeFn free; };
static_assert(sizeof(HookTable) == 2 * sizeof(void*));

bool readable_main_image_region(const void* ptr, std::size_t bytes, HMODULE main) noexcept {
    MEMORY_BASIC_INFORMATION info{};
    if (!ptr || ::VirtualQuery(ptr, &info, sizeof(info)) != sizeof(info)) return false;
    if (info.State != MEM_COMMIT || info.Type != MEM_IMAGE ||
        info.AllocationBase != static_cast<void*>(main) ||
        (info.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return false;
    const auto begin = reinterpret_cast<std::uintptr_t>(ptr);
    const auto region_begin = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    if (begin < region_begin || bytes > info.RegionSize) return false;
    return begin - region_begin <= info.RegionSize - bytes;
}

bool executable_main_image_address(const void* ptr, HMODULE main) noexcept {
    MEMORY_BASIC_INFORMATION info{};
    if (!ptr || ::VirtualQuery(ptr, &info, sizeof(info)) != sizeof(info)) return false;
    const DWORD access = info.Protect & 0xFF;
    return info.State == MEM_COMMIT && info.Type == MEM_IMAGE &&
        info.AllocationBase == static_cast<void*>(main) &&
        (access == PAGE_EXECUTE || access == PAGE_EXECUTE_READ ||
         access == PAGE_EXECUTE_READWRITE || access == PAGE_EXECUTE_WRITECOPY) &&
        !(info.Protect & PAGE_GUARD);
}

enum class HookState { absent, ready, invalid };
HookState get_hooks(HookTable& out) noexcept {
    const HMODULE main = ::GetModuleHandleW(nullptr);
    if (!main) return HookState::invalid;
    const auto* table = reinterpret_cast<const HookTable*>(
        ::GetProcAddress(main, "__XMemAllocationHooks__"));
    if (!table) return HookState::absent;
    if (!readable_main_image_region(table, sizeof(*table), main))
        return HookState::invalid;
    HookTable snapshot{table->alloc, table->free};
    if (!executable_main_image_address(reinterpret_cast<const void*>(snapshot.alloc), main) ||
        !executable_main_image_address(reinterpret_cast<const void*>(snapshot.free), main))
        return HookState::invalid;
    out = snapshot;
    return HookState::ready;
}
} // namespace

// These default heap routines use the public two-argument XMem contract.
// The allocator-id bits (16..23) are passed intact to the title hooks.
// The default function can support heap allocations; graphics/pinned Xbox
// memory types must not silently fall back to CPU memory.
extern "C" __declspec(dllexport) void* WINAPI XMemAllocDefault(
    std::size_t size, std::uint64_t attributes) noexcept {
    const auto memory_type = (attributes >> 29) & 0xF;
    if (memory_type != 0) {
        ::SetLastError(ERROR_NOT_SUPPORTED);
        return nullptr;
    }
    if (!size) {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    const auto alignment_exponent = (attributes >> 24) & 0x1F;
    const auto alignment = std::size_t(1) << std::max<std::size_t>(4, alignment_exponent);
    if (alignment > std::numeric_limits<std::size_t>::max() - size) {
        ::SetLastError(ERROR_ARITHMETIC_OVERFLOW);
        return nullptr;
    }
    void* ptr = ::_aligned_malloc(size, alignment);
    if (!ptr) {
        ::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    std::memset(ptr, 0, size);
    return ptr;
}

extern "C" __declspec(dllexport) void WINAPI XMemFreeDefault(
    void* address, std::uint64_t attributes) noexcept {
    if (!address) return;
    if (((attributes >> 29) & 0xF) != 0) {
        ::SetLastError(ERROR_NOT_SUPPORTED);
        return;
    }
    ::_aligned_free(address);
}

extern "C" __declspec(dllexport) void* WINAPI XMemAlloc(
    std::size_t size, std::uint64_t attributes) noexcept {
    HookTable table{};
    switch (get_hooks(table)) {
    case HookState::ready: return table.alloc(size, attributes);
    case HookState::absent: return XMemAllocDefault(size, attributes);
    case HookState::invalid:
        ::SetLastError(ERROR_INVALID_DATA);
        return nullptr;
    }
    return nullptr;
}

extern "C" __declspec(dllexport) void WINAPI XMemFree(
    void* address, std::uint64_t attributes) noexcept {
    HookTable table{};
    switch (get_hooks(table)) {
    case HookState::ready: table.free(address, attributes); return;
    case HookState::absent: XMemFreeDefault(address, attributes); return;
    case HookState::invalid: ::SetLastError(ERROR_INVALID_DATA); return;
    }
}
