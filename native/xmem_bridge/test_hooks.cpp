// Controlled Windows EXE fixture: verifies the DLL calls main-exe hooks
// using the size/attributes argument pair seen in native call sites.
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>

static std::size_t g_alloc_size = 0;
static std::uint64_t g_alloc_attributes = 0;
static std::uint64_t g_free_attributes = 0;
static void* g_freed_ptr = nullptr;
static unsigned g_alloc_calls = 0;
static unsigned g_free_calls = 0;
static void* WINAPI fixture_alloc(std::size_t size, std::uint64_t attributes) noexcept {
    g_alloc_size = size; g_alloc_attributes = attributes; ++g_alloc_calls;
    return ::HeapAlloc(::GetProcessHeap(), 0, size);
}
static void WINAPI fixture_free(void* address, std::uint64_t attributes) noexcept {
    g_freed_ptr = address; g_free_attributes = attributes; ++g_free_calls;
    ::HeapFree(::GetProcessHeap(), 0, address);
}
struct HookTable { decltype(&fixture_alloc) alloc; decltype(&fixture_free) free; };
extern "C" __declspec(dllexport) HookTable __XMemAllocationHooks__ = {
    &fixture_alloc, &fixture_free
};
using Alloc = void* (WINAPI*)(std::size_t, std::uint64_t);
using Free = void (WINAPI*)(void*, std::uint64_t);

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const auto module = ::LoadLibraryA(argv[1]);
    if (!module) {
        std::fprintf(stderr, "LoadLibrary XMem failed with Win32 code %lu\n", GetLastError());
        return 2;
    }
    auto alloc = reinterpret_cast<Alloc>(::GetProcAddress(module, "XMemAlloc"));
    auto free_ptr = reinterpret_cast<Free>(::GetProcAddress(module, "XMemFree"));
    if (!alloc || !free_ptr) return 3;
    constexpr std::uint64_t ATTR = 0xF0814000ull;
    void* address = alloc(0x60000, ATTR);
    if (!address || g_alloc_size != 0x60000 || g_alloc_attributes != ATTR || g_alloc_calls != 1)
        return 4;
    std::memset(address, 0xA7, 0x60000);
    free_ptr(address, ATTR);
    if (g_free_calls != 1 || g_free_attributes != ATTR || g_freed_ptr != address)
        return 5;
    // Invalid or torn hook-table state must be rejected, not invoked or
    // replaced by an unrelated allocator.
    const auto valid_hook = __XMemAllocationHooks__.alloc;
    __XMemAllocationHooks__.alloc = nullptr;
    ::SetLastError(0);
    const auto rejected = alloc(32, ATTR);
    const DWORD rejected_error = ::GetLastError();
    __XMemAllocationHooks__.alloc = valid_hook;
    if (rejected || rejected_error != ERROR_INVALID_DATA) return 6;
    ::FreeLibrary(module);
    std::puts("XMemAlloc/Free called the executable's real two-slot hooks with matching arguments.");
    return 0;
}
