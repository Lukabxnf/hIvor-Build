// Native OS loader test for the documented default heap-allocator pair.
// This EXE intentionally exports NO __XMemAllocationHooks__ table.
#include <initializer_list>
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <limits>
using Alloc = void* (WINAPI*)(std::size_t,std::uint64_t);
using Free = void (WINAPI*)(void*,std::uint64_t);
int main(int argc,char** argv) {
    if(argc!=2) return 1;
    const HMODULE dll=LoadLibraryA(argv[1]);
    if(!dll) return 2;
    const auto alloc=reinterpret_cast<Alloc>(GetProcAddress(dll,"XMemAlloc"));
    const auto free_ptr=reinterpret_cast<Free>(GetProcAddress(dll,"XMemFree"));
    const auto alloc_default=reinterpret_cast<Alloc>(GetProcAddress(dll,"XMemAllocDefault"));
    const auto free_default=reinterpret_cast<Free>(GetProcAddress(dll,"XMemFreeDefault"));
    if(!alloc||!free_ptr||!alloc_default||!free_default) return 3;
    for(auto alignment : {4u, 12u, 16u}) {
        const std::uint64_t attrs = std::uint64_t(alignment)<<24;
        unsigned char* ptr=static_cast<unsigned char*>(alloc_default(1024,attrs));
        if(!ptr || (reinterpret_cast<std::uintptr_t>(ptr)&((1ull<<alignment)-1))) return 4;
        for(int i=0;i<1024;++i) if(ptr[i]) return 5;
        ptr[0]=0x5A;ptr[1023]=0xA5;
        free_default(ptr,attrs);
    }
    auto addr=static_cast<unsigned char*>(alloc(2048,0ull));
    if(!addr||addr[0]||addr[2047]) return 6;
    addr[0]=99;free_ptr(addr,0ull);
    ::SetLastError(0);
    if(alloc_default(4096,1ull<<29)!=nullptr || ::GetLastError()!=ERROR_NOT_SUPPORTED) return 7;
    ::SetLastError(0);
    if(alloc_default(0,0)!=nullptr || ::GetLastError()!=ERROR_INVALID_PARAMETER) return 8;
    ::FreeLibrary(dll);
    std::puts("Native XMem default heap and hook-absent fallbacks passed.");
    return 0;
}
