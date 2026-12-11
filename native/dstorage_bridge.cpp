#include "gta_native_bridge.h"
#include <windows.h>
#include <d3d12.h>
#include <dstorage.h>
#include <dstorageerr.h>
#include <wrl/client.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

using Microsoft::WRL::ComPtr;
static_assert(DSTORAGE_SDK_VERSION == 400, "DirectStorage 1.4.0 headers required");
static_assert(sizeof(GtaDirectStorageReport) == 40, "preserve existing Rust probe ABI");

namespace {
using GetFactory = HRESULT(WINAPI*)(REFIID, void**);
using CreateCodec = HRESULT(WINAPI*)(DSTORAGE_COMPRESSION_FORMAT, UINT32, REFIID, void**);

bool trace_enabled() noexcept {
    static const bool enabled = [] {
        wchar_t value[2]{};
        return GetEnvironmentVariableW(L"HIVORBUILD_TRACE", value, 2) == 1 && value[0] == L'1';
    }();
    return enabled;
}

void trace(const char* stage) noexcept {
    if (!trace_enabled()) return;
    std::fprintf(stderr, "[DirectStorage][thread=%lu] %s\n", GetCurrentThreadId(), stage);
    std::fflush(stderr);
}

void trace_result(const char* stage, HRESULT hr) noexcept {
    if (!trace_enabled()) return;
    std::fprintf(stderr, "[DirectStorage][thread=%lu] %s HRESULT=0x%08lX\n",
        GetCurrentThreadId(), stage, static_cast<unsigned long>(hr));
    std::fflush(stderr);
}

void trace_loaded_export(const wchar_t* module_name, const char* symbol) noexcept {
    const HMODULE module = GetModuleHandleW(module_name); // Borrowed; never FreeLibrary.
    wchar_t path[MAX_PATH]{};
    if (module) GetModuleFileNameW(module, path, MAX_PATH);
    path[MAX_PATH - 1] = L'\0';
    std::fprintf(stderr, "[Windows RNG] %ls module=%p path=%ls symbol=%s ",
        module_name, static_cast<void*>(module), path, symbol);
    if (!module) { std::fprintf(stderr, "not_loaded\n"); return; }
    const uintptr_t base = reinterpret_cast<uintptr_t>(module);
    const auto read = [base](uint64_t offset, void* destination, size_t size) noexcept {
        if (offset > UINTPTR_MAX - base || size > UINTPTR_MAX - base - offset) return false;
        SIZE_T copied = 0;
        return ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(base + offset),
            destination, size, &copied) && copied == size;
    };
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!read(0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < 0 || dos.e_lfanew > 1024 * 1024 ||
        !read(dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
        std::fprintf(stderr, "unreadable_or_invalid_PE_headers\n"); return;
    }
    const uint64_t image_size = nt.OptionalHeader.SizeOfImage;
    const auto read_rva = [&](uint64_t rva, void* destination, size_t size) noexcept {
        return rva < image_size && size <= image_size - rva && read(rva, destination, size);
    };
    const auto read_string = [&](DWORD rva, char* text, size_t capacity) noexcept {
        if (rva >= image_size) return false;
        const size_t count = static_cast<size_t>(std::min<uint64_t>(capacity, image_size - rva));
        return read_rva(rva, text, count) && std::memchr(text, '\0', count) != nullptr;
    };
    const auto directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY exports{};
    if (!directory.VirtualAddress || directory.Size < sizeof(exports) ||
        directory.VirtualAddress >= image_size || directory.Size > image_size - directory.VirtualAddress ||
        !read_rva(directory.VirtualAddress, &exports, sizeof(exports)) ||
        exports.NumberOfNames > 65536 || exports.NumberOfFunctions > 65536) {
        std::fprintf(stderr, "unreadable_or_invalid_export_directory\n"); return;
    }
    DWORD low = 0, high = exports.NumberOfNames;
    while (low < high) {
        const DWORD index = low + (high - low) / 2;
        DWORD name_rva = 0;
        char name[512]{};
        if (!read_rva(uint64_t(exports.AddressOfNames) + uint64_t(index) * sizeof(DWORD), &name_rva, sizeof(name_rva)) ||
            !read_string(name_rva, name, sizeof(name))) {
            std::fprintf(stderr, "unreadable_export_name index=%lu\n", index); return;
        }
        const int comparison = std::strcmp(name, symbol);
        if (comparison < 0) { low = index + 1; continue; }
        if (comparison > 0) { high = index; continue; }
        WORD ordinal_index = 0;
        DWORD target = 0;
        if (!read_rva(uint64_t(exports.AddressOfNameOrdinals) + uint64_t(index) * sizeof(WORD), &ordinal_index, sizeof(ordinal_index)) ||
            ordinal_index >= exports.NumberOfFunctions ||
            !read_rva(uint64_t(exports.AddressOfFunctions) + uint64_t(ordinal_index) * sizeof(DWORD), &target, sizeof(target)) ||
            target >= image_size) {
            std::fprintf(stderr, "unreadable_or_invalid_export_target\n"); return;
        }
        char forwarder[512]{};
        const bool forwarded = target >= directory.VirtualAddress &&
            uint64_t(target) < uint64_t(directory.VirtualAddress) + directory.Size;
        if (forwarded && !read_string(target, forwarder, sizeof(forwarder))) {
            std::fprintf(stderr, "unreadable_forwarder rva=0x%08lX\n", target); return;
        }
        std::fprintf(stderr, "ordinal=%lu target_rva=0x%08lX forwarder=%s\n",
            exports.Base + ordinal_index, target, forwarded ? forwarder : "none");
        return;
    }
    std::fprintf(stderr, "export_not_found names=%lu\n", exports.NumberOfNames);
}

HRESULT load_random_provider(const wchar_t* name, HMODULE& module, HMODULE& forwarder_host) noexcept {
    gta_native_probe_windows_rng("before RNG provider load");
    SetLastError(ERROR_SUCCESS);
    module = LoadLibraryExW(name, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    const DWORD load_error = module ? ERROR_SUCCESS : GetLastError();
    gta_native_probe_windows_rng("after RNG provider load; before GetProcAddress");
    FARPROC random_function = nullptr;
    DWORD export_error = ERROR_SUCCESS;
    if (module) {
        SetLastError(ERROR_SUCCESS);
        random_function = GetProcAddress(module, "SystemFunction036");
        if (!random_function) export_error = GetLastError();
    }
    gta_native_probe_windows_rng("after SystemFunction036 GetProcAddress");
    if (trace_enabled()) {
        wchar_t loaded_path[MAX_PATH]{};
        if (module) GetModuleFileNameW(module, loaded_path, MAX_PATH);
        std::fprintf(stderr,
            "[DirectStorage][thread=%lu] RNG provider %ls: module=%p load_error=%lu "
            "SystemFunction036=%p export_error=%lu path=%ls\n",
            GetCurrentThreadId(), name, static_cast<void*>(module), load_error,
            reinterpret_cast<void*>(random_function), export_error, loaded_path);
        std::fflush(stderr);
    }
    if (!module) return HRESULT_FROM_WIN32(load_error ? load_error : ERROR_MOD_NOT_FOUND);
    if (!random_function && export_error == ERROR_PROC_NOT_FOUND) {
        // The observed Server 2022 Advapi32 export forwards to
        // CRYPTBASE.SystemFunction036, but GetProcAddress left that host unloaded.
        // Prepare the real System32 host only when the documented lookup fails;
        // continue calling the public Advapi32 export, never a replacement RNG.
        SetLastError(ERROR_SUCCESS);
        forwarder_host = LoadLibraryExW(L"cryptbase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        const DWORD host_error = forwarder_host ? ERROR_SUCCESS : GetLastError();
        if (trace_enabled()) {
            wchar_t host_path[MAX_PATH]{};
            if (forwarder_host) GetModuleFileNameW(forwarder_host, host_path, MAX_PATH);
            host_path[MAX_PATH - 1] = L'\0';
            std::fprintf(stderr, "[DirectStorage][thread=%lu] RNG forwarder host: "
                "module=%p load_error=%lu path=%ls\n", GetCurrentThreadId(),
                static_cast<void*>(forwarder_host), host_error, host_path);
            std::fflush(stderr);
        }
        if (!forwarder_host) return HRESULT_FROM_WIN32(host_error ? host_error : ERROR_MOD_NOT_FOUND);
        gta_native_probe_windows_rng("after explicit System32 RNG forwarder host load");
        SetLastError(ERROR_SUCCESS);
        random_function = GetProcAddress(module, "SystemFunction036");
        export_error = random_function ? ERROR_SUCCESS : GetLastError();
        trace_result("retry documented Advapi32 SystemFunction036 resolution", random_function
            ? S_OK : HRESULT_FROM_WIN32(export_error ? export_error : ERROR_PROC_NOT_FOUND));
    }
    if (!random_function) return HRESULT_FROM_WIN32(export_error ? export_error : ERROR_PROC_NOT_FOUND);
    using SystemRandom = BOOLEAN(WINAPI*)(PVOID, ULONG);
    BYTE probe[4]{};
    SetLastError(ERROR_SUCCESS);
    const BOOLEAN generated = reinterpret_cast<SystemRandom>(random_function)(probe, sizeof(probe));
    const DWORD random_error = generated ? ERROR_SUCCESS : GetLastError();
    SecureZeroMemory(probe, sizeof(probe));
    const HRESULT hr = generated ? S_OK
        : HRESULT_FROM_WIN32(random_error ? random_error : ERROR_GEN_FAILURE);
    trace_result("documented RtlGenRandom dependency probe", hr);
    return hr;
}

struct StorageRuntime {
    HMODULE random_provider = nullptr;
    HMODULE random_forwarder = nullptr;
    HMODULE core = nullptr;
    HMODULE module = nullptr;
    ComPtr<IDStorageFactory> factory;
    std::atomic<uint32_t> staging_mb{0};
    ~StorageRuntime() {
        trace("runtime factory release begin");
        factory.Reset();
        trace("runtime factory release end");
        if (module) {
            trace("FreeLibrary dstorage.dll begin");
            const BOOL freed = FreeLibrary(module);
            trace_result("FreeLibrary dstorage.dll end", freed ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
        }
        if (core) {
            trace("FreeLibrary dstoragecore.dll begin");
            const BOOL freed = FreeLibrary(core);
            trace_result("FreeLibrary dstoragecore.dll end", freed ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
        }
        if (random_provider) {
            trace("FreeLibrary RNG provider begin");
            const BOOL freed = FreeLibrary(random_provider);
            trace_result("FreeLibrary RNG provider end", freed ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
        }
        if (random_forwarder) {
            trace("FreeLibrary RNG forwarder host begin");
            const BOOL freed = FreeLibrary(random_forwarder);
            trace_result("FreeLibrary RNG forwarder host end", freed ? S_OK : HRESULT_FROM_WIN32(GetLastError()));
        }
    }
};

struct StorageContext { std::shared_ptr<StorageRuntime> runtime; };

struct StorageRequest {
    std::shared_ptr<StorageRuntime> runtime;
    ComPtr<IDStorageFile> file;
    ComPtr<IDStorageQueue> queue;
    ComPtr<IDStorageStatusArray> status;
    std::vector<uint8_t> output;
    ~StorageRequest() {
        // Cancellation alone does not guarantee that writes have stopped.
        // IDStorageQueue::Close does: dstorage.h documents that after Close
        // returns the queue will not complete any more requests.
        if (queue) {
            trace("CancelRequestsWithTag begin");
            queue->CancelRequestsWithTag(0, 0);
            trace("CancelRequestsWithTag end; queue Close begin");
            queue->Close();
            trace("queue Close end; queue release begin");
            queue.Reset();
            trace("queue release end");
        }
        trace("status release begin");
        status.Reset();
        trace("status release end; file release begin");
        file.Reset();
        trace("file release end; request destruction complete");
    }
};

std::wstring module_directory(const uint16_t* directory) {
    if (directory && directory[0]) {
        const std::filesystem::path path(reinterpret_cast<const wchar_t*>(directory));
        if (!path.is_absolute()) return {};
        return path.lexically_normal().wstring();
    }
    std::vector<wchar_t> buffer(32768);
    const DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!len || len >= buffer.size()) return {};
    return std::filesystem::path(std::wstring(buffer.data(), len)).parent_path().wstring();
}

HRESULT open_runtime(const uint16_t* directory, uint32_t staging_mb,
    std::shared_ptr<StorageRuntime>& out) {
    const auto dir = module_directory(directory);
    if (dir.empty()) return HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME);
    // The official dstorage.dll loader locates its core beside the executable
    // unless that executable exports DStorageSDKPath. This program does not
    // export a custom path, so reject relocated packages before initialization.
    // File identity handles canonical Windows paths with or without \\?\ prefixes.
    const auto executable_dir = module_directory(nullptr);
    std::error_code path_error;
    if (executable_dir.empty() ||
        !std::filesystem::equivalent(dir, executable_dir, path_error) || path_error) {
        trace("DirectStorage package must be beside executable; custom DStorageSDKPath is not configured");
        return HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME);
    }
    // DirectStorage's factory and staging configuration are process-wide. Keep
    // one owner for its DLLs/factory: callers may return raw COM interfaces whose
    // lifetimes are independent of a project context. Initialization and staging
    // changes are serialized; the vendor rejects resizing while files/queues
    // exist. Reopening with the same budget must not attempt such a resize.
    static std::mutex runtime_mutex;
    static std::shared_ptr<StorageRuntime> shared_runtime;
    const std::lock_guard<std::mutex> lock(runtime_mutex);
    constexpr uint32_t bytes_per_mb = 1024u * 1024u;
    if (staging_mb > UINT32_MAX / bytes_per_mb) return E_INVALIDARG;
    const uint32_t mb = staging_mb ? staging_mb : 32u;
    if (shared_runtime) {
        if (staging_mb && shared_runtime->staging_mb.load() != mb) {
            const HRESULT hr = shared_runtime->factory->SetStagingBufferSize(mb * bytes_per_mb);
            if (FAILED(hr)) return hr;
            shared_runtime->staging_mb.store(mb);
        }
        out = shared_runtime;
        return S_OK;
    }
    auto runtime = std::make_shared<StorageRuntime>();
    // DirectStorage 1.4's telemetry initializer calls rand_s while its core DLL
    // is attaching. Its static CRT aborts if SystemFunction036 cannot be resolved.
    // Prepare that documented Advapi32 dependency outside the loader lock and
    // retain it until after the core unloads; never replace or hook the RNG.
    // https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-rtlgenrandom
    HRESULT hr = load_random_provider(L"advapi32.dll", runtime->random_provider, runtime->random_forwarder);
    trace_result("prepare documented RtlGenRandom dependency", hr);
    if (FAILED(hr)) return hr;
    const auto core = (std::filesystem::path(dir) / L"dstoragecore.dll").wstring();
    const auto module = (std::filesystem::path(dir) / L"dstorage.dll").wstring();
    constexpr DWORD flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // Let the public loader initialize dstoragecore.dll in its supported order.
    trace("LoadLibraryExW dstorage.dll begin");
    runtime->module = LoadLibraryExW(module.c_str(), nullptr, flags);
    hr = runtime->module ? S_OK : HRESULT_FROM_WIN32(GetLastError());
    trace_result("LoadLibraryExW dstorage.dll end", hr);
    if (FAILED(hr)) return hr;
    const auto get_factory = reinterpret_cast<GetFactory>(GetProcAddress(runtime->module, "DStorageGetFactory"));
    if (!get_factory) return E_NOINTERFACE;
    trace("DStorageGetFactory begin");
    hr = get_factory(IID_PPV_ARGS(runtime->factory.GetAddressOf()));
    trace_result("DStorageGetFactory end", hr);
    if (FAILED(hr)) return hr;
    if (!runtime->factory) return E_UNEXPECTED;
    // Retain an owned reference to the core that the official loader initialized,
    // then require it to be the same file whose hash Rust already validated.
    trace("GetModuleHandleExW initialized dstoragecore.dll begin");
    const BOOL retained = GetModuleHandleExW(0, L"dstoragecore.dll", &runtime->core);
    hr = retained ? S_OK : HRESULT_FROM_WIN32(GetLastError());
    trace_result("GetModuleHandleExW initialized dstoragecore.dll end", hr);
    if (FAILED(hr)) return hr;
    std::vector<wchar_t> loaded_path(32768);
    const DWORD loaded_length = GetModuleFileNameW(runtime->core, loaded_path.data(),
        static_cast<DWORD>(loaded_path.size()));
    if (!loaded_length) return HRESULT_FROM_WIN32(GetLastError());
    if (loaded_length >= loaded_path.size()) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    path_error.clear();
    if (!std::filesystem::equivalent(core,
        std::wstring(loaded_path.data(), loaded_length), path_error) || path_error) {
        trace("initialized DirectStorage core differs from validated package file");
        return HRESULT_FROM_WIN32(ERROR_INVALID_DLL);
    }
    trace("initialized DirectStorage core matches validated package file");
    // DStorageSetConfiguration must precede GetFactory. Staging size is a
    // separate documented factory setting: apply it before opening files/queues.
    trace("SetStagingBufferSize begin");
    hr = runtime->factory->SetStagingBufferSize(mb * bytes_per_mb);
    trace_result("SetStagingBufferSize end", hr);
    if (FAILED(hr)) return hr;
    runtime->staging_mb.store(mb);
    shared_runtime = runtime;
    out = std::move(runtime);
    return S_OK;
}

HRESULT create_queue(StorageRequest& request, DSTORAGE_REQUEST_SOURCE_TYPE source, uint8_t format) {
    const auto priority = source == DSTORAGE_REQUEST_SOURCE_MEMORY
        ? DSTORAGE_PRIORITY_REALTIME : DSTORAGE_PRIORITY_NORMAL;
    ComPtr<IDStorageFactory1> factory1;
    trace("queue QueryInterface IDStorageFactory1 begin");
    HRESULT hr = request.runtime->factory.As(&factory1);
    trace_result("queue QueryInterface IDStorageFactory1 end", hr);
    if (SUCCEEDED(hr)) {
        DSTORAGE_QUEUE_DESC1 desc{};
        desc.SourceType = source;
        desc.Capacity = DSTORAGE_MIN_QUEUE_CAPACITY;
        desc.Priority = priority;
        desc.Name = "gta-native-desktop-stream";
        desc.CompressionFormat = static_cast<DSTORAGE_COMPRESSION_FORMAT>(format);
        // DirectStorage 1.4 requires CreateQueue1 for Zstd requests. Memory
        // destinations deliberately use the documented CPU decompression path.
        trace("CreateQueue1 begin");
        hr = factory1->CreateQueue1(&desc, IID_PPV_ARGS(request.queue.GetAddressOf()));
        trace_result("CreateQueue1 end", hr);
    } else {
        if (format == DSTORAGE_COMPRESSION_FORMAT_ZSTD) return hr;
        DSTORAGE_QUEUE_DESC desc{};
        desc.SourceType = source;
        desc.Capacity = DSTORAGE_MIN_QUEUE_CAPACITY;
        desc.Priority = priority;
        desc.Name = "gta-native-desktop-stream";
        trace("CreateQueue begin");
        hr = request.runtime->factory->CreateQueue(&desc, IID_PPV_ARGS(request.queue.GetAddressOf()));
        trace_result("CreateQueue end", hr);
    }
    if (FAILED(hr)) return hr;
    trace("CreateStatusArray begin");
    hr = request.runtime->factory->CreateStatusArray(1, "gta-native-desktop-status",
        IID_PPV_ARGS(request.status.GetAddressOf()));
    trace_result("CreateStatusArray end", hr);
    trace("queue factory1 release begin");
    factory1.Reset();
    trace("queue factory1 release end");
    return hr;
}

bool supported_format(uint8_t format) {
    return format == DSTORAGE_COMPRESSION_FORMAT_NONE ||
        format == DSTORAGE_COMPRESSION_FORMAT_GDEFLATE || format == DSTORAGE_COMPRESSION_FORMAT_ZSTD;
}

HRESULT wait_request(StorageRequest& request) {
    trace("wait GetHResult begin");
    const ULONGLONG deadline = GetTickCount64() + 10'000;
    HRESULT hr;
    while ((hr = request.status->GetHResult(0)) == E_PENDING) {
        if (GetTickCount64() >= deadline) {
            hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            trace_result("wait GetHResult timeout", hr);
            return hr;
        }
        Sleep(1);
    }
    trace_result("wait GetHResult end", hr);
    return hr;
}

HRESULT memory_roundtrip(const std::shared_ptr<StorageRuntime>& runtime,
    const void* source, uint32_t source_size, const void* expected, uint32_t output_size, uint8_t format) {
    StorageRequest request;
    request.runtime = runtime;
    request.output.resize(output_size);
    HRESULT hr = create_queue(request, DSTORAGE_REQUEST_SOURCE_MEMORY, format);
    if (FAILED(hr)) return hr;
    DSTORAGE_REQUEST native{};
    native.Options.CompressionFormat = static_cast<DSTORAGE_COMPRESSION_FORMAT>(format);
    native.Options.SourceType = DSTORAGE_REQUEST_SOURCE_MEMORY;
    native.Options.DestinationType = DSTORAGE_REQUEST_DESTINATION_MEMORY;
    native.Source.Memory.Source = source;
    native.Source.Memory.Size = source_size;
    native.Destination.Memory.Buffer = request.output.data();
    native.Destination.Memory.Size = output_size;
    native.UncompressedSize = output_size;
    trace("memory EnqueueRequest begin");
    request.queue->EnqueueRequest(&native);
    trace("memory EnqueueRequest end; EnqueueStatus begin");
    request.queue->EnqueueStatus(request.status.Get(), 0);
    trace("memory EnqueueStatus end; Submit begin");
    request.queue->Submit();
    trace("memory Submit end");
    hr = wait_request(request);
    if (FAILED(hr)) return hr; // RAII Close completes before source/output die.
    hr = std::memcmp(expected, request.output.data(), output_size) == 0 ? S_OK : HRESULT_FROM_WIN32(ERROR_CRC);
    trace_result("memory byte verification end", hr);
    return hr;
}
} // namespace

extern "C" void gta_native_probe_windows_rng(const char* stage) {
    const DWORD saved_error = GetLastError();
    if (trace_enabled()) {
        std::fprintf(stderr, "[Windows RNG][thread=%lu] checkpoint=%s\n",
            GetCurrentThreadId(), stage ? stage : "unspecified");
        wchar_t directory[MAX_PATH]{}, owner_path[MAX_PATH]{};
        SetLastError(ERROR_SUCCESS);
        const DWORD directory_length = GetDllDirectoryW(MAX_PATH, directory);
        const DWORD directory_error = GetLastError();
        HMODULE owner = nullptr;
        const BOOL owner_found = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&GetProcAddress), &owner);
        if (owner_found) GetModuleFileNameW(owner, owner_path, MAX_PATH);
        directory[MAX_PATH - 1] = owner_path[MAX_PATH - 1] = L'\0';
        std::fprintf(stderr, "[Windows RNG] DllDirectory=%ls length=%lu error=%lu "
            "GetProcAddress=%p owner=%ls\n", directory, directory_length, directory_error,
            reinterpret_cast<void*>(&GetProcAddress), owner_path);
        trace_loaded_export(L"advapi32.dll", "SystemFunction036");
        trace_loaded_export(L"cryptbase.dll", "SystemFunction036");
        trace_loaded_export(L"bcryptprimitives.dll", "ProcessPrng");
        std::fflush(stderr);
    }
    SetLastError(saved_error);
}

extern "C" int32_t gta_ds_get_factory(const uint16_t* directory, const uint8_t* iid, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!iid) return E_INVALIDARG;
    GUID requested{};
    std::memcpy(&requested, iid, sizeof(requested));
    // Accept only interface IDs defined in our pinned desktop SDK. No unknown
    // IID is treated as an Xbox-compatible desktop vtable.
    if (requested != __uuidof(IDStorageFactory) && requested != __uuidof(IDStorageFactory1) &&
        requested != __uuidof(IDStorageCustomDecompressionQueue) &&
        requested != __uuidof(IDStorageCustomDecompressionQueue1)) return E_NOINTERFACE;
    try {
        std::shared_ptr<StorageRuntime> runtime;
        const HRESULT hr = open_runtime(directory, 0, runtime);
        if (FAILED(hr)) return hr;
        ComPtr<IUnknown> result;
        const HRESULT queried = runtime->factory->QueryInterface(requested,
            reinterpret_cast<void**>(result.GetAddressOf()));
        if (FAILED(queried)) return queried;
        if (!result) return E_UNEXPECTED;
        *out = result.Detach(); // Caller owns a COM ref; DLL owner lasts until process exit.
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_ds_context_create(const uint16_t* directory, uint32_t staging_mb, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    try {
        auto context = std::make_unique<StorageContext>();
        const HRESULT hr = open_runtime(directory, staging_mb, context->runtime);
        if (FAILED(hr)) return hr;
        *out = context.release();
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" void gta_ds_context_destroy(void* context) { delete static_cast<StorageContext*>(context); }

extern "C" int32_t gta_ds_read_file(void* context, const uint16_t* path, uint64_t offset,
    uint32_t compressed_size, uint32_t output_size, uint8_t format, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!context || !path || !path[0] || !compressed_size || !output_size || !supported_format(format)) return E_INVALIDARG;
    if (format == DSTORAGE_COMPRESSION_FORMAT_NONE && compressed_size != output_size) return E_INVALIDARG;
    if (offset > std::numeric_limits<uint64_t>::max() - compressed_size) return E_INVALIDARG;
    try {
        auto request = std::make_unique<StorageRequest>();
        request->runtime = static_cast<StorageContext*>(context)->runtime;
        HRESULT hr = request->runtime->factory->OpenFile(reinterpret_cast<const wchar_t*>(path),
            IID_PPV_ARGS(request->file.GetAddressOf()));
        if (FAILED(hr)) return hr;
        BY_HANDLE_FILE_INFORMATION info{};
        hr = request->file->GetFileInformation(&info);
        if (FAILED(hr)) return hr;
        const uint64_t file_size = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        if (offset + compressed_size > file_size) return HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
        request->output.resize(output_size);
        hr = create_queue(*request, DSTORAGE_REQUEST_SOURCE_FILE, format);
        if (FAILED(hr)) return hr;
        DSTORAGE_REQUEST native{};
        native.Options.CompressionFormat = static_cast<DSTORAGE_COMPRESSION_FORMAT>(format);
        native.Options.SourceType = DSTORAGE_REQUEST_SOURCE_FILE;
        native.Options.DestinationType = DSTORAGE_REQUEST_DESTINATION_MEMORY;
        native.Source.File.Source = request->file.Get();
        native.Source.File.Offset = offset;
        native.Source.File.Size = compressed_size;
        native.Destination.Memory.Buffer = request->output.data();
        native.Destination.Memory.Size = output_size;
        native.UncompressedSize = output_size;
        trace("file EnqueueRequest begin");
        request->queue->EnqueueRequest(&native);
        trace("file EnqueueRequest end; EnqueueStatus begin");
        request->queue->EnqueueStatus(request->status.Get(), 0);
        trace("file EnqueueStatus end; Submit begin");
        request->queue->Submit();
        trace("file Submit end");
        *out = request.release();
        return S_OK;
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_ds_request_poll(void* raw, void* destination, size_t capacity, size_t* written) {
    if (!written) return E_POINTER;
    *written = 0;
    if (!raw) return E_INVALIDARG;
    const auto& request = *static_cast<StorageRequest*>(raw);
    const HRESULT hr = request.status->GetHResult(0);
    if (hr == E_PENDING) return S_FALSE;
    if (FAILED(hr)) return hr;
    *written = request.output.size();
    if (!destination || capacity < request.output.size()) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    std::memcpy(destination, request.output.data(), request.output.size());
    return S_OK;
}

extern "C" void gta_ds_request_destroy(void* request) { delete static_cast<StorageRequest*>(request); }

extern "C" int32_t gta_ds_codec_self_test(void* context, uint8_t format) {
    if (!context || format == DSTORAGE_COMPRESSION_FORMAT_NONE || !supported_format(format)) return E_INVALIDARG;
    try {
        const auto& runtime = static_cast<StorageContext*>(context)->runtime;
        const auto create = reinterpret_cast<CreateCodec>(GetProcAddress(runtime->module, "DStorageCreateCompressionCodec"));
        if (!create) return E_NOINTERFACE;
        ComPtr<IDStorageCompressionCodec> codec;
        trace("self-test DStorageCreateCompressionCodec begin");
        HRESULT hr = create(static_cast<DSTORAGE_COMPRESSION_FORMAT>(format), 1, IID_PPV_ARGS(codec.GetAddressOf()));
        trace_result("self-test DStorageCreateCompressionCodec end", hr);
        if (FAILED(hr)) return hr;
        std::vector<uint8_t> input(256 * 1024);
        for (size_t i = 0; i < input.size(); ++i) input[i] = static_cast<uint8_t>((i * 37 + i / 17) & 255);
        std::vector<uint8_t> compressed(codec->CompressBufferBound(input.size()));
        size_t compressed_size = 0;
        hr = codec->CompressBuffer(input.data(), input.size(), DSTORAGE_COMPRESSION_DEFAULT,
            compressed.data(), compressed.size(), &compressed_size);
        if (FAILED(hr)) return hr;
        if (compressed_size > UINT32_MAX) return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
        return memory_roundtrip(runtime, compressed.data(), static_cast<uint32_t>(compressed_size),
            input.data(), static_cast<uint32_t>(input.size()), format);
    } catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
      catch (...) { return E_FAIL; }
}

extern "C" int32_t gta_ds_probe_and_self_test(const uint16_t* directory, void* device,
    uint32_t staging_mb, GtaDirectStorageReport* report) {
    if (!report) return E_POINTER;
    *report = {};
    report->factory_hresult = E_FAIL;
    report->queue_hresult = E_NOTIMPL;
    (void)device;
    trace("probe begin");
    try {
        std::shared_ptr<StorageRuntime> runtime;
        HRESULT hr = open_runtime(directory, staging_mb, runtime);
        report->factory_hresult = hr;
        if (FAILED(hr)) return hr;
        report->available = 1;
        report->core_loaded = 1;
        report->staging_buffer_mb = runtime->staging_mb.load();
        // Exercise the exact forwarding entry point, including the extension
        // IIDs, rather than accepting name/IID presence as a successful binding.
        for (const GUID& iid : {__uuidof(IDStorageFactory), __uuidof(IDStorageFactory1),
            __uuidof(IDStorageCustomDecompressionQueue), __uuidof(IDStorageCustomDecompressionQueue1)}) {
            ComPtr<IUnknown> forwarded;
            hr = gta_ds_get_factory(directory, reinterpret_cast<const uint8_t*>(&iid),
                reinterpret_cast<void**>(forwarded.GetAddressOf()));
            if (FAILED(hr)) { report->factory_hresult = hr; return hr; }
        }
        ComPtr<IDStorageFactory1> factory1;
        trace("probe QueryInterface IDStorageFactory1 begin");
        hr = runtime->factory.As(&factory1);
        trace_result("probe QueryInterface IDStorageFactory1 end", hr);
        report->factory1_available = SUCCEEDED(hr) ? 1u : 0u;
        const auto create = reinterpret_cast<CreateCodec>(GetProcAddress(runtime->module, "DStorageCreateCompressionCodec"));
        if (create) {
            ComPtr<IDStorageCompressionCodec> codec;
            trace("probe GDeflate codec create begin");
            hr = create(DSTORAGE_COMPRESSION_FORMAT_GDEFLATE, 1, IID_PPV_ARGS(codec.GetAddressOf()));
            trace_result("probe GDeflate codec create end", hr);
            report->gdeflate_codec_available = SUCCEEDED(hr) ? 1u : 0u;
            trace("probe GDeflate codec release begin");
            codec.Reset();
            trace("probe GDeflate codec release end; Zstd codec create begin");
            hr = create(DSTORAGE_COMPRESSION_FORMAT_ZSTD, 1, IID_PPV_ARGS(codec.GetAddressOf()));
            trace_result("probe Zstd codec create end", hr);
            report->zstd_codec_available = SUCCEEDED(hr) ? 1u : 0u;
            trace("probe Zstd codec release begin");
            codec.Reset();
            trace("probe Zstd codec release end");
        }
        const uint8_t payload[] = "DirectStorage desktop memory queue byte verification";
        hr = memory_roundtrip(runtime, payload, sizeof(payload), payload, sizeof(payload), DSTORAGE_COMPRESSION_FORMAT_NONE);
        report->queue_hresult = hr;
        report->live_queue_verified = SUCCEEDED(hr) ? 1u : 0u;
        trace("probe factory1 release begin");
        factory1.Reset();
        trace("probe factory1 release end");
        trace_result("probe return; runtime destruction follows", hr);
        return hr;
    } catch (const std::bad_alloc&) { return report->factory_hresult = E_OUTOFMEMORY; }
      catch (...) { return report->factory_hresult = E_FAIL; }
}
