#pragma once

#include <stddef.h>
#include <stdint.h>

// Project-owned C ABI for documented desktop SDKs. These are not console ABIs.
// Every returned opaque handle has an explicit destroy function. No C++ exception
// is permitted across this boundary.
#ifdef __cplusplus
extern "C" {
#endif

typedef struct GtaGpuBudget {
    uint64_t local_budget_bytes;
    uint64_t local_usage_bytes;
    uint64_t nonlocal_budget_bytes;
    uint64_t nonlocal_usage_bytes;
    uint64_t allocation_bytes;
    uint64_t block_bytes;
} GtaGpuBudget;

int32_t gta_gpu_allocator_create(void* device, void* adapter, void** allocator);
void gta_gpu_allocator_destroy(void* allocator);
int32_t gta_gpu_allocator_budget(void* allocator, uint32_t frame, GtaGpuBudget* budget);
// resource_desc / clear_value use the official desktop D3D12 structures. The
// returned resource owns a separate COM reference; release it before allocation.
int32_t gta_gpu_create_resource(void* allocator, const void* resource_desc,
    uint32_t heap_type, uint32_t initial_state, const void* clear_value,
    void** allocation, void** resource);
void gta_gpu_allocation_destroy(void* allocation);

typedef struct GtaTextureInfo {
    uint64_t width;
    uint64_t height;
    uint64_t depth;
    uint64_t array_size;
    uint64_t mip_levels;
    uint64_t image_count;
    uint32_t format;
    uint32_t dimension;
} GtaTextureInfo;

int32_t gta_texture_load_dds(const void* bytes, size_t size, void** texture);
int32_t gta_texture_create_rgba8(uint32_t width, uint32_t height,
    const uint8_t* pixels, size_t size, size_t row_pitch, void** texture);
void gta_texture_destroy(void* texture);
int32_t gta_texture_info(void* texture, GtaTextureInfo* info);
int32_t gta_texture_generate_mips(void* texture);
int32_t gta_texture_convert(void* texture, uint32_t dxgi_format);
// CPU BCn compression uses the official DirectXTex implementation (SSE2 baseline).
int32_t gta_texture_compress(void* texture, uint32_t dxgi_format);
int32_t gta_texture_resource_desc(void* texture, void* resource_desc);
// Record all subresources with official pitch/plane handling. Returned texture
// starts in COPY_DEST; upload and texture allocations must survive GPU execution.
int32_t gta_texture_record_upload(void* texture, void* device, void* allocator,
    void* command_list, void** texture_allocation, void** texture_resource,
    void** upload_allocation, void** upload_resource);

typedef struct GtaNativeTextureTestReport {
    uint32_t mip_levels;
    uint32_t bcn_verified;
    uint64_t roundtrip_bytes;
    uint64_t allocator_budget_bytes;
} GtaNativeTextureTestReport;
// Isolated synthetic test: official mip/DDS/BCn processing plus GPU upload,
// readback and byte comparison, using the supplied renderer device/allocator.
int32_t gta_texture_gpu_self_test(void* device, void* allocator, void* queue,
    GtaNativeTextureTestReport* report);

typedef struct GtaFfxSelfTestReport {
    uint64_t provider_count;
    uint64_t provider_version;
    uint64_t readback_bytes;
    uint32_t shader_model;
    uint32_t wave_ops;
    uint32_t wave_lane_min;
    uint32_t wave_lane_max;
    uint32_t context_created;
    uint32_t dispatches_verified;
    uint32_t stage;
    uint32_t ffx_return_code;
    float max_absolute_error;
    uint32_t reserved;
} GtaFfxSelfTestReport;

// functions points to the official ffxFunctions table from the pinned desktop
// loader. Synthetic inputs only; this creates its own queue and waits for GPU
// completion before releasing any context/resource. No console ABI is inferred.
int32_t gta_ffx_upscale_self_test(void* device, const void* functions,
    GtaFfxSelfTestReport* report);

typedef struct GtaDirectStorageReport {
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
} GtaDirectStorageReport;

// Trace-only inspection of already loaded Windows RNG export tables. Does not
// load modules, resolve forwarders, execute RNG functions, or retain handles.
void gta_native_probe_windows_rng(const char* stage);

int32_t gta_ds_probe_and_self_test(const uint16_t* dll_dir, void* device,
    uint32_t staging_mb, GtaDirectStorageReport* report);
// Query only pinned desktop interfaces through the same initialized loader.
// Caller releases its COM reference; the DLL/factory owner lasts until process exit.
int32_t gta_ds_get_factory(const uint16_t* dll_dir, const uint8_t* iid, void** factory);
int32_t gta_ds_context_create(const uint16_t* dll_dir, uint32_t staging_mb, void** context);
void gta_ds_context_destroy(void* context);
int32_t gta_ds_read_file(void* context, const uint16_t* path, uint64_t offset,
    uint32_t compressed_size, uint32_t output_size, uint8_t format, void** request);
// S_FALSE: pending, *written=0. S_OK: copied. INSUFFICIENT_BUFFER: *written is
// required size. Each request owns its output and retains its DLLs/factory.
int32_t gta_ds_request_poll(void* request, void* destination, size_t capacity, size_t* written);
// Cancel and Close the queue before releasing any request memory, even on timeout.
void gta_ds_request_destroy(void* request);
int32_t gta_ds_codec_self_test(void* context, uint8_t format);

#ifdef __cplusplus
}
#endif
