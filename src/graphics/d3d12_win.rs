//! Native Windows x64 DirectX 12 renderer built directly on Microsoft Win32/DXGI/D3D12 APIs.
//!
//! Features:
//! - Dynamic DirectX 12 Agility SDK loading (`ID3D12SDKConfiguration1::CreateDeviceFactory`)
//!   reading the exact `D3D12SDKVersion` from `<game_dir>\D3D12\D3D12Core.dll` when available
//! - DXGI 1.6 high-performance adapter selection (+ explicit WARP fallback) and `IDXGIAdapter3` VRAM budget query
//! - Highest supported D3D12 feature level (>= 12_0) + descending Shader Model probe (6.9 down to 5.1)
//!   + DXR / Mesh Shader / Architecture (UMA vs discrete GPU) / Enhanced Barriers probing
//! - Dedicated Direct, Async Compute, and Copy command queues
//! - Triple-buffered flip-model swap chain with tearing & dynamic resize support
//! - RTV / DSV / shader-visible CBV-SRV-UAV descriptor heaps
//! - Fence + Win32 Event GPU synchronization and clean RAII shutdown

use super::{
    DescriptorAllocator, ExtendedD3D12Caps, FRAME_BUFFER_COUNT, FrameSyncRing, GpuCapabilities,
    OffscreenSelfTestReport,
};
use std::ffi::{CString, c_void};
use std::mem::ManuallyDrop;
use std::path::Path;
use windows::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, HWND};
use windows::Win32::Graphics::Direct3D::{
    D3D_FEATURE_LEVEL, D3D_FEATURE_LEVEL_12_0, D3D_FEATURE_LEVEL_12_1, D3D_FEATURE_LEVEL_12_2,
    ID3DBlob,
};
use windows::Win32::Graphics::Direct3D12::{
    CLSID_D3D12SDKConfiguration, D3D_ROOT_SIGNATURE_VERSION_1_1, D3D_SHADER_MODEL,
    D3D_SHADER_MODEL_5_1, D3D_SHADER_MODEL_6_0, D3D_SHADER_MODEL_6_1, D3D_SHADER_MODEL_6_2,
    D3D_SHADER_MODEL_6_3, D3D_SHADER_MODEL_6_4, D3D_SHADER_MODEL_6_5, D3D_SHADER_MODEL_6_6,
    D3D_SHADER_MODEL_6_7, D3D_SHADER_MODEL_6_8, D3D_SHADER_MODEL_6_9,
    D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS, D3D12_CLEAR_VALUE,
    D3D12_COMMAND_LIST_TYPE_COMPUTE, D3D12_COMMAND_LIST_TYPE_COPY, D3D12_COMMAND_LIST_TYPE_DIRECT,
    D3D12_COMMAND_QUEUE_DESC, D3D12_COMMAND_QUEUE_FLAG_NONE, D3D12_CPU_DESCRIPTOR_HANDLE,
    D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_DESCRIPTOR_HEAP_DESC,
    D3D12_DESCRIPTOR_HEAP_FLAG_NONE, D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
    D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV, D3D12_DESCRIPTOR_HEAP_TYPE_DSV,
    D3D12_DESCRIPTOR_HEAP_TYPE_RTV, D3D12_ELEMENTS_LAYOUT_ARRAY, D3D12_FEATURE_ARCHITECTURE1,
    D3D12_FEATURE_D3D12_OPTIONS, D3D12_FEATURE_D3D12_OPTIONS5, D3D12_FEATURE_D3D12_OPTIONS7,
    D3D12_FEATURE_D3D12_OPTIONS12, D3D12_FEATURE_DATA_ARCHITECTURE1,
    D3D12_FEATURE_DATA_D3D12_OPTIONS, D3D12_FEATURE_DATA_D3D12_OPTIONS5,
    D3D12_FEATURE_DATA_D3D12_OPTIONS7, D3D12_FEATURE_DATA_D3D12_OPTIONS12,
    D3D12_FEATURE_DATA_SHADER_MODEL, D3D12_FEATURE_SHADER_MODEL, D3D12_FENCE_FLAG_NONE,
    D3D12_HEAP_FLAG_NONE, D3D12_HEAP_PROPERTIES, D3D12_HEAP_TYPE_DEFAULT,
    D3D12_MEMORY_POOL_UNKNOWN, D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_PREFER_FAST_TRACE,
    D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO,
    D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL, D3D12_RESOURCE_BARRIER,
    D3D12_RESOURCE_BARRIER_0, D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
    D3D12_RESOURCE_BARRIER_FLAG_NONE, D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
    D3D12_RESOURCE_DESC, D3D12_RESOURCE_DIMENSION_TEXTURE2D, D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET,
    D3D12_RESOURCE_STATE_COMMON, D3D12_RESOURCE_STATE_PRESENT,
    D3D12_RESOURCE_STATE_RENDER_TARGET, D3D12_RESOURCE_STATES,
    D3D12_RESOURCE_TRANSITION_BARRIER, D3D12_ROOT_SIGNATURE_DESC1,
    D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT,
    D3D12_TEXTURE_LAYOUT_UNKNOWN, D3D12_VERSIONED_ROOT_SIGNATURE_DESC,
    D3D12_VERSIONED_ROOT_SIGNATURE_DESC_0, D3D12CreateDevice, D3D12GetDebugInterface,
    D3D12GetInterface, D3D12SerializeVersionedRootSignature, ID3D12CommandAllocator,
    ID3D12CommandList, ID3D12CommandQueue, ID3D12Debug, ID3D12DescriptorHeap, ID3D12Device,
    ID3D12Device5, ID3D12DeviceFactory, ID3D12Fence, ID3D12GraphicsCommandList, ID3D12Resource,
    ID3D12SDKConfiguration1,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory2, DXGI_CREATE_FACTORY_DEBUG, DXGI_CREATE_FACTORY_FLAGS,
    DXGI_FEATURE_PRESENT_ALLOW_TEARING, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
    DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_PRESENT, DXGI_PRESENT_ALLOW_TEARING,
    DXGI_QUERY_VIDEO_MEMORY_INFO, DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
    DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT, IDXGIAdapter1, IDXGIAdapter3,
    IDXGIFactory4, IDXGIFactory5, IDXGIFactory6, IDXGISwapChain3,
};
use windows::Win32::System::LibraryLoader::{
    DONT_RESOLVE_DLL_REFERENCES, GetProcAddress, LoadLibraryExW,
};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};
use windows::core::{Interface, PCSTR, PCWSTR};

#[cfg(has_native_sdk_bridge)]
#[repr(C)]
#[derive(Default)]
struct GtaD3D12ExtendedCapsFfi {
    valid: u32,
    wave_ops: u32,
    wave_lane_count_min: u32,
    wave_lane_count_max: u32,
    standard_swizzle_64kb: u32,
    sampler_feedback_tier: u32,
    vrs_tier: u32,
    gpu_upload_heap_supported: u32,
    work_graphs_tier: u32,
    max_gpu_va_bits_per_resource: u32,
    max_gpu_va_bits_per_process: u32,
    tight_alignment_tier: u32,
}

#[cfg(has_native_sdk_bridge)]
unsafe extern "C" {
    fn gta_d3d12_probe_extended(
        device_ptr: *mut c_void,
        out_caps: *mut GtaD3D12ExtendedCapsFfi,
    ) -> i32;
}

fn probe_extended_caps(device: &ID3D12Device) -> ExtendedD3D12Caps {
    #[cfg(has_native_sdk_bridge)]
    {
        let mut raw = GtaD3D12ExtendedCapsFfi::default();
        let hr = unsafe { gta_d3d12_probe_extended(device.as_raw(), &mut raw) };
        if hr >= 0 && raw.valid != 0 {
            return ExtendedD3D12Caps {
                valid: true,
                wave_ops: raw.wave_ops != 0,
                wave_lane_count_min: raw.wave_lane_count_min,
                wave_lane_count_max: raw.wave_lane_count_max,
                standard_swizzle_64kb: raw.standard_swizzle_64kb != 0,
                sampler_feedback_tier: raw.sampler_feedback_tier,
                vrs_tier: raw.vrs_tier,
                gpu_upload_heap_supported: raw.gpu_upload_heap_supported != 0,
                work_graphs_tier: raw.work_graphs_tier,
                max_gpu_va_bits_per_resource: raw.max_gpu_va_bits_per_resource,
                max_gpu_va_bits_per_process: raw.max_gpu_va_bits_per_process,
                tight_alignment_tier: raw.tight_alignment_tier,
            };
        }
    }
    let _ = device;
    ExtendedD3D12Caps::default()
}

struct SwapChainState {
    swap_chain: IDXGISwapChain3,
    back_buffers: Vec<ID3D12Resource>,
    rtv_slots: [u32; FRAME_BUFFER_COUNT],
    width: u32,
    height: u32,
    vsync: bool,
}

pub struct D3D12Renderer {
    _factory: IDXGIFactory4,
    _agility_factory: Option<ID3D12DeviceFactory>,
    adapter: IDXGIAdapter1,
    device: ID3D12Device,
    device5: Option<ID3D12Device5>,
    direct_queue: ID3D12CommandQueue,
    _compute_queue: ID3D12CommandQueue,
    _copy_queue: ID3D12CommandQueue,
    command_allocators: [ID3D12CommandAllocator; FRAME_BUFFER_COUNT],
    command_list: ID3D12GraphicsCommandList,
    rtv_heap: ID3D12DescriptorHeap,
    rtv_descriptor_size: u32,
    rtv_alloc: DescriptorAllocator,
    _dsv_heap: ID3D12DescriptorHeap,
    _srv_heap: ID3D12DescriptorHeap,
    fence: ID3D12Fence,
    fence_event: HANDLE,
    sync_ring: FrameSyncRing,
    swap_chain: Option<SwapChainState>,
    pub capabilities: GpuCapabilities,
}

impl D3D12Renderer {
    pub fn initialize(
        hwnd: Option<HWND>,
        width: u32,
        height: u32,
        vsync: bool,
        use_warp: bool,
        enable_debug_layer: bool,
        agility_search_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let mut factory_flags = DXGI_CREATE_FACTORY_FLAGS(0);
        if enable_debug_layer {
            let mut debug: Option<ID3D12Debug> = None;
            if unsafe { D3D12GetDebugInterface(&mut debug) }.is_ok() {
                if let Some(d) = debug {
                    unsafe { d.EnableDebugLayer() };
                    factory_flags = DXGI_CREATE_FACTORY_DEBUG;
                }
            }
        }

        let factory: IDXGIFactory4 = unsafe { CreateDXGIFactory2(factory_flags) }
            .map_err(|e| format!("CreateDXGIFactory2 failed: {e}"))?;

        let tearing_supported = query_tearing_support(&factory);
        let (adapter, is_warp) = select_adapter(&factory, use_warp)?;
        let adapter_desc = unsafe { adapter.GetDesc1() }
            .map_err(|e| format!("IDXGIAdapter1::GetDesc1 failed: {e}"))?;
        let name_end = adapter_desc
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(adapter_desc.Description.len());
        let adapter_name = String::from_utf16_lossy(&adapter_desc.Description[..name_end]);

        let (vram_budget, vram_usage) = query_adapter_vram_budget(&adapter);

        // Attempt dynamic DirectX 12 Agility SDK loading from `<dir>\D3D12\D3D12Core.dll` first,
        // transparently falling back to inbox Windows D3D12 when unavailable.
        let (agility_factory, agility_sdk_version) =
            try_create_agility_device_factory(agility_search_dir);

        let (device, feature_level) =
            create_device_highest_fl(&adapter, agility_factory.as_ref())?;
        let device5 = device.cast::<ID3D12Device5>().ok();
        let capabilities = probe_capabilities(
            &device,
            adapter_name,
            adapter_desc.VendorId,
            adapter_desc.DeviceId,
            adapter_desc.DedicatedVideoMemory as u64,
            adapter_desc.SharedSystemMemory as u64,
            vram_budget,
            vram_usage,
            is_warp,
            agility_sdk_version,
            feature_level,
            tearing_supported,
        );

        let direct_queue = create_command_queue(&device, D3D12_COMMAND_LIST_TYPE_DIRECT)?;
        let compute_queue = create_command_queue(&device, D3D12_COMMAND_LIST_TYPE_COMPUTE)?;
        let copy_queue = create_command_queue(&device, D3D12_COMMAND_LIST_TYPE_COPY)?;

        let alloc0 = create_command_allocator(&device)?;
        let alloc1 = create_command_allocator(&device)?;
        let alloc2 = create_command_allocator(&device)?;
        let command_allocators = [alloc0, alloc1, alloc2];

        let command_list: ID3D12GraphicsCommandList = unsafe {
            device.CreateCommandList(
                0,
                D3D12_COMMAND_LIST_TYPE_DIRECT,
                &command_allocators[0],
                None,
            )
        }
        .map_err(|e| format!("CreateCommandList failed: {e}"))?;
        unsafe { command_list.Close() }
            .map_err(|e| format!("Initial CommandList::Close failed: {e}"))?;

        let rtv_heap = create_descriptor_heap(
            &device,
            D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
            32,
            D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
        )?;
        let dsv_heap = create_descriptor_heap(
            &device,
            D3D12_DESCRIPTOR_HEAP_TYPE_DSV,
            16,
            D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
        )?;
        let srv_heap = create_descriptor_heap(
            &device,
            D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV,
            65_536,
            D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE,
        )?;
        let rtv_descriptor_size =
            unsafe { device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV) };
        let mut rtv_alloc = DescriptorAllocator::new(32);

        let fence: ID3D12Fence = unsafe { device.CreateFence(0, D3D12_FENCE_FLAG_NONE) }
            .map_err(|e| format!("CreateFence failed: {e}"))?;
        let fence_event = unsafe { CreateEventW(None, false, false, None) }
            .map_err(|e| format!("CreateEventW failed: {e}"))?;

        let swap_chain = if let Some(win_hwnd) = hwnd {
            let sc = create_swap_chain(
                &factory,
                &direct_queue,
                win_hwnd,
                width.max(1),
                height.max(1),
                tearing_supported,
            )?;
            let rtv_slots = [
                rtv_alloc.allocate().ok_or("RTV heap exhausted")?,
                rtv_alloc.allocate().ok_or("RTV heap exhausted")?,
                rtv_alloc.allocate().ok_or("RTV heap exhausted")?,
            ];
            let back_buffers = create_swap_chain_rtvs(
                &device,
                &sc,
                &rtv_heap,
                rtv_descriptor_size,
                &rtv_slots,
            )?;
            Some(SwapChainState {
                swap_chain: sc,
                back_buffers,
                rtv_slots,
                width: width.max(1),
                height: height.max(1),
                vsync,
            })
        } else {
            None
        };

        Ok(Self {
            _factory: factory,
            _agility_factory: agility_factory,
            adapter,
            device,
            device5,
            direct_queue,
            _compute_queue: compute_queue,
            _copy_queue: copy_queue,
            command_allocators,
            command_list,
            rtv_heap,
            rtv_descriptor_size,
            rtv_alloc,
            _dsv_heap: dsv_heap,
            _srv_heap: srv_heap,
            fence,
            fence_event,
            sync_ring: FrameSyncRing::new(),
            swap_chain,
            capabilities,
        })
    }

    pub fn device(&self) -> &ID3D12Device {
        &self.device
    }

    /// Borrow raw `ID3D12Device*` pointer (valid while `D3D12Renderer` stays alive) for FFX/DirectStorage bridges.
    pub fn device_raw_ptr(&self) -> *mut c_void {
        self.device.as_raw()
    }

    pub fn query_vram_budget(&self) -> (u64, u64) {
        query_adapter_vram_budget(&self.adapter)
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), String> {
        let w = width.max(1);
        let h = height.max(1);
        let needs_resize = self
            .swap_chain
            .as_ref()
            .is_some_and(|sc| sc.width != w || sc.height != h);
        if !needs_resize {
            return Ok(());
        }

        self.wait_for_gpu()?;
        let tearing = self.capabilities.tearing_supported;
        let sc_state = self.swap_chain.as_mut().ok_or("no swap chain attached")?;
        sc_state.back_buffers.clear();

        let flags = if tearing {
            DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32
        } else {
            0
        };
        unsafe {
            sc_state.swap_chain.ResizeBuffers(
                FRAME_BUFFER_COUNT as u32,
                w,
                h,
                DXGI_FORMAT_R8G8B8A8_UNORM,
                windows::Win32::Graphics::Dxgi::DXGI_SWAP_CHAIN_FLAG(flags as i32),
            )
        }
        .map_err(|e| format!("IDXGISwapChain::ResizeBuffers({w}x{h}) failed: {e}"))?;

        sc_state.back_buffers = create_swap_chain_rtvs(
            &self.device,
            &sc_state.swap_chain,
            &self.rtv_heap,
            self.rtv_descriptor_size,
            &sc_state.rtv_slots,
        )?;
        sc_state.width = w;
        sc_state.height = h;
        Ok(())
    }

    /// Apply VSync to the currently owned desktop swap chain.
    pub fn set_vsync(&mut self, enabled: bool) {
        if let Some(swap) = self.swap_chain.as_mut() { swap.vsync = enabled; }
    }

    /// Record, submit, and present one real DirectX 12 frame on the attached swap chain.
    pub fn render_frame(&mut self, clear_rgba: [f32; 4]) -> Result<(), String> {
        let (frame_idx, rtv_slot, vsync) = {
            let sc = self.swap_chain.as_ref().ok_or("no swap chain attached")?;
            let idx = unsafe { sc.swap_chain.GetCurrentBackBufferIndex() } as usize
                % FRAME_BUFFER_COUNT;
            (idx, sc.rtv_slots[idx], sc.vsync)
        };

        let required = self.sync_ring.required_fence_for_slot(frame_idx);
        self.wait_for_fence_value(required)?;
        self.rtv_alloc.collect_completed(unsafe { self.fence.GetCompletedValue() });

        let allocator = &self.command_allocators[frame_idx];
        unsafe { allocator.Reset() }.map_err(|e| format!("CommandAllocator::Reset failed: {e}"))?;
        unsafe { self.command_list.Reset(allocator, None) }
            .map_err(|e| format!("CommandList::Reset failed: {e}"))?;

        let back_buffer = &self.swap_chain.as_ref().unwrap().back_buffers[frame_idx];
        emit_transition_barrier(
            &self.command_list,
            back_buffer,
            D3D12_RESOURCE_STATE_PRESENT,
            D3D12_RESOURCE_STATE_RENDER_TARGET,
        );

        let rtv_handle = self.rtv_handle(rtv_slot);
        unsafe {
            self.command_list
                .OMSetRenderTargets(1, Some(&rtv_handle), false, None);
            self.command_list
                .ClearRenderTargetView(rtv_handle, &clear_rgba, None);
        }

        emit_transition_barrier(
            &self.command_list,
            back_buffer,
            D3D12_RESOURCE_STATE_RENDER_TARGET,
            D3D12_RESOURCE_STATE_PRESENT,
        );

        unsafe { self.command_list.Close() }
            .map_err(|e| format!("CommandList::Close failed: {e}"))?;

        let lists: [Option<ID3D12CommandList>; 1] = [Some(self.command_list.cast().unwrap())];
        unsafe { self.direct_queue.ExecuteCommandLists(&lists) };

        let sc = &self.swap_chain.as_ref().unwrap().swap_chain;
        let (sync_interval, present_flags) = if vsync {
            (1u32, DXGI_PRESENT(0))
        } else if self.capabilities.tearing_supported {
            (0u32, DXGI_PRESENT_ALLOW_TEARING)
        } else {
            (0u32, DXGI_PRESENT(0))
        };
        unsafe { sc.Present(sync_interval, present_flags) }
            .ok()
            .map_err(|e| format!("IDXGISwapChain::Present failed: {e}"))?;

        let signaled = self.sync_ring.mark_slot_submitted(frame_idx);
        unsafe { self.direct_queue.Signal(&self.fence, signaled) }
            .map_err(|e| format!("CommandQueue::Signal failed: {e}"))?;
        Ok(())
    }

    /// Execute a real headless GPU command round-trip, root signature serialization, and DXR prebuild query.
    pub fn run_offscreen_self_test(&mut self) -> Result<OffscreenSelfTestReport, String> {
        let root_desc = D3D12_VERSIONED_ROOT_SIGNATURE_DESC {
            Version: D3D_ROOT_SIGNATURE_VERSION_1_1,
            Anonymous: D3D12_VERSIONED_ROOT_SIGNATURE_DESC_0 {
                Desc_1_1: D3D12_ROOT_SIGNATURE_DESC1 {
                    NumParameters: 0,
                    pParameters: std::ptr::null(),
                    NumStaticSamplers: 0,
                    pStaticSamplers: std::ptr::null(),
                    Flags: D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT,
                },
            },
        };
        let mut blob: Option<ID3DBlob> = None;
        let mut err_blob: Option<ID3DBlob> = None;
        unsafe {
            D3D12SerializeVersionedRootSignature(&root_desc, &mut blob, Some(&mut err_blob))
        }
        .map_err(|e| format!("D3D12SerializeVersionedRootSignature failed: {e}"))?;
        let root_signature_bytes = blob
            .as_ref()
            .map(|b| unsafe { b.GetBufferSize() })
            .unwrap_or(0);

        let heap_props = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_DEFAULT,
            CPUPageProperty: D3D12_CPU_PAGE_PROPERTY_UNKNOWN,
            MemoryPoolPreference: D3D12_MEMORY_POOL_UNKNOWN,
            CreationNodeMask: 1,
            VisibleNodeMask: 1,
        };
        let tex_desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_TEXTURE2D,
            Alignment: 0,
            Width: 256,
            Height: 256,
            DepthOrArraySize: 1,
            MipLevels: 1,
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Layout: D3D12_TEXTURE_LAYOUT_UNKNOWN,
            Flags: D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET,
        };
        let mut clear_val = D3D12_CLEAR_VALUE {
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            ..Default::default()
        };
        clear_val.Anonymous.Color = [0.05, 0.1, 0.2, 1.0];

        let mut rt_opt: Option<ID3D12Resource> = None;
        unsafe {
            self.device.CreateCommittedResource(
                &heap_props,
                D3D12_HEAP_FLAG_NONE,
                &tex_desc,
                D3D12_RESOURCE_STATE_COMMON,
                Some(&clear_val),
                &mut rt_opt,
            )
        }
        .map_err(|e| format!("CreateCommittedResource(offscreen RT) failed: {e}"))?;
        let rt = rt_opt.ok_or("CreateCommittedResource returned null resource")?;

        let rtv_slot = self.rtv_alloc.allocate().ok_or("RTV heap exhausted")?;
        let rtv_handle = self.rtv_handle(rtv_slot);
        unsafe {
            self.device
                .CreateRenderTargetView(&rt, None, rtv_handle);
        }

        self.wait_for_fence_value(self.sync_ring.required_fence_for_slot(0))?;
        let alloc = &self.command_allocators[0];
        unsafe { alloc.Reset() }.map_err(|e| format!("CommandAllocator::Reset failed: {e}"))?;
        unsafe { self.command_list.Reset(alloc, None) }
            .map_err(|e| format!("CommandList::Reset failed: {e}"))?;

        emit_transition_barrier(
            &self.command_list,
            &rt,
            D3D12_RESOURCE_STATE_COMMON,
            D3D12_RESOURCE_STATE_RENDER_TARGET,
        );

        unsafe {
            self.command_list
                .OMSetRenderTargets(1, Some(&rtv_handle), false, None);
            self.command_list
                .ClearRenderTargetView(rtv_handle, &[0.05, 0.1, 0.2, 1.0], None);
        }

        emit_transition_barrier(
            &self.command_list,
            &rt,
            D3D12_RESOURCE_STATE_RENDER_TARGET,
            D3D12_RESOURCE_STATE_COMMON,
        );

        unsafe { self.command_list.Close() }
            .map_err(|e| format!("CommandList::Close failed: {e}"))?;
        let lists: [Option<ID3D12CommandList>; 1] = [Some(self.command_list.cast().unwrap())];
        unsafe { self.direct_queue.ExecuteCommandLists(&lists) };

        let signaled = self.sync_ring.mark_slot_submitted(0);
        unsafe { self.direct_queue.Signal(&self.fence, signaled) }
            .map_err(|e| format!("CommandQueue::Signal failed: {e}"))?;
        if !self.rtv_alloc.retire_after(rtv_slot, signaled) {
            return Err("RTV descriptor retirement failed".into());
        }
        self.wait_for_fence_value(signaled)?;
        self.rtv_alloc.collect_completed(unsafe { self.fence.GetCompletedValue() });

        let dxr_prebuild_result_bytes = if self.capabilities.raytracing_tier >= 10 {
            self.device5.as_ref().map(|dev5| {
                let inputs = D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS {
                    Type: D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL,
                    Flags: D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_PREFER_FAST_TRACE,
                    NumDescs: 64,
                    DescsLayout: D3D12_ELEMENTS_LAYOUT_ARRAY,
                    ..Default::default()
                };
                let mut info = D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO::default();
                unsafe {
                    dev5.GetRaytracingAccelerationStructurePrebuildInfo(&inputs, &mut info);
                }
                info.ResultDataMaxSizeInBytes
            })
        } else {
            None
        };

        Ok(OffscreenSelfTestReport {
            root_signature_bytes,
            fence_completed_value: unsafe { self.fence.GetCompletedValue() },
            dxr_prebuild_result_bytes,
        })
    }

    pub fn wait_for_gpu(&mut self) -> Result<(), String> {
        let target = self.sync_ring.reserve_signal();
        unsafe { self.direct_queue.Signal(&self.fence, target) }
            .map_err(|e| format!("wait_for_gpu Signal failed: {e}"))?;
        self.wait_for_fence_value(target)?;
        self.rtv_alloc.collect_completed(unsafe { self.fence.GetCompletedValue() });
        Ok(())
    }

    fn wait_for_fence_value(&self, value: u64) -> Result<(), String> {
        if value == 0 {
            return Ok(());
        }
        let completed = unsafe { self.fence.GetCompletedValue() };
        if completed == u64::MAX {
            return Err("D3D12 fence reports device removal".into());
        }
        if completed < value {
            unsafe { self.fence.SetEventOnCompletion(value, self.fence_event) }
                .map_err(|e| format!("ID3D12Fence::SetEventOnCompletion failed: {e}"))?;
            let wait = unsafe { WaitForSingleObject(self.fence_event, INFINITE) };
            if wait.0 != 0 {
                return Err(format!("GPU fence wait failed: {}", wait.0));
            }
        }
        let completed = unsafe { self.fence.GetCompletedValue() };
        if completed == u64::MAX || completed < value {
            return Err("GPU fence did not complete successfully".into());
        }
        Ok(())
    }

    fn rtv_handle(&self, slot: u32) -> D3D12_CPU_DESCRIPTOR_HANDLE {
        let base = unsafe { self.rtv_heap.GetCPUDescriptorHandleForHeapStart() };
        D3D12_CPU_DESCRIPTOR_HANDLE {
            ptr: base.ptr + (slot as usize) * (self.rtv_descriptor_size as usize),
        }
    }
}

impl Drop for D3D12Renderer {
    fn drop(&mut self) {
        let _ = self.wait_for_gpu();
        if !self.fence_event.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.fence_event);
            }
        }
    }
}

/// Inspect `<dir>\D3D12\D3D12Core.dll` for its exported `D3D12SDKVersion` integer and
/// instantiate an isolated `ID3D12DeviceFactory` via `ID3D12SDKConfiguration1`.
pub fn try_create_agility_device_factory(
    search_dir: Option<&Path>,
) -> (Option<ID3D12DeviceFactory>, Option<u32>) {
    let mut candidate_dirs = Vec::new();
    if let Some(dir) = search_dir {
        candidate_dirs.push(dir.join("D3D12"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let p = parent.join("D3D12");
            if !candidate_dirs.contains(&p) {
                candidate_dirs.push(p);
            }
        }
    }

    for d3d12_dir in candidate_dirs {
        let core_dll = d3d12_dir.join("D3D12Core.dll");
        if !core_dll.is_file() {
            continue;
        }
        let Some(sdk_ver) = read_d3d12_core_sdk_version(&core_dll) else {
            continue;
        };
        let mut sdk_cfg: Option<ID3D12SDKConfiguration1> = None;
        if unsafe { D3D12GetInterface(&CLSID_D3D12SDKConfiguration, &mut sdk_cfg) }.is_err() {
            return (None, None);
        }
        let Some(cfg) = sdk_cfg else {
            return (None, None);
        };
        let mut path_str = d3d12_dir.to_string_lossy().into_owned();
        if !path_str.ends_with('\\') && !path_str.ends_with('/') {
            path_str.push('\\');
        }
        let Ok(c_path) = CString::new(path_str) else {
            continue;
        };
        if let Ok(dev_factory) = unsafe {
            cfg.CreateDeviceFactory::<_, ID3D12DeviceFactory>(
                sdk_ver,
                PCSTR(c_path.as_ptr().cast::<u8>()),
            )
        } {
            return (Some(dev_factory), Some(sdk_ver));
        }
    }
    (None, None)
}

/// Read the exported `UINT D3D12SDKVersion` symbol from a `D3D12Core.dll` without executing DllMain.
fn read_d3d12_core_sdk_version(core_dll: &Path) -> Option<u32> {
    let wide: Vec<u16> = core_dll
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hmod =
        unsafe { LoadLibraryExW(PCWSTR(wide.as_ptr()), None, DONT_RESOLVE_DLL_REFERENCES) }.ok()?;
    let ver = unsafe {
        GetProcAddress(hmod, PCSTR(c"D3D12SDKVersion".as_ptr().cast::<u8>()))
            .map(|p| *(p as *const u32))
    };
    unsafe {
        let _ = FreeLibrary(hmod);
    }
    ver.filter(|&v| v > 0 && v < 10_000)
}

/// Create a high-performance desktop D3D12 device (shared with `xbox::d3d12_xs`).
pub fn create_desktop_device_shared(
    agility_search_dir: Option<&Path>,
    use_warp: bool,
) -> Result<ID3D12Device, String> {
    let factory: IDXGIFactory4 = unsafe { CreateDXGIFactory2(DXGI_CREATE_FACTORY_FLAGS(0)) }
        .map_err(|e| format!("CreateDXGIFactory2 failed: {e}"))?;
    let (adapter, _) = select_adapter(&factory, use_warp)?;
    let (agility_factory, _) = try_create_agility_device_factory(agility_search_dir);
    let (device, _) = create_device_highest_fl(&adapter, agility_factory.as_ref())?;
    Ok(device)
}

fn query_adapter_vram_budget(adapter: &IDXGIAdapter1) -> (u64, u64) {
    let Ok(a3) = adapter.cast::<IDXGIAdapter3>() else {
        return (0, 0);
    };
    let mut info = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
    if unsafe { a3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info) }.is_ok() {
        (info.Budget, info.CurrentUsage)
    } else {
        (0, 0)
    }
}

fn query_tearing_support(factory: &IDXGIFactory4) -> bool {
    let Ok(f5) = factory.cast::<IDXGIFactory5>() else {
        return false;
    };
    let mut allow_tearing: i32 = 0;
    let ok = unsafe {
        f5.CheckFeatureSupport(
            DXGI_FEATURE_PRESENT_ALLOW_TEARING,
            (&mut allow_tearing as *mut i32).cast::<c_void>(),
            std::mem::size_of::<i32>() as u32,
        )
    };
    ok.is_ok() && allow_tearing != 0
}

fn select_adapter(factory: &IDXGIFactory4, force_warp: bool) -> Result<(IDXGIAdapter1, bool), String> {
    if force_warp {
        let warp: IDXGIAdapter1 = unsafe { factory.EnumWarpAdapter() }
            .map_err(|e| format!("EnumWarpAdapter failed: {e}"))?;
        return Ok((warp, true));
    }
    if let Ok(f6) = factory.cast::<IDXGIFactory6>() {
        for idx in 0..16u32 {
            let Ok(adapter) = (unsafe {
                f6.EnumAdapterByGpuPreference::<IDXGIAdapter1>(
                    idx,
                    DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
                )
            }) else {
                break;
            };
            if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                let is_sw = (desc.Flags & 2) != 0; // DXGI_ADAPTER_FLAG_SOFTWARE
                if !is_sw {
                    return Ok((adapter, false));
                }
            }
        }
    }
    for idx in 0..16u32 {
        if let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
            if let Ok(desc) = unsafe { adapter.GetDesc1() } {
                if (desc.Flags & 2) == 0 {
                    return Ok((adapter, false));
                }
            }
        }
    }
    let warp: IDXGIAdapter1 = unsafe { factory.EnumWarpAdapter() }
        .map_err(|e| format!("No hardware adapter found and EnumWarpAdapter failed: {e}"))?;
    Ok((warp, true))
}

fn create_device_highest_fl(
    adapter: &IDXGIAdapter1,
    agility_factory: Option<&ID3D12DeviceFactory>,
) -> Result<(ID3D12Device, &'static str), String> {
    let levels: [(D3D_FEATURE_LEVEL, &'static str); 3] = [
        (D3D_FEATURE_LEVEL_12_2, "12_2"),
        (D3D_FEATURE_LEVEL_12_1, "12_1"),
        (D3D_FEATURE_LEVEL_12_0, "12_0"),
    ];
    let mut last_err = String::new();
    for (fl, label) in levels {
        let mut dev: Option<ID3D12Device> = None;
        let res = if let Some(df) = agility_factory {
            unsafe { df.CreateDevice(adapter, fl, &mut dev) }
        } else {
            unsafe { D3D12CreateDevice(adapter, fl, &mut dev) }
        };
        match res {
            Ok(()) => {
                if let Some(device) = dev {
                    return Ok((device, label));
                }
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(format!(
        "D3D12CreateDevice failed for feature levels 12_2..12_0: {last_err}"
    ))
}

/// Probe highest supported Shader Model by stepping down from 6.9 to 5.1.
/// (DirectX 12 returns E_INVALIDARG if the requested model is newer than the active runtime.)
fn probe_highest_shader_model(device: &ID3D12Device) -> &'static str {
    let candidates: [(D3D_SHADER_MODEL, &'static str); 11] = [
        (D3D_SHADER_MODEL_6_9, "6.9"),
        (D3D_SHADER_MODEL_6_8, "6.8"),
        (D3D_SHADER_MODEL_6_7, "6.7"),
        (D3D_SHADER_MODEL_6_6, "6.6"),
        (D3D_SHADER_MODEL_6_5, "6.5"),
        (D3D_SHADER_MODEL_6_4, "6.4"),
        (D3D_SHADER_MODEL_6_3, "6.3"),
        (D3D_SHADER_MODEL_6_2, "6.2"),
        (D3D_SHADER_MODEL_6_1, "6.1"),
        (D3D_SHADER_MODEL_6_0, "6.0"),
        (D3D_SHADER_MODEL_5_1, "5.1"),
    ];

    for (req, _) in candidates {
        let mut sm = D3D12_FEATURE_DATA_SHADER_MODEL {
            HighestShaderModel: req,
        };
        if unsafe {
            device.CheckFeatureSupport(
                D3D12_FEATURE_SHADER_MODEL,
                (&mut sm as *mut D3D12_FEATURE_DATA_SHADER_MODEL).cast::<c_void>(),
                std::mem::size_of::<D3D12_FEATURE_DATA_SHADER_MODEL>() as u32,
            )
        }
        .is_ok()
        {
            for (model, label) in candidates {
                if sm.HighestShaderModel == model {
                    return label;
                }
            }
            return "6.x";
        }
    }
    "5.1"
}

#[allow(clippy::too_many_arguments)]
fn probe_capabilities(
    device: &ID3D12Device,
    adapter_name: String,
    vendor_id: u32,
    device_id: u32,
    dedicated_vram_bytes: u64,
    shared_system_bytes: u64,
    vram_budget_bytes: u64,
    vram_current_usage_bytes: u64,
    is_warp: bool,
    agility_sdk_version: Option<u32>,
    feature_level: &'static str,
    tearing_supported: bool,
) -> GpuCapabilities {
    let mut opts = D3D12_FEATURE_DATA_D3D12_OPTIONS::default();
    let resource_binding_tier = if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS,
            (&mut opts as *mut D3D12_FEATURE_DATA_D3D12_OPTIONS).cast::<c_void>(),
            std::mem::size_of::<D3D12_FEATURE_DATA_D3D12_OPTIONS>() as u32,
        )
    }
    .is_ok()
    {
        opts.ResourceBindingTier.0 as u32
    } else {
        1
    };

    let mut opts5 = D3D12_FEATURE_DATA_D3D12_OPTIONS5::default();
    let raytracing_tier = if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS5,
            (&mut opts5 as *mut D3D12_FEATURE_DATA_D3D12_OPTIONS5).cast::<c_void>(),
            std::mem::size_of::<D3D12_FEATURE_DATA_D3D12_OPTIONS5>() as u32,
        )
    }
    .is_ok()
    {
        opts5.RaytracingTier.0 as u32
    } else {
        0
    };

    let mut opts7 = D3D12_FEATURE_DATA_D3D12_OPTIONS7::default();
    let mesh_shader_tier = if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS7,
            (&mut opts7 as *mut D3D12_FEATURE_DATA_D3D12_OPTIONS7).cast::<c_void>(),
            std::mem::size_of::<D3D12_FEATURE_DATA_D3D12_OPTIONS7>() as u32,
        )
    }
    .is_ok()
    {
        opts7.MeshShaderTier.0 as u32
    } else {
        0
    };

    let mut opts12 = D3D12_FEATURE_DATA_D3D12_OPTIONS12::default();
    let enhanced_barriers = if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_D3D12_OPTIONS12,
            (&mut opts12 as *mut D3D12_FEATURE_DATA_D3D12_OPTIONS12).cast::<c_void>(),
            std::mem::size_of::<D3D12_FEATURE_DATA_D3D12_OPTIONS12>() as u32,
        )
    }
    .is_ok()
    {
        opts12.EnhancedBarriersSupported.as_bool()
    } else {
        false
    };

    let mut arch1 = D3D12_FEATURE_DATA_ARCHITECTURE1::default();
    let (uma, cache_coherent_uma) = if unsafe {
        device.CheckFeatureSupport(
            D3D12_FEATURE_ARCHITECTURE1,
            (&mut arch1 as *mut D3D12_FEATURE_DATA_ARCHITECTURE1).cast::<c_void>(),
            std::mem::size_of::<D3D12_FEATURE_DATA_ARCHITECTURE1>() as u32,
        )
    }
    .is_ok()
    {
        (arch1.UMA.as_bool(), arch1.CacheCoherentUMA.as_bool())
    } else {
        (false, false)
    };

    let shader_model = probe_highest_shader_model(device);
    let extended = probe_extended_caps(device);

    GpuCapabilities {
        adapter_name,
        vendor_id,
        device_id,
        dedicated_vram_bytes,
        shared_system_bytes,
        vram_budget_bytes,
        vram_current_usage_bytes,
        is_warp,
        uma,
        cache_coherent_uma,
        agility_sdk_version,
        feature_level,
        resource_binding_tier,
        raytracing_tier,
        mesh_shader_tier,
        enhanced_barriers,
        shader_model,
        tearing_supported,
        extended,
    }
}

fn create_command_queue(
    device: &ID3D12Device,
    kind: windows::Win32::Graphics::Direct3D12::D3D12_COMMAND_LIST_TYPE,
) -> Result<ID3D12CommandQueue, String> {
    let desc = D3D12_COMMAND_QUEUE_DESC {
        Type: kind,
        Priority: 0,
        Flags: D3D12_COMMAND_QUEUE_FLAG_NONE,
        NodeMask: 0,
    };
    unsafe { device.CreateCommandQueue(&desc) }
        .map_err(|e| format!("CreateCommandQueue failed: {e}"))
}

fn create_command_allocator(device: &ID3D12Device) -> Result<ID3D12CommandAllocator, String> {
    unsafe { device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT) }
        .map_err(|e| format!("CreateCommandAllocator failed: {e}"))
}

fn create_descriptor_heap(
    device: &ID3D12Device,
    kind: windows::Win32::Graphics::Direct3D12::D3D12_DESCRIPTOR_HEAP_TYPE,
    count: u32,
    flags: windows::Win32::Graphics::Direct3D12::D3D12_DESCRIPTOR_HEAP_FLAGS,
) -> Result<ID3D12DescriptorHeap, String> {
    let desc = D3D12_DESCRIPTOR_HEAP_DESC {
        Type: kind,
        NumDescriptors: count,
        Flags: flags,
        NodeMask: 0,
    };
    unsafe { device.CreateDescriptorHeap(&desc) }
        .map_err(|e| format!("CreateDescriptorHeap failed: {e}"))
}

fn create_swap_chain(
    factory: &IDXGIFactory4,
    direct_queue: &ID3D12CommandQueue,
    hwnd: HWND,
    width: u32,
    height: u32,
    tearing_supported: bool,
) -> Result<IDXGISwapChain3, String> {
    let flags = if tearing_supported {
        DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32
    } else {
        0
    };
    let desc = DXGI_SWAP_CHAIN_DESC1 {
        Width: width,
        Height: height,
        Format: DXGI_FORMAT_R8G8B8A8_UNORM,
        Stereo: false.into(),
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: FRAME_BUFFER_COUNT as u32,
        SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
        Flags: flags,
        ..Default::default()
    };
    let sc1 = unsafe { factory.CreateSwapChainForHwnd(direct_queue, hwnd, &desc, None, None) }
        .map_err(|e| format!("CreateSwapChainForHwnd failed: {e}"))?;
    sc1.cast::<IDXGISwapChain3>()
        .map_err(|e| format!("Cast to IDXGISwapChain3 failed: {e}"))
}

fn create_swap_chain_rtvs(
    device: &ID3D12Device,
    swap_chain: &IDXGISwapChain3,
    rtv_heap: &ID3D12DescriptorHeap,
    descriptor_size: u32,
    slots: &[u32; FRAME_BUFFER_COUNT],
) -> Result<Vec<ID3D12Resource>, String> {
    let base = unsafe { rtv_heap.GetCPUDescriptorHandleForHeapStart() };
    let mut buffers = Vec::with_capacity(FRAME_BUFFER_COUNT);
    for (idx, &slot) in slots.iter().enumerate() {
        let buffer: ID3D12Resource = unsafe { swap_chain.GetBuffer(idx as u32) }
            .map_err(|e| format!("IDXGISwapChain::GetBuffer({idx}) failed: {e}"))?;
        let handle = D3D12_CPU_DESCRIPTOR_HANDLE {
            ptr: base.ptr + (slot as usize) * (descriptor_size as usize),
        };
        unsafe { device.CreateRenderTargetView(&buffer, None, handle) };
        buffers.push(buffer);
    }
    Ok(buffers)
}

fn emit_transition_barrier(
    cmd: &ID3D12GraphicsCommandList,
    resource: &ID3D12Resource,
    before: D3D12_RESOURCE_STATES,
    after: D3D12_RESOURCE_STATES,
) {
    let barriers = [D3D12_RESOURCE_BARRIER {
        Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
        Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
        Anonymous: D3D12_RESOURCE_BARRIER_0 {
            Transition: ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                pResource: ManuallyDrop::new(Some(resource.clone())),
                Subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                StateBefore: before,
                StateAfter: after,
            }),
        },
    }];
    unsafe {
        cmd.ResourceBarrier(&barriers);
        let [mut barrier] = barriers;
        let transition = ManuallyDrop::take(&mut barrier.Anonymous.Transition);
        let _ = ManuallyDrop::into_inner(transition.pResource);
    }
}
