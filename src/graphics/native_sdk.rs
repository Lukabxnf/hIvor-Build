//! Owned bindings to the linked, public D3D12MemoryAllocator and DirectXTex code.
//! Texture inputs are documented desktop DDS/RGBA, never console tiling formats.

use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::rc::Rc;
use windows::Win32::Graphics::Direct3D12::{
    D3D12_CLEAR_VALUE, D3D12_HEAP_TYPE, D3D12_RESOURCE_DESC, D3D12_RESOURCE_STATES,
    ID3D12CommandQueue, ID3D12Device, ID3D12GraphicsCommandList, ID3D12Resource,
};
use windows::Win32::Graphics::Dxgi::IDXGIAdapter1;
use windows::core::Interface;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct GpuBudget {
    pub local_budget_bytes: u64,
    pub local_usage_bytes: u64,
    pub nonlocal_budget_bytes: u64,
    pub nonlocal_usage_bytes: u64,
    pub allocation_bytes: u64,
    pub block_bytes: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct TextureInfo {
    pub width: u64,
    pub height: u64,
    pub depth: u64,
    pub array_size: u64,
    pub mip_levels: u64,
    pub image_count: u64,
    pub format: u32,
    pub dimension: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeTextureTestReport {
    pub mip_levels: u32,
    pub bcn_verified: u32,
    pub roundtrip_bytes: u64,
    pub allocator_budget_bytes: u64,
}

unsafe extern "C" {
    fn gta_gpu_allocator_create(device: *mut c_void, adapter: *mut c_void, out: *mut *mut c_void) -> i32;
    fn gta_gpu_allocator_destroy(allocator: *mut c_void);
    fn gta_gpu_allocator_budget(allocator: *mut c_void, frame: u32, out: *mut GpuBudget) -> i32;
    fn gta_gpu_create_resource(allocator: *mut c_void, desc: *const D3D12_RESOURCE_DESC,
        heap: u32, state: u32, clear: *const D3D12_CLEAR_VALUE,
        allocation: *mut *mut c_void, resource: *mut *mut c_void) -> i32;
    fn gta_gpu_allocation_destroy(allocation: *mut c_void);
    fn gta_texture_load_dds(bytes: *const u8, size: usize, texture: *mut *mut c_void) -> i32;
    fn gta_texture_create_rgba8(width: u32, height: u32, pixels: *const u8,
        size: usize, row_pitch: usize, texture: *mut *mut c_void) -> i32;
    fn gta_texture_destroy(texture: *mut c_void);
    fn gta_texture_info(texture: *mut c_void, out: *mut TextureInfo) -> i32;
    fn gta_texture_generate_mips(texture: *mut c_void) -> i32;
    fn gta_texture_convert(texture: *mut c_void, format: u32) -> i32;
    fn gta_texture_compress(texture: *mut c_void, format: u32) -> i32;
    fn gta_texture_record_upload(texture: *mut c_void, device: *mut c_void, allocator: *mut c_void,
        commands: *mut c_void, texture_allocation: *mut *mut c_void, texture_resource: *mut *mut c_void,
        upload_allocation: *mut *mut c_void, upload_resource: *mut *mut c_void) -> i32;
    fn gta_texture_gpu_self_test(device: *mut c_void, allocator: *mut c_void, queue: *mut c_void,
        report: *mut NativeTextureTestReport) -> i32;
}

fn check(hr: i32, operation: &str) -> Result<(), String> {
    if hr < 0 { Err(format!("{operation} failed: HRESULT 0x{:08X}", hr as u32)) } else { Ok(()) }
}

struct AllocatorOwner(NonNull<c_void>);
impl Drop for AllocatorOwner {
    fn drop(&mut self) { unsafe { gta_gpu_allocator_destroy(self.0.as_ptr()) } }
}

/// One allocator per D3D12 device; allocation owners retain it independently.
pub struct NativeGpuAllocator(Rc<AllocatorOwner>);

impl NativeGpuAllocator {
    pub fn new(device: &ID3D12Device, adapter: &IDXGIAdapter1) -> Result<Self, String> {
        let mut raw = std::ptr::null_mut();
        check(unsafe { gta_gpu_allocator_create(device.as_raw(), adapter.as_raw(), &mut raw) }, "D3D12MA::CreateAllocator")?;
        Ok(Self(Rc::new(AllocatorOwner(NonNull::new(raw).ok_or("D3D12MA returned null allocator")?))))
    }

    pub fn budget(&self, frame: u32) -> Result<GpuBudget, String> {
        let mut report = GpuBudget::default();
        check(unsafe { gta_gpu_allocator_budget(self.0.0.as_ptr(), frame, &mut report) }, "D3D12MA::GetBudget")?;
        Ok(report)
    }

    pub fn create_resource(&self, desc: &D3D12_RESOURCE_DESC, heap: D3D12_HEAP_TYPE,
        state: D3D12_RESOURCE_STATES, clear: Option<&D3D12_CLEAR_VALUE>) -> Result<GpuResource, String> {
        let mut allocation = std::ptr::null_mut();
        let mut resource = std::ptr::null_mut();
        check(unsafe { gta_gpu_create_resource(self.0.0.as_ptr(), desc, heap.0 as u32,
            state.0 as u32, clear.map_or(std::ptr::null(), std::ptr::from_ref), &mut allocation, &mut resource) },
            "D3D12MA::CreateResource (within budget)")?;
        unsafe { GpuResource::from_raw(allocation, resource, self.0.clone()) }
    }

    pub(crate) fn texture_self_test(&self, device: &ID3D12Device, queue: &ID3D12CommandQueue)
        -> Result<NativeTextureTestReport, String> {
        let mut report = NativeTextureTestReport::default();
        check(unsafe { gta_texture_gpu_self_test(device.as_raw(), self.0.0.as_ptr(), queue.as_raw(), &mut report) },
            "DirectXTex DDS/BCn/mips/GPU readback verification")?;
        Ok(report)
    }
}

/// Allocation + resource are kept together. A submitted resource must be retained
/// by the renderer's retirement queue until its fence completes.
pub struct GpuResource {
    resource: ManuallyDrop<ID3D12Resource>,
    allocation: NonNull<c_void>,
    _allocator: Rc<AllocatorOwner>,
}

impl GpuResource {
    unsafe fn from_raw(allocation: *mut c_void, resource: *mut c_void, allocator: Rc<AllocatorOwner>)
        -> Result<Self, String> {
        let Some(allocation) = NonNull::new(allocation) else {
            if !resource.is_null() { drop(unsafe { ID3D12Resource::from_raw(resource) }); }
            return Err("D3D12MA returned null allocation".into());
        };
        if resource.is_null() {
            unsafe { gta_gpu_allocation_destroy(allocation.as_ptr()) };
            return Err("D3D12MA returned null resource".into());
        }
        Ok(Self { resource: ManuallyDrop::new(unsafe { ID3D12Resource::from_raw(resource) }),
            allocation, _allocator: allocator })
    }

    pub fn resource(&self) -> &ID3D12Resource { &self.resource }
}

impl Drop for GpuResource {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.resource);
            gta_gpu_allocation_destroy(self.allocation.as_ptr());
        }
    }
}

pub struct DesktopTexture(NonNull<c_void>);

impl DesktopTexture {
    pub fn from_dds(bytes: &[u8]) -> Result<Self, String> {
        let mut raw = std::ptr::null_mut();
        check(unsafe { gta_texture_load_dds(bytes.as_ptr(), bytes.len(), &mut raw) }, "DirectXTex::LoadFromDDSMemory")?;
        Ok(Self(NonNull::new(raw).ok_or("DirectXTex returned null texture")?))
    }

    pub fn from_rgba8(width: u32, height: u32, row_pitch: usize, pixels: &[u8]) -> Result<Self, String> {
        let mut raw = std::ptr::null_mut();
        check(unsafe { gta_texture_create_rgba8(width, height, pixels.as_ptr(), pixels.len(), row_pitch, &mut raw) },
            "DirectXTex::Initialize2D")?;
        Ok(Self(NonNull::new(raw).ok_or("DirectXTex returned null texture")?))
    }

    pub fn info(&self) -> Result<TextureInfo, String> {
        let mut info = TextureInfo::default();
        check(unsafe { gta_texture_info(self.0.as_ptr(), &mut info) }, "DirectXTex metadata")?;
        Ok(info)
    }

    pub fn generate_mips(&mut self) -> Result<(), String> {
        check(unsafe { gta_texture_generate_mips(self.0.as_ptr()) }, "DirectXTex::GenerateMipMaps")
    }

    pub fn convert(&mut self, dxgi_format: u32) -> Result<(), String> {
        check(unsafe { gta_texture_convert(self.0.as_ptr(), dxgi_format) }, "DirectXTex::Convert/Decompress")
    }

    pub fn compress(&mut self, dxgi_format: u32) -> Result<(), String> {
        check(unsafe { gta_texture_compress(self.0.as_ptr(), dxgi_format) }, "DirectXTex::Compress")
    }

    pub(crate) fn record_upload(&self, device: &ID3D12Device, allocator: &NativeGpuAllocator,
        commands: &ID3D12GraphicsCommandList) -> Result<(GpuResource, GpuResource), String> {
        let mut texture_alloc = std::ptr::null_mut();
        let mut texture_resource = std::ptr::null_mut();
        let mut upload_alloc = std::ptr::null_mut();
        let mut upload_resource = std::ptr::null_mut();
        check(unsafe { gta_texture_record_upload(self.0.as_ptr(), device.as_raw(), allocator.0.0.as_ptr(),
            commands.as_raw(), &mut texture_alloc, &mut texture_resource, &mut upload_alloc, &mut upload_resource) },
            "DirectXTex::PrepareUpload/D3DX12::UpdateSubresources")?;
        let gpu = unsafe { GpuResource::from_raw(texture_alloc, texture_resource, allocator.0.clone()) }?;
        let upload = unsafe { GpuResource::from_raw(upload_alloc, upload_resource, allocator.0.clone()) }?;
        Ok((gpu, upload))
    }
}

impl Drop for DesktopTexture {
    fn drop(&mut self) { unsafe { gta_texture_destroy(self.0.as_ptr()) } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_texture_processing_rejects_truncation_and_generates_odd_mips() {
        assert!(DesktopTexture::from_dds(b"DDS ").is_err());
        assert!(DesktopTexture::from_rgba8(7, 5, 28, &[0; 139]).is_err());
        let mut texture = DesktopTexture::from_rgba8(7, 5, 28, &[128; 140]).unwrap();
        texture.generate_mips().unwrap();
        let info = texture.info().unwrap();
        assert_eq!((info.width, info.height, info.mip_levels, info.image_count), (7, 5, 3, 3));
        texture.compress(77).unwrap(); // official DXGI_FORMAT_BC3_UNORM
        assert_eq!(texture.info().unwrap().format, 77);
        texture.convert(28).unwrap(); // official DXGI_FORMAT_R8G8B8A8_UNORM
        let info = texture.info().unwrap();
        assert_eq!((info.width, info.height, info.mip_levels, info.image_count, info.format), (7, 5, 3, 3, 28));
    }

    #[test]
    fn rgba_input_checks_only_the_rows_that_are_actually_read() {
        // A single row has no following stride. Even a large stride must not
        // overflow a fictitious second row or require padding after the last.
        let row = DesktopTexture::from_rgba8(1, 1, usize::MAX, &[1, 2, 3, 255]).unwrap();
        assert_eq!((row.info().unwrap().width, row.info().unwrap().height), (1, 1));
        assert!(DesktopTexture::from_rgba8(1, 2, usize::MAX, &[1, 2, 3, 255]).is_err());
        assert!(DesktopTexture::from_rgba8(1, 2, 8, &[0; 11]).is_err());
        assert!(DesktopTexture::from_rgba8(1, 2, 8, &[0; 12]).is_ok());
    }
}
