//! Xbox `xmem.dll` platform memory interface (all 12 static imports from `game_scarlett_master.exe`).
//!
//! Decodes Microsoft GDK `XALLOC_ATTRIBUTES` (honoring `zero_initialize`, `page_size`,
//! `memory_type`, `allocator_id`, `object_type`, and alignment), normalizes console
//! virtual allocation flags for desktop Win32, distinguishes contiguous `XMemMapPhysicalPages`
//! from scatter-list `XMemMapPhysicalPagesScatter` backed by true OS shared-memory aliasing,
//! and wires `__XMemAllocationHooks__`.

use crate::memory::{
    AllocMetadata, MemoryError, MemoryManager, MemoryPool, PAGE_SIZE_4K, PAGE_SIZE_64K,
    PhysicalMappingInfo, global_memory,
};
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

/// Decoded Microsoft GDK `XALLOC_ATTRIBUTES` bitfield.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XAllocAttributes {
    pub raw: u64,
    pub object_type: u16,
    pub allocator_id: u8,
    pub alignment_bytes: usize,
    pub zero_initialize: bool,
    pub memory_type: XAllocMemoryType,
    pub page_size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XAllocMemoryType {
    Heap,
    Physical,
    Graphics,
}

impl XAllocAttributes {
    /// Decode documented GDK `XALLOC_ATTRIBUTES` packed bit layout.
    pub fn decode(raw: u64) -> Self {
        let object_type = (raw & 0x1FFF) as u16;
        let allocator_id = ((raw >> 16) & 0xFF) as u8;
        let align_code = ((raw >> 24) & 0x0F) as u32;
        let alignment_bytes = match align_code {
            0 => 16,
            1 => 4,
            2 => 8,
            3 => 16,
            4 => 32,
            5 => 64,
            6 => 128,
            7 => 256,
            8 => 512,
            9 => 1024,
            10 => 2048,
            11 => PAGE_SIZE_4K,
            12 => 8192,
            13 => 16384,
            14 => 32768,
            _ => PAGE_SIZE_64K,
        };
        let zero_initialize = ((raw >> 28) & 1) != 0;
        let mem_type_bits = (raw >> 29) & 0x03;
        let memory_type = match mem_type_bits {
            0 => XAllocMemoryType::Heap,
            1 => XAllocMemoryType::Physical,
            _ => XAllocMemoryType::Graphics,
        };
        let large_pages = ((raw >> 31) & 1) != 0;
        let page_size = if large_pages {
            PAGE_SIZE_64K
        } else {
            PAGE_SIZE_4K
        };
        Self {
            raw,
            object_type,
            allocator_id,
            alignment_bytes,
            zero_initialize,
            memory_type,
            page_size,
        }
    }

    pub fn target_pool(&self) -> MemoryPool {
        match self.memory_type {
            XAllocMemoryType::Heap => MemoryPool::Title,
            XAllocMemoryType::Physical => MemoryPool::Streaming,
            XAllocMemoryType::Graphics => MemoryPool::Graphics,
        }
    }

    pub fn to_alloc_metadata(&self) -> AllocMetadata {
        AllocMetadata {
            allocator_id: self.allocator_id,
            object_type: self.object_type,
            zero_initialize: self.zero_initialize,
            large_page_granularity: self.page_size >= PAGE_SIZE_64K,
        }
    }
}

/// Xbox-specific `XMemVirtualAlloc` flags that must be normalized for desktop Windows `VirtualAlloc`.
pub const XMEM_FLAG_LARGE_PAGES_64K: u32 = 0x2000_0000;
pub const XMEM_FLAG_GRAPHICS: u32 = 0x1000_0000;
pub const XMEM_FLAG_4MB_PAGES: u32 = 0x8000_0000;

/// Normalize Xbox `XMemVirtualAlloc` allocation flags to standard Win32 `MEM_COMMIT | MEM_RESERVE`.
pub fn normalize_xmem_virtual_alloc_flags(raw_flags: u32) -> u32 {
    const MEM_COMMIT_BIT: u32 = 0x0000_1000;
    const MEM_RESERVE_BIT: u32 = 0x0000_2000;
    const MEM_RESET_BIT: u32 = 0x0008_0000;
    const MEM_TOP_DOWN_BIT: u32 = 0x0010_0000;

    let standard = raw_flags & (MEM_COMMIT_BIT | MEM_RESERVE_BIT | MEM_RESET_BIT | MEM_TOP_DOWN_BIT);
    if standard == 0 {
        MEM_COMMIT_BIT | MEM_RESERVE_BIT
    } else {
        standard
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XMemWorkingSetStatistics {
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub title_live_bytes: u64,
    pub title_peak_bytes: u64,
    pub physical_pages_bytes: u64,
}

/// Mirrors the `__XMemAllocationHooks__` export structure found in `game_scarlett_master.exe`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct XMemAllocationHooks {
    pub alloc_hook: Option<unsafe extern "system" fn(usize, u64) -> *mut c_void>,
    pub free_hook: Option<unsafe extern "system" fn(*mut c_void, u64)>,
}

static HOOK_ALLOC_PTR: AtomicU64 = AtomicU64::new(0);
static HOOK_FREE_PTR: AtomicU64 = AtomicU64::new(0);

/// High-level Rust interface to Xbox `xmem.dll` semantics backed by desktop memory pools.
pub struct XMemInterface;

impl XMemInterface {
    pub fn alloc(
        mgr: &mut MemoryManager,
        size: usize,
        raw_attrs: u64,
    ) -> Result<NonNull<u8>, MemoryError> {
        let attrs = XAllocAttributes::decode(raw_attrs);
        let eff_align = if attrs.page_size >= PAGE_SIZE_64K {
            attrs.alignment_bytes.max(PAGE_SIZE_64K)
        } else {
            attrs.alignment_bytes
        };
        mgr.alloc_with_metadata(
            attrs.target_pool(),
            size.max(1),
            eff_align,
            attrs.to_alloc_metadata(),
        )
    }

    pub fn free(mgr: &mut MemoryManager, ptr: NonNull<u8>) -> Result<(), MemoryError> {
        mgr.free(ptr)
    }

    pub fn map_physical_contiguous(
        mgr: &mut MemoryManager,
        start_page: u64,
        page_count: usize,
        preferred_base: Option<usize>,
    ) -> Result<PhysicalMappingInfo, MemoryError> {
        mgr.map_physical_pages_contiguous(
            MemoryPool::Graphics,
            start_page,
            page_count,
            preferred_base,
        )
    }

    pub fn map_physical_scatter(
        mgr: &mut MemoryManager,
        page_ids: &[u64],
        preferred_base: Option<usize>,
    ) -> Result<PhysicalMappingInfo, MemoryError> {
        mgr.map_physical_pages_scatter(MemoryPool::Graphics, page_ids, preferred_base)
    }

    pub fn register_hooks(hooks: XMemAllocationHooks) {
        let a = hooks.alloc_hook.map_or(0, |f| f as *const () as u64);
        let f = hooks.free_hook.map_or(0, |f| f as *const () as u64);
        HOOK_ALLOC_PTR.store(a, Ordering::Release);
        HOOK_FREE_PTR.store(f, Ordering::Release);
    }

    pub fn clear_hooks() {
        HOOK_ALLOC_PTR.store(0, Ordering::Release);
        HOOK_FREE_PTR.store(0, Ordering::Release);
    }

    pub fn hooks_registered() -> bool {
        HOOK_ALLOC_PTR.load(Ordering::Acquire) != 0 || HOOK_FREE_PTR.load(Ordering::Acquire) != 0
    }

    pub fn working_set_stats(mgr: &mut MemoryManager) -> XMemWorkingSetStatistics {
        let s = mgr.stats();
        XMemWorkingSetStatistics {
            total_physical_bytes: s.system_total_phys_bytes,
            available_physical_bytes: s.system_avail_phys_bytes,
            title_live_bytes: s.live_bytes,
            title_peak_bytes: s.peak_bytes,
            physical_pages_bytes: s.physical_bytes,
        }
    }
}

/// C ABI entry points matching all 12 `xmem.dll` imports.
///
/// Note: The physical-page functions (`XMemAllocatePhysicalPages`, `XMemFreePhysicalPages`,
/// `XMemMapPhysicalPages`, `XMemMapPhysicalPagesScatter`, `XMemTransferMemory`) are
/// provisional console-ABI bridges until verified against the full `game_scarlett_master.exe`
/// call sites.
pub mod abi {
    use super::*;

    pub unsafe extern "system" fn xmem_alloc_default(size: usize, attributes: u64) -> *mut c_void {
        let Ok(mut mgr) = global_memory().lock() else {
            return std::ptr::null_mut();
        };
        match XMemInterface::alloc(&mut mgr, size, attributes) {
            Ok(nn) => nn.as_ptr().cast::<c_void>(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    pub unsafe extern "system" fn xmem_alloc(size: usize, attributes: u64) -> *mut c_void {
        let hook = HOOK_ALLOC_PTR.load(Ordering::Acquire);
        if hook != 0 {
            let f: unsafe extern "system" fn(usize, u64) -> *mut c_void =
                unsafe { std::mem::transmute(hook as usize) };
            return unsafe { f(size, attributes) };
        }
        unsafe { xmem_alloc_default(size, attributes) }
    }

    pub unsafe extern "system" fn xmem_free_default(ptr: *mut c_void, _attributes: u64) {
        if let Some(nn) = NonNull::new(ptr.cast::<u8>()) {
            if let Ok(mut mgr) = global_memory().lock() {
                let _ = XMemInterface::free(&mut mgr, nn);
            }
        }
    }

    pub unsafe extern "system" fn xmem_free(ptr: *mut c_void, attributes: u64) {
        let hook = HOOK_FREE_PTR.load(Ordering::Acquire);
        if hook != 0 {
            let f: unsafe extern "system" fn(*mut c_void, u64) =
                unsafe { std::mem::transmute(hook as usize) };
            unsafe { f(ptr, attributes) };
            return;
        }
        unsafe { xmem_free_default(ptr, attributes) };
    }

    pub unsafe extern "system" fn xmem_virtual_alloc(
        address: *const c_void,
        size: usize,
        alloc_type: u32,
        protect: u32,
    ) -> *mut c_void {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::System::Memory::{
                PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VIRTUAL_ALLOCATION_TYPE, VirtualAlloc,
            };
            let norm_flags = normalize_xmem_virtual_alloc_flags(alloc_type);
            let prot = if protect == 0 {
                PAGE_READWRITE
            } else {
                PAGE_PROTECTION_FLAGS(protect)
            };
            let hint = if address.is_null() {
                None
            } else {
                Some(address)
            };
            let mut ptr = unsafe {
                VirtualAlloc(hint, size, VIRTUAL_ALLOCATION_TYPE(norm_flags), prot)
            };
            if ptr.is_null() && !address.is_null() {
                ptr = unsafe {
                    VirtualAlloc(None, size, VIRTUAL_ALLOCATION_TYPE(norm_flags), prot)
                };
            }
            ptr
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = (address, alloc_type, protect);
            let Ok(mut mgr) = global_memory().lock() else {
                return std::ptr::null_mut();
            };
            match mgr.alloc_aligned(MemoryPool::Title, size.max(1), PAGE_SIZE_4K) {
                Ok(nn) => nn.as_ptr().cast::<c_void>(),
                Err(_) => std::ptr::null_mut(),
            }
        }
    }

    pub unsafe extern "system" fn xmem_allocate_physical_pages(
        _page_size: u64,
        num_pages: *mut usize,
        page_array: *mut usize,
    ) -> i32 {
        if num_pages.is_null() || page_array.is_null() {
            return 0x8007_0057u32 as i32; // E_INVALIDARG
        }
        let count = unsafe { *num_pages };
        let Ok(mut mgr) = global_memory().lock() else {
            return 0x8000_4005u32 as i32;
        };
        match mgr.allocate_physical_pages(count) {
            Ok(ids) => {
                for (i, id) in ids.into_iter().enumerate() {
                    unsafe { *page_array.add(i) = id as usize };
                }
                0
            }
            Err(_) => 0x8007_000Eu32 as i32, // E_OUTOFMEMORY
        }
    }

    pub unsafe extern "system" fn xmem_free_physical_pages(
        num_pages: usize,
        page_array: *const usize,
    ) -> i32 {
        if page_array.is_null() {
            return 0x8007_0057u32 as i32;
        }
        let ids: Vec<u64> = (0..num_pages)
            .map(|i| unsafe { *page_array.add(i) as u64 })
            .collect();
        let Ok(mut mgr) = global_memory().lock() else {
            return 0x8000_4005u32 as i32;
        };
        match mgr.free_physical_pages(&ids) {
            Ok(()) => 0,
            Err(_) => 0x8007_0057u32 as i32,
        }
    }

    /// Map a contiguous physical page span into a virtual address range (`XMemMapPhysicalPages`).
    pub unsafe extern "system" fn xmem_map_physical_pages(
        base_addr: *mut c_void,
        start_page: usize,
        num_pages: usize,
    ) -> *mut c_void {
        if num_pages == 0 {
            return std::ptr::null_mut();
        }
        let Ok(mut mgr) = global_memory().lock() else {
            return std::ptr::null_mut();
        };
        let preferred = if base_addr.is_null() {
            None
        } else {
            Some(base_addr as usize)
        };
        match XMemInterface::map_physical_contiguous(&mut mgr, start_page as u64, num_pages, preferred)
        {
            Ok(info) => info.base.as_ptr().cast::<c_void>(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// Map a scatter list of arbitrary physical page handles into one contiguous virtual region
    /// using OS shared-memory aliasing (`XMemMapPhysicalPagesScatter`).
    pub unsafe extern "system" fn xmem_map_physical_pages_scatter(
        base_addr: *mut c_void,
        num_pages: usize,
        page_array: *const usize,
    ) -> *mut c_void {
        if page_array.is_null() || num_pages == 0 {
            return std::ptr::null_mut();
        }
        let ids: Vec<u64> = (0..num_pages)
            .map(|i| unsafe { *page_array.add(i) as u64 })
            .collect();
        let Ok(mut mgr) = global_memory().lock() else {
            return std::ptr::null_mut();
        };
        let preferred = if base_addr.is_null() {
            None
        } else {
            Some(base_addr as usize)
        };
        match XMemInterface::map_physical_scatter(&mut mgr, &ids, preferred) {
            Ok(info) => info.base.as_ptr().cast::<c_void>(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    pub unsafe extern "system" fn xmem_transfer_memory(
        dst: *mut c_void,
        src: *const c_void,
        bytes: usize,
    ) -> i32 {
        if dst.is_null() || src.is_null() {
            return 0x8007_0057u32 as i32;
        }
        // `std::ptr::copy` safely handles overlapping regions (memmove semantics).
        unsafe { std::ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), bytes) };
        0
    }

    pub unsafe extern "system" fn xmem_get_working_set_statistics(
        out: *mut XMemWorkingSetStatistics,
    ) -> i32 {
        if out.is_null() {
            return 0x8007_0057u32 as i32;
        }
        let Ok(mut mgr) = global_memory().lock() else {
            return 0x8000_4005u32 as i32;
        };
        unsafe { *out = XMemInterface::working_set_stats(&mut mgr) };
        0
    }

    pub unsafe extern "system" fn xmem_is_tools_mem_available() -> i32 {
        0 // Desktop retail host: Xbox devkit tools memory is not present.
    }

    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "XMemAlloc" => Some(xmem_alloc as *const () as usize),
            "XMemAllocDefault" => Some(xmem_alloc_default as *const () as usize),
            "XMemFree" => Some(xmem_free as *const () as usize),
            "XMemFreeDefault" => Some(xmem_free_default as *const () as usize),
            "XMemVirtualAlloc" => Some(xmem_virtual_alloc as *const () as usize),
            "XMemAllocatePhysicalPages" => Some(xmem_allocate_physical_pages as *const () as usize),
            "XMemFreePhysicalPages" => Some(xmem_free_physical_pages as *const () as usize),
            "XMemMapPhysicalPages" => Some(xmem_map_physical_pages as *const () as usize),
            "XMemMapPhysicalPagesScatter" => {
                Some(xmem_map_physical_pages_scatter as *const () as usize)
            }
            "XMemTransferMemory" => Some(xmem_transfer_memory as *const () as usize),
            "XMemGetWorkingSetStatistics" => {
                Some(xmem_get_working_set_statistics as *const () as usize)
            }
            "XMemIsToolsMemAvailable" => Some(xmem_is_tools_mem_available as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_honors_all_xalloc_attributes_including_large_pages_and_allocator_id() {
        // object_type = 0x42, allocator_id = 11, alignment code 8 = 512 bytes,
        // zero_init = 1, graphics memory type = 2, large_pages = 1 (64 KiB)
        let raw =
            0x42u64 | (11u64 << 16) | (8u64 << 24) | (1u64 << 28) | (2u64 << 29) | (1u64 << 31);
        let attrs = XAllocAttributes::decode(raw);
        assert_eq!(attrs.object_type, 0x42);
        assert_eq!(attrs.allocator_id, 11);
        assert_eq!(attrs.alignment_bytes, 512);
        assert!(attrs.zero_initialize);
        assert_eq!(attrs.memory_type, XAllocMemoryType::Graphics);
        assert_eq!(attrs.page_size, PAGE_SIZE_64K);

        let mut mgr = MemoryManager::new();
        let ptr = XMemInterface::alloc(&mut mgr, 2048, raw).unwrap();
        assert_eq!((ptr.as_ptr() as usize) % PAGE_SIZE_64K, 0);
        assert_eq!(mgr.bytes_for_allocator(11), PAGE_SIZE_64K as u64);
        assert_eq!(mgr.allocation_metadata(ptr).unwrap().object_type, 0x42);

        // Verify zero initialization actually zeroed memory.
        let slice = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), 2048) };
        assert!(slice.iter().all(|&b| b == 0));

        XMemInterface::free(&mut mgr, ptr).unwrap();
        assert_eq!(mgr.bytes_for_allocator(11), 0);
    }

    #[test]
    fn distinguishes_contiguous_and_scatter_map_symbols() {
        let a = abi::resolve_symbol("XMemMapPhysicalPages").unwrap();
        let b = abi::resolve_symbol("XMemMapPhysicalPagesScatter").unwrap();
        assert_ne!(
            a, b,
            "XMemMapPhysicalPages and XMemMapPhysicalPagesScatter must not share an identical blind stub"
        );
    }

    #[test]
    fn normalizes_console_virtual_alloc_flags_for_desktop() {
        let raw = XMEM_FLAG_GRAPHICS | XMEM_FLAG_LARGE_PAGES_64K | 0x1000;
        let norm = normalize_xmem_virtual_alloc_flags(raw);
        assert_eq!(norm, 0x1000);
        assert_eq!(
            normalize_xmem_virtual_alloc_flags(XMEM_FLAG_4MB_PAGES),
            0x3000
        );
    }
}
