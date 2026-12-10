//! Desktop host-memory subsystem for Windows x64 (RAM; not unified CPU/GPU memory):
//! - Aligned virtual & heap pools honoring explicit zero-initialization and page granularity.
//! - True shared-memory physical page pools (Windows x64 `CreateFileMappingW` + `VirtualAlloc2`
//!   placeholder splitting + `MapViewOfFile3` scatter-gather aliasing with zero data copies).
//! - Bidirectional 32-bit APU audio heap mapping (`ApuHeapMapper`).
//! - Working-set & per-allocator telemetry.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use std::collections::HashMap;
use std::fmt;
use std::ptr::NonNull;
use std::sync::{Mutex, OnceLock};

pub const PAGE_SIZE_4K: usize = 4 * 1024;
pub const PAGE_SIZE_64K: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryPool {
    Title,
    Graphics,
    Audio,
    Streaming,
    Scratch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocMetadata {
    pub allocator_id: u8,
    pub object_type: u16,
    pub zero_initialize: bool,
    pub large_page_granularity: bool,
}

impl Default for AllocMetadata {
    fn default() -> Self {
        Self {
            allocator_id: 0,
            object_type: 0,
            zero_initialize: true,
            large_page_granularity: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    ZeroSize,
    InvalidAlignment(usize),
    SizeOverflow,
    OutOfMemory { requested: usize },
    InvalidPointer,
    InvalidPhysicalPage(u64),
    PhysicalPageStillMapped(u64),
    InvalidMappingAddress,
    OutOfBounds,
    OsMappingFailed(String),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSize => write!(f, "allocation size must be non-zero"),
            Self::InvalidAlignment(a) => write!(f, "invalid alignment {a} (must be power of two)"),
            Self::SizeOverflow => write!(f, "allocation size, page range, or address overflow"),
            Self::OutOfMemory { requested } => {
                write!(f, "out of memory requesting {requested} bytes")
            }
            Self::InvalidPointer => write!(f, "pointer does not belong to this memory manager"),
            Self::InvalidPhysicalPage(id) => write!(f, "unknown physical page handle {id}"),
            Self::PhysicalPageStillMapped(id) => {
                write!(f, "physical page {id} is still referenced by an active virtual mapping")
            }
            Self::InvalidMappingAddress => {
                write!(f, "virtual address is not an active physical page mapping")
            }
            Self::OutOfBounds => write!(f, "memory transfer exceeds target buffer bounds"),
            Self::OsMappingFailed(msg) => write!(f, "OS virtual memory mapping failed: {msg}"),
        }
    }
}

impl std::error::Error for MemoryError {}

#[derive(Debug, Clone, Copy, Default)]
pub struct WorkingSetStats {
    pub live_allocations: usize,
    pub live_bytes: u64,
    pub peak_bytes: u64,
    pub physical_pages_allocated: usize,
    pub physical_bytes: u64,
    pub active_physical_mappings: usize,
    pub title_bytes: u64,
    pub graphics_bytes: u64,
    pub audio_bytes: u64,
    pub streaming_bytes: u64,
    pub scratch_bytes: u64,
    pub system_total_phys_bytes: u64,
    pub system_avail_phys_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct AllocationRecord {
    pool: MemoryPool,
    size: usize,
    align: usize,
    via_virtual_alloc: bool,
    meta: AllocMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysicalMappingMode {
    /// True OS shared virtual aliasing (Windows x64 `VirtualAlloc2` + `MapViewOfFile3` or single-page direct alias).
    SharedVirtualAlias,
    /// Non-Windows multi-page fallback where OS placeholder scatter-aliasing is unavailable.
    HostStagedFallback,
}

#[derive(Debug, Clone)]
pub struct PhysicalMappingInfo {
    pub base: NonNull<u8>,
    pub page_count: usize,
    pub byte_len: usize,
    pub mode: PhysicalMappingMode,
}

#[cfg(all(windows, target_arch = "x86_64"))]
struct PhysicalPageBacking {
    section_handle: isize,
    direct_view: *mut u8,
    map_refcount: usize,
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe impl Send for PhysicalPageBacking {}

#[cfg(not(all(windows, target_arch = "x86_64")))]
struct PhysicalPageBacking {
    /// Heap-allocated 64 KiB page whose address stays stable while stored in the map.
    data: Box<[u8; PAGE_SIZE_64K]>,
    map_refcount: usize,
    // While staged, the contiguous mapping owns the current bytes. Direct
    // backing access would read stale data or lose writes during copy-back.
    staged: bool,
}

struct PhysicalMappingRecord {
    pool: MemoryPool,
    page_ids: Vec<u64>,
    mode: PhysicalMappingMode,
    /// Only used on non-Windows multi-page fallback where a contiguous buffer was allocated.
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    fallback_alloc: Option<NonNull<u8>>,
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
unsafe impl Send for PhysicalMappingRecord {}

/// Thread-safe desktop memory manager backing aligned allocations, true shared-memory
/// physical page scatter-gather pools, and allocator telemetry.
pub struct MemoryManager {
    allocations: HashMap<usize, AllocationRecord>,
    allocator_bytes: HashMap<u8, u64>,
    physical_pages: HashMap<u64, PhysicalPageBacking>,
    physical_mappings: HashMap<usize, PhysicalMappingRecord>,
    next_page_id: u64,
    stats: WorkingSetStats,
}

impl MemoryManager {
    pub fn new() -> Self {
        let mut mgr = Self {
            allocations: HashMap::new(),
            allocator_bytes: HashMap::new(),
            physical_pages: HashMap::new(),
            physical_mappings: HashMap::new(),
            next_page_id: 1,
            stats: WorkingSetStats::default(),
        };
        mgr.refresh_system_memory();
        mgr
    }

    pub fn alloc_aligned(
        &mut self,
        pool: MemoryPool,
        size: usize,
        align: usize,
    ) -> Result<NonNull<u8>, MemoryError> {
        self.alloc_with_metadata(pool, size, align, AllocMetadata::default())
    }

    /// Allocate memory honoring alignment, zero-initialization, page granularity, and allocator metadata.
    pub fn alloc_with_metadata(
        &mut self,
        pool: MemoryPool,
        size: usize,
        align: usize,
        meta: AllocMetadata,
    ) -> Result<NonNull<u8>, MemoryError> {
        if size == 0 {
            return Err(MemoryError::ZeroSize);
        }
        if !align.is_power_of_two() {
            return Err(MemoryError::InvalidAlignment(align));
        }

        let min_align = if meta.large_page_granularity {
            PAGE_SIZE_64K
        } else {
            16
        };
        let eff_align = align.max(min_align);
        let eff_size = if meta.large_page_granularity {
            checked_align_up(size, PAGE_SIZE_64K)?
        } else {
            size
        };

        // Validate the whole Rust allocation layout before any OS call or arithmetic.
        let layout = Layout::from_size_align(eff_size, eff_align)
            .map_err(|_| MemoryError::SizeOverflow)?;
        // VirtualAlloc guarantees allocation-granularity alignment only. Larger
        // alignments use the aligned allocator, whose matching Layout is retained.
        let (ptr, via_virtual_alloc) = if eff_align <= PAGE_SIZE_64K
            && (eff_align >= PAGE_SIZE_4K || eff_size >= 256 * 1024)
        {
            // Win32 VirtualAlloc always returns 64 KiB aligned, zero-initialized pages.
            (os_virtual_alloc(eff_size, eff_align, meta.zero_initialize)?, true)
        } else {
            let raw = unsafe {
                if meta.zero_initialize {
                    alloc_zeroed(layout)
                } else {
                    alloc(layout)
                }
            };
            let nn = NonNull::new(raw).ok_or(MemoryError::OutOfMemory { requested: eff_size })?;
            (nn, false)
        };

        let addr = ptr.as_ptr() as usize;
        self.allocations.insert(
            addr,
            AllocationRecord {
                pool,
                size: eff_size,
                align: eff_align,
                via_virtual_alloc,
                meta,
            },
        );
        self.stats.live_allocations += 1;
        self.stats.live_bytes = self.stats.live_bytes.saturating_add(eff_size as u64);
        self.stats.peak_bytes = self.stats.peak_bytes.max(self.stats.live_bytes);
        *self.pool_counter_mut(pool) = self.pool_counter_mut(pool).saturating_add(eff_size as u64);
        *self.allocator_bytes.entry(meta.allocator_id).or_insert(0) += eff_size as u64;
        Ok(ptr)
    }

    pub fn free(&mut self, ptr: NonNull<u8>) -> Result<(), MemoryError> {
        let addr = ptr.as_ptr() as usize;
        // If caller passed a physical page mapping base address, unmap cleanly.
        if self.physical_mappings.contains_key(&addr) {
            return self.unmap_physical_mapping(ptr);
        }

        let rec = self
            .allocations
            .remove(&addr)
            .ok_or(MemoryError::InvalidPointer)?;

        if rec.via_virtual_alloc {
            os_virtual_free(ptr, rec.size, rec.align);
        } else if let Ok(layout) = Layout::from_size_align(rec.size, rec.align) {
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }

        self.stats.live_allocations = self.stats.live_allocations.saturating_sub(1);
        self.stats.live_bytes = self.stats.live_bytes.saturating_sub(rec.size as u64);
        *self.pool_counter_mut(rec.pool) =
            self.pool_counter_mut(rec.pool).saturating_sub(rec.size as u64);
        if let Some(counter) = self.allocator_bytes.get_mut(&rec.meta.allocator_id) {
            *counter = counter.saturating_sub(rec.size as u64);
        }
        Ok(())
    }

    pub fn allocation_metadata(&self, ptr: NonNull<u8>) -> Option<AllocMetadata> {
        self.allocations
            .get(&(ptr.as_ptr() as usize))
            .map(|r| r.meta)
    }

    pub fn bytes_for_allocator(&self, allocator_id: u8) -> u64 {
        self.allocator_bytes.get(&allocator_id).copied().unwrap_or(0)
    }

    /// Allocate `page_count` zero-initialized 64 KiB physical backing pages.
    /// On Windows x64, each page is backed by a pagefile section (`CreateFileMappingW`)
    /// so it can be aliased into arbitrary contiguous virtual regions via `MapViewOfFile3`.
    pub fn allocate_physical_pages(&mut self, page_count: usize) -> Result<Vec<u64>, MemoryError> {
        if page_count == 0 {
            return Err(MemoryError::ZeroSize);
        }
        let requested = page_count.checked_mul(PAGE_SIZE_64K)
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(MemoryError::SizeOverflow)?;
        self.next_page_id.checked_add(page_count as u64)
            .ok_or(MemoryError::SizeOverflow)?;
        let mut ids = Vec::new();
        ids.try_reserve_exact(page_count).map_err(|_| MemoryError::OutOfMemory { requested })?;
        self.physical_pages.try_reserve(page_count)
            .map_err(|_| MemoryError::OutOfMemory { requested })?;
        let initial_id = self.next_page_id;
        for _ in 0..page_count {
            let backing = match allocate_physical_page_backing() {
                Ok(backing) => backing,
                Err(error) => {
                    // A batch is atomic: callers must never lose unreachable pages
                    // when the OS refuses one of the later sections.
                    for id in &ids {
                        if let Some(page) = self.physical_pages.remove(id) {
                            release_physical_page_backing(page);
                        }
                    }
                    self.next_page_id = initial_id;
                    return Err(error);
                }
            };
            let id = self.next_page_id;
            self.next_page_id += 1;
            self.physical_pages.insert(id, backing);
            ids.push(id);
        }
        self.stats.physical_pages_allocated = self.physical_pages.len();
        self.stats.physical_bytes = (self.physical_pages.len() as u64) * (PAGE_SIZE_64K as u64);
        Ok(ids)
    }

    pub fn free_physical_pages(&mut self, page_ids: &[u64]) -> Result<(), MemoryError> {
        for &id in page_ids {
            match self.physical_pages.get(&id) {
                None => return Err(MemoryError::InvalidPhysicalPage(id)),
                Some(p) if p.map_refcount > 0 => {
                    return Err(MemoryError::PhysicalPageStillMapped(id));
                }
                Some(_) => {}
            }
        }
        for &id in page_ids {
            if let Some(backing) = self.physical_pages.remove(&id) {
                release_physical_page_backing(backing);
            }
        }
        self.stats.physical_pages_allocated = self.physical_pages.len();
        self.stats.physical_bytes = (self.physical_pages.len() as u64) * (PAGE_SIZE_64K as u64);
        Ok(())
    }

    /// Map a list of physical pages into a single contiguous virtual address range using
    /// true OS shared-memory aliasing on Windows x64 (`VirtualAlloc2` placeholders + `MapViewOfFile3`).
    ///
    /// Writes through one virtual alias are immediately visible through every other virtual alias
    /// of the same physical page (and through `read_physical_page`).
    pub fn map_physical_pages_scatter(
        &mut self,
        pool: MemoryPool,
        page_ids: &[u64],
        preferred_base: Option<usize>,
    ) -> Result<PhysicalMappingInfo, MemoryError> {
        if page_ids.is_empty() {
            return Err(MemoryError::ZeroSize);
        }
        let byte_len = page_ids.len().checked_mul(PAGE_SIZE_64K)
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(MemoryError::SizeOverflow)?;
        if let Some(base) = preferred_base {
            if base == 0 || base % PAGE_SIZE_64K != 0 || base.checked_add(byte_len).is_none() {
                return Err(MemoryError::InvalidMappingAddress);
            }
        }
        for &id in page_ids {
            if !self.physical_pages.contains_key(&id) {
                return Err(MemoryError::InvalidPhysicalPage(id));
            }
        }

        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let sections: Vec<isize> = page_ids
                .iter()
                .map(|id| self.physical_pages[id].section_handle)
                .collect();
            let base = win64_map_sections_scatter(&sections, preferred_base)?;
            for &id in page_ids {
                if let Some(p) = self.physical_pages.get_mut(&id) {
                    p.map_refcount += 1;
                }
            }
            self.physical_mappings.insert(
                base.as_ptr() as usize,
                PhysicalMappingRecord {
                    pool,
                    page_ids: page_ids.to_vec(),
                    mode: PhysicalMappingMode::SharedVirtualAlias,
                },
            );
            self.stats.active_physical_mappings = self.physical_mappings.len();
            *self.pool_counter_mut(pool) =
                self.pool_counter_mut(pool).saturating_add(byte_len as u64);
            Ok(PhysicalMappingInfo {
                base,
                page_count: page_ids.len(),
                byte_len,
                mode: PhysicalMappingMode::SharedVirtualAlias,
            })
        }

        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            if preferred_base.is_some() {
                return Err(MemoryError::OsMappingFailed(
                    "fixed-address aliasing requires the Windows placeholder backend".into(),
                ));
            }
            // The host staging implementation cannot create distinct simultaneous
            // aliases. Reject this instead of overwriting a mapping record or
            // later copying a stale snapshot over live backing pages.
            let mut unique = std::collections::HashSet::new();
            for &id in page_ids {
                if self.physical_pages[&id].map_refcount != 0 {
                    return Err(MemoryError::PhysicalPageStillMapped(id));
                }
                if !unique.insert(id) {
                    return Err(MemoryError::OsMappingFailed(format!(
                        "host staging cannot alias physical page {id} twice in one mapping"
                    )));
                }
            }
            if page_ids.len() == 1 {
                let page = self
                    .physical_pages
                    .get_mut(&page_ids[0])
                    .ok_or(MemoryError::InvalidPhysicalPage(page_ids[0]))?;
                page.map_refcount += 1;
                let base = NonNull::new(page.data.as_mut_ptr())
                    .ok_or(MemoryError::OutOfMemory { requested: byte_len })?;
                self.physical_mappings.insert(
                    base.as_ptr() as usize,
                    PhysicalMappingRecord {
                        pool,
                        page_ids: page_ids.to_vec(),
                        mode: PhysicalMappingMode::SharedVirtualAlias,
                        fallback_alloc: None,
                    },
                );
                self.stats.active_physical_mappings = self.physical_mappings.len();
                *self.pool_counter_mut(pool) = self.pool_counter_mut(pool).saturating_add(byte_len as u64);
                return Ok(PhysicalMappingInfo {
                    base,
                    page_count: 1,
                    byte_len,
                    mode: PhysicalMappingMode::SharedVirtualAlias,
                });
            }

            // Multi-page fallback on non-Windows host (e.g. Linux test host).
            let layout = Layout::from_size_align(byte_len, PAGE_SIZE_64K)
                .map_err(|_| MemoryError::InvalidAlignment(PAGE_SIZE_64K))?;
            let raw = unsafe { alloc_zeroed(layout) };
            let base =
                NonNull::new(raw).ok_or(MemoryError::OutOfMemory { requested: byte_len })?;
            for (idx, &id) in page_ids.iter().enumerate() {
                let page = self
                    .physical_pages
                    .get_mut(&id)
                    .ok_or(MemoryError::InvalidPhysicalPage(id))?;
                page.map_refcount += 1;
                page.staged = true;
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        page.data.as_ptr(),
                        base.as_ptr().add(idx * PAGE_SIZE_64K),
                        PAGE_SIZE_64K,
                    );
                }
            }
            self.physical_mappings.insert(
                base.as_ptr() as usize,
                PhysicalMappingRecord {
                    pool,
                    page_ids: page_ids.to_vec(),
                    mode: PhysicalMappingMode::HostStagedFallback,
                    fallback_alloc: Some(base),
                },
            );
            self.stats.active_physical_mappings = self.physical_mappings.len();
            *self.pool_counter_mut(pool) = self.pool_counter_mut(pool).saturating_add(byte_len as u64);
            Ok(PhysicalMappingInfo {
                base,
                page_count: page_ids.len(),
                byte_len,
                mode: PhysicalMappingMode::HostStagedFallback,
            })
        }
    }

    /// Map a contiguous range of physical pages starting at `start_page_id` (modeling
    /// `XMemMapPhysicalPages` as distinct from scatter list mapping).
    pub fn map_physical_pages_contiguous(
        &mut self,
        pool: MemoryPool,
        start_page_id: u64,
        page_count: usize,
        preferred_base: Option<usize>,
    ) -> Result<PhysicalMappingInfo, MemoryError> {
        if page_count == 0 {
            return Err(MemoryError::ZeroSize);
        }
        page_count.checked_mul(PAGE_SIZE_64K)
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(MemoryError::SizeOverflow)?;
        let end = start_page_id.checked_add(page_count as u64).ok_or(MemoryError::SizeOverflow)?;
        let mut ids = Vec::new();
        ids.try_reserve_exact(page_count)
            .map_err(|_| MemoryError::OutOfMemory { requested: page_count * PAGE_SIZE_64K })?;
        ids.extend(start_page_id..end);
        self.map_physical_pages_scatter(pool, &ids, preferred_base)
    }

    /// Unmap a virtual region created by `map_physical_pages_scatter` or `map_physical_pages_contiguous`.
    pub fn unmap_physical_mapping(&mut self, base: NonNull<u8>) -> Result<(), MemoryError> {
        let addr = base.as_ptr() as usize;
        let rec = self
            .physical_mappings
            .remove(&addr)
            .ok_or(MemoryError::InvalidMappingAddress)?;
        let byte_len = rec.page_ids.len() * PAGE_SIZE_64K;

        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            win64_unmap_sections_scatter(base.as_ptr(), rec.page_ids.len());
            *self.pool_counter_mut(rec.pool) =
                self.pool_counter_mut(rec.pool).saturating_sub(byte_len as u64);
        }

        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            if let Some(fb) = rec.fallback_alloc {
                // Flush back any modifications into the backing pages on unmap.
                for (idx, &id) in rec.page_ids.iter().enumerate() {
                    if let Some(page) = self.physical_pages.get_mut(&id) {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                fb.as_ptr().add(idx * PAGE_SIZE_64K),
                                page.data.as_mut_ptr(),
                                PAGE_SIZE_64K,
                            );
                        }
                    }
                }
                if let Ok(layout) = Layout::from_size_align(byte_len, PAGE_SIZE_64K) {
                    unsafe { dealloc(fb.as_ptr(), layout) };
                }
            }
            *self.pool_counter_mut(rec.pool) =
                self.pool_counter_mut(rec.pool).saturating_sub(byte_len as u64);
        }

        for id in rec.page_ids {
            if let Some(p) = self.physical_pages.get_mut(&id) {
                p.map_refcount = p.map_refcount.saturating_sub(1);
                #[cfg(not(all(windows, target_arch = "x86_64")))]
                if p.map_refcount == 0 { p.staged = false; }
            }
        }
        self.stats.active_physical_mappings = self.physical_mappings.len();
        Ok(())
    }

    pub fn physical_mapping_mode(&self, base: NonNull<u8>) -> Option<PhysicalMappingMode> {
        self.physical_mappings
            .get(&(base.as_ptr() as usize))
            .map(|r| r.mode)
    }

    pub fn write_physical_page(
        &mut self,
        page_id: u64,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemoryError> {
        if offset.saturating_add(data.len()) > PAGE_SIZE_64K {
            return Err(MemoryError::OutOfBounds);
        }
        let page = self
            .physical_pages
            .get_mut(&page_id)
            .ok_or(MemoryError::InvalidPhysicalPage(page_id))?;

        #[cfg(all(windows, target_arch = "x86_64"))]
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), page.direct_view.add(offset), data.len());
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            if page.staged { return Err(MemoryError::PhysicalPageStillMapped(page_id)); }
            page.data[offset..offset + data.len()].copy_from_slice(data);
        }
        Ok(())
    }

    pub fn read_physical_page(
        &self,
        page_id: u64,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemoryError> {
        if offset.saturating_add(out.len()) > PAGE_SIZE_64K {
            return Err(MemoryError::OutOfBounds);
        }
        let page = self
            .physical_pages
            .get(&page_id)
            .ok_or(MemoryError::InvalidPhysicalPage(page_id))?;

        #[cfg(all(windows, target_arch = "x86_64"))]
        unsafe {
            std::ptr::copy_nonoverlapping(page.direct_view.add(offset), out.as_mut_ptr(), out.len());
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            if page.staged { return Err(MemoryError::PhysicalPageStillMapped(page_id)); }
            out.copy_from_slice(&page.data[offset..offset + out.len()]);
        }
        Ok(())
    }

    pub fn stats(&mut self) -> WorkingSetStats {
        self.refresh_system_memory();
        self.stats
    }

    fn pool_counter_mut(&mut self, pool: MemoryPool) -> &mut u64 {
        match pool {
            MemoryPool::Title => &mut self.stats.title_bytes,
            MemoryPool::Graphics => &mut self.stats.graphics_bytes,
            MemoryPool::Audio => &mut self.stats.audio_bytes,
            MemoryPool::Streaming => &mut self.stats.streaming_bytes,
            MemoryPool::Scratch => &mut self.stats.scratch_bytes,
        }
    }

    fn refresh_system_memory(&mut self) {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            use windows::Win32::System::SystemInformation::{
                GlobalMemoryStatusEx, MEMORYSTATUSEX,
            };
            let mut status = MEMORYSTATUSEX {
                dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() {
                self.stats.system_total_phys_bytes = status.ullTotalPhys;
                self.stats.system_avail_phys_bytes = status.ullAvailPhys;
            }
        }
    }
}

impl Default for MemoryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for MemoryManager {
    fn drop(&mut self) {
        let active_bases: Vec<usize> = self.physical_mappings.keys().copied().collect();
        for addr in active_bases {
            if let Some(nn) = NonNull::new(addr as *mut u8) {
                let _ = self.unmap_physical_mapping(nn);
            }
        }
        let pages: Vec<PhysicalPageBacking> = self.physical_pages.drain().map(|(_, v)| v).collect();
        for p in pages {
            release_physical_page_backing(p);
        }
        let leaked: Vec<(usize, AllocationRecord)> = self.allocations.drain().collect();
        for (addr, rec) in leaked {
            if let Some(nn) = NonNull::new(addr as *mut u8) {
                if rec.via_virtual_alloc {
                    os_virtual_free(nn, rec.size, rec.align);
                } else if let Ok(layout) = Layout::from_size_align(rec.size, rec.align) {
                    unsafe { dealloc(nn.as_ptr(), layout) };
                }
            }
        }
    }
}

fn checked_align_up(value: usize, align: usize) -> Result<usize, MemoryError> {
    if !align.is_power_of_two() {
        return Err(MemoryError::InvalidAlignment(align));
    }
    value.checked_add(align - 1)
        .map(|sum| sum & !(align - 1))
        .ok_or(MemoryError::SizeOverflow)
}

fn allocate_physical_page_backing() -> Result<PhysicalPageBacking, MemoryError> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_ALL_ACCESS, MapViewOfFile, PAGE_READWRITE,
        };
        use windows::core::PCWSTR;

        let handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                None,
                PAGE_READWRITE,
                0,
                PAGE_SIZE_64K as u32,
                PCWSTR::null(),
            )
        }
        .map_err(|e| MemoryError::OsMappingFailed(format!("CreateFileMappingW failed: {e}")))?;

        let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, PAGE_SIZE_64K) };
        if view.Value.is_null() {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(MemoryError::OsMappingFailed(
                "MapViewOfFile failed for physical page backing".into(),
            ));
        }

        Ok(PhysicalPageBacking {
            section_handle: handle.0 as isize,
            direct_view: view.Value.cast::<u8>(),
            map_refcount: 0,
        })
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let mut v = Vec::new();
        v.try_reserve_exact(PAGE_SIZE_64K).map_err(|_| MemoryError::OutOfMemory { requested: PAGE_SIZE_64K })?;
        v.resize(PAGE_SIZE_64K, 0u8);
        let boxed: Box<[u8; PAGE_SIZE_64K]> = v
            .into_boxed_slice()
            .try_into()
            .map_err(|_| MemoryError::OutOfMemory {
                requested: PAGE_SIZE_64K,
            })?;
        Ok(PhysicalPageBacking {
            data: boxed,
            map_refcount: 0,
            staged: false,
        })
    }
}

fn release_physical_page_backing(backing: PhysicalPageBacking) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use std::ffi::c_void;
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::Memory::{MEMORY_MAPPED_VIEW_ADDRESS, UnmapViewOfFile};
        unsafe {
            let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: backing.direct_view.cast::<c_void>(),
            });
            let _ = CloseHandle(HANDLE(backing.section_handle as *mut c_void));
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        drop(backing);
    }
}

/// Windows 10 1803+ / Windows 11 placeholder scatter-gather shared-memory mapping via `kernelbase.dll`.
#[cfg(all(windows, target_arch = "x86_64"))]
fn win64_map_sections_scatter(
    section_handles: &[isize],
    preferred_base: Option<usize>,
) -> Result<NonNull<u8>, MemoryError> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        MEM_RELEASE, MEM_REPLACE_PLACEHOLDER, MEM_RESERVE, MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS,
        PAGE_READWRITE, VIRTUAL_FREE_TYPE, VirtualFree,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;
    use windows::core::{PCSTR, PCWSTR};

    type VirtualAlloc2Fn = unsafe extern "system" fn(
        HANDLE,
        *const c_void,
        usize,
        u32,
        u32,
        *mut c_void,
        u32,
    ) -> *mut c_void;
    type MapViewOfFile3Fn = unsafe extern "system" fn(
        HANDLE,
        HANDLE,
        *const c_void,
        u64,
        usize,
        u32,
        u32,
        *mut c_void,
        u32,
    ) -> *mut c_void;

    let kb_name: Vec<u16> = "kernelbase.dll\0".encode_utf16().collect();
    let h_kb = unsafe { GetModuleHandleW(PCWSTR(kb_name.as_ptr())) }
        .map_err(|e| MemoryError::OsMappingFailed(format!("GetModuleHandleW(kernelbase) failed: {e}")))?;
    let p_va2 = unsafe { GetProcAddress(h_kb, PCSTR(c"VirtualAlloc2".as_ptr().cast())) }
        .ok_or_else(|| MemoryError::OsMappingFailed("kernelbase.dll missing VirtualAlloc2".into()))?;
    let p_mv3 = unsafe { GetProcAddress(h_kb, PCSTR(c"MapViewOfFile3".as_ptr().cast())) }
        .ok_or_else(|| MemoryError::OsMappingFailed("kernelbase.dll missing MapViewOfFile3".into()))?;

    let virtual_alloc2: VirtualAlloc2Fn = unsafe { std::mem::transmute(p_va2) };
    let map_view_of_file3: MapViewOfFile3Fn = unsafe { std::mem::transmute(p_mv3) };

    let total_bytes = section_handles.len().checked_mul(PAGE_SIZE_64K)
        .ok_or(MemoryError::SizeOverflow)?;
    let process = unsafe { GetCurrentProcess() };
    let alloc_flags = (MEM_RESERVE | MEM_RESERVE_PLACEHOLDER).0;
    let hint = preferred_base.map_or(std::ptr::null(), |a| a as *const c_void);

    let base = unsafe {
        virtual_alloc2(
            process,
            hint,
            total_bytes,
            alloc_flags,
            PAGE_NOACCESS.0,
            std::ptr::null_mut(),
            0,
        )
    };
    if base.is_null() {
        return Err(MemoryError::OsMappingFailed(format!(
            "VirtualAlloc2(MEM_RESERVE_PLACEHOLDER) failed for {total_bytes} bytes"
        )));
    }

    // Split the contiguous placeholder into N independent 64 KiB placeholders.
    const MEM_PRESERVE_PLACEHOLDER_BIT: u32 = 0x0000_0002;
    for idx in 0..section_handles.len().saturating_sub(1) {
        let slot = unsafe { base.cast::<u8>().add(idx * PAGE_SIZE_64K).cast::<c_void>() };
        let split_res = unsafe {
            VirtualFree(
                slot,
                PAGE_SIZE_64K,
                VIRTUAL_FREE_TYPE(MEM_RELEASE.0 | MEM_PRESERVE_PLACEHOLDER_BIT),
            )
        };
        if split_res.is_err() {
            // Release any remaining placeholder slots cleanly.
            for rem in 0..section_handles.len() {
                let rem_slot = unsafe { base.cast::<u8>().add(rem * PAGE_SIZE_64K).cast::<c_void>() };
                unsafe {
                    let _ = VirtualFree(rem_slot, 0, MEM_RELEASE);
                }
            }
            return Err(MemoryError::OsMappingFailed(format!(
                "VirtualFree(MEM_PRESERVE_PLACEHOLDER) split failed at page {idx}"
            )));
        }
    }

    // Map each physical page's file-mapping section into its dedicated 64 KiB placeholder slot.
    for (idx, &sec_raw) in section_handles.iter().enumerate() {
        let slot = unsafe { base.cast::<u8>().add(idx * PAGE_SIZE_64K).cast::<c_void>() };
        let mapped = unsafe {
            map_view_of_file3(
                HANDLE(sec_raw as *mut c_void),
                process,
                slot,
                0,
                PAGE_SIZE_64K,
                MEM_REPLACE_PLACEHOLDER.0,
                PAGE_READWRITE.0,
                std::ptr::null_mut(),
                0,
            )
        };
        if mapped.is_null() {
            win64_unmap_sections_scatter(base.cast::<u8>(), idx);
            for rem in idx..section_handles.len() {
                let rem_slot = unsafe { base.cast::<u8>().add(rem * PAGE_SIZE_64K).cast::<c_void>() };
                unsafe {
                    let _ = VirtualFree(rem_slot, 0, MEM_RELEASE);
                }
            }
            return Err(MemoryError::OsMappingFailed(format!(
                "MapViewOfFile3(MEM_REPLACE_PLACEHOLDER) failed at page {idx}"
            )));
        }
    }

    NonNull::new(base.cast::<u8>()).ok_or(MemoryError::OutOfMemory {
        requested: total_bytes,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn win64_unmap_sections_scatter(base: *mut u8, page_count: usize) {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{MEMORY_MAPPED_VIEW_ADDRESS, UnmapViewOfFile};
    use windows::Win32::System::Threading::GetCurrentProcess;
    use windows::core::{PCSTR, PCWSTR};

    type UnmapViewOfFile2Fn = unsafe extern "system" fn(HANDLE, *mut c_void, u32) -> i32;

    let kb_name: Vec<u16> = "kernelbase.dll\0".encode_utf16().collect();
    let unmap2_opt: Option<UnmapViewOfFile2Fn> = unsafe { GetModuleHandleW(PCWSTR(kb_name.as_ptr())) }
        .ok()
        .and_then(|h| unsafe { GetProcAddress(h, PCSTR(c"UnmapViewOfFile2".as_ptr().cast())) })
        .map(|p| unsafe { std::mem::transmute(p) });
    let process = unsafe { GetCurrentProcess() };

    for idx in 0..page_count {
        let slot = unsafe { base.add(idx * PAGE_SIZE_64K).cast::<c_void>() };
        if let Some(unmap2) = unmap2_opt {
            unsafe {
                let _ = unmap2(process, slot, 0);
            }
        } else {
            unsafe {
                let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: slot });
            }
        }
    }
}

/// CPU audio-buffer arena with project-owned 32-bit offsets. These offsets are
/// not console APU physical addresses and are never exposed through AcpHal imports.
pub struct ApuHeapMapper {
    // Sorted by project-owned offset so released gaps can be reused while
    // long-lived audio buffers remain active.
    regions: Vec<ApuRegion>,
    backing: MemoryManager,
}

struct ApuRegion {
    apu_addr: u32,
    virt_addr: usize,
    size: usize,
}

impl ApuHeapMapper {
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            backing: MemoryManager::new(),
        }
    }

    pub fn alloc(&mut self, size: usize, align: usize) -> Result<(usize, u32), MemoryError> {
        if size == 0 {
            return Err(MemoryError::ZeroSize);
        }
        if !align.is_power_of_two() {
            return Err(MemoryError::InvalidAlignment(align));
        }
        let eff_align = align.max(64);
        let size32 = u32::try_from(size).map_err(|_| MemoryError::SizeOverflow)?;
        let align32 = u32::try_from(eff_align).map_err(|_| MemoryError::SizeOverflow)?;
        let mask = align32 - 1;
        let aligned = |address: u32| address.checked_add(mask)
            .map(|value| value & !mask).ok_or(MemoryError::SizeOverflow);
        let mut apu_addr = aligned(0x0010_0000)?;
        let mut position = 0;
        for region in &self.regions {
            let end = apu_addr.checked_add(size32).ok_or(MemoryError::SizeOverflow)?;
            if end <= region.apu_addr { break; }
            apu_addr = aligned(region.apu_addr.checked_add(region.size as u32)
                .ok_or(MemoryError::SizeOverflow)?)?;
            position += 1;
        }
        apu_addr.checked_add(size32).ok_or(MemoryError::SizeOverflow)?;
        self.regions.try_reserve(1).map_err(|_| MemoryError::OutOfMemory { requested: size })?;
        let ptr = self.backing.alloc_aligned(MemoryPool::Audio, size, eff_align)?;
        let virt_addr = ptr.as_ptr() as usize;
        self.regions.insert(position, ApuRegion { apu_addr, virt_addr, size });
        Ok((virt_addr, apu_addr))
    }

    pub fn free(&mut self, virt_addr: usize) -> bool {
        if let Some(pos) = self.regions.iter().position(|r| r.virt_addr == virt_addr) {
            let region = self.regions.remove(pos);
            if let Some(ptr) = NonNull::new(region.virt_addr as *mut u8) {
                let _ = self.backing.free(ptr);
            }
            true
        } else {
            false
        }
    }

    pub fn is_virtual_address_valid(&self, virt_addr: usize) -> bool {
        self.map_virtual_to_apu(virt_addr).is_some()
    }

    pub fn map_virtual_to_apu(&self, virt_addr: usize) -> Option<u32> {
        for r in &self.regions {
            if virt_addr >= r.virt_addr && virt_addr < r.virt_addr + r.size {
                let offset = (virt_addr - r.virt_addr) as u32;
                return Some(r.apu_addr + offset);
            }
        }
        None
    }

    pub fn map_apu_to_virtual(&self, apu_addr: u32) -> Option<usize> {
        for r in &self.regions {
            let end = r.apu_addr.saturating_add(r.size as u32);
            if apu_addr >= r.apu_addr && apu_addr < end {
                let offset = (apu_addr - r.apu_addr) as usize;
                return Some(r.virt_addr + offset);
            }
        }
        None
    }
}

impl Default for ApuHeapMapper {
    fn default() -> Self {
        Self::new()
    }
}

fn os_virtual_alloc(size: usize, align: usize, zero_init: bool) -> Result<NonNull<u8>, MemoryError> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use windows::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };
        let _ = (align, zero_init);
        // Win32 VirtualAlloc guarantees 64 KiB allocation granularity & zero-initialized pages.
        let raw = unsafe { VirtualAlloc(None, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        NonNull::new(raw.cast::<u8>()).ok_or(MemoryError::OutOfMemory { requested: size })
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let eff_align = align.max(PAGE_SIZE_4K);
        let layout = Layout::from_size_align(size, eff_align)
            .map_err(|_| MemoryError::SizeOverflow)?;
        let raw = unsafe {
            if zero_init {
                alloc_zeroed(layout)
            } else {
                alloc(layout)
            }
        };
        NonNull::new(raw).ok_or(MemoryError::OutOfMemory { requested: size })
    }
}

fn os_virtual_free(ptr: NonNull<u8>, size: usize, align: usize) {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use std::ffi::c_void;
        use windows::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        let _ = (size, align);
        unsafe {
            let _ = VirtualFree(ptr.as_ptr().cast::<c_void>(), 0, MEM_RELEASE);
        }
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let eff_align = align.max(PAGE_SIZE_4K);
        if let Ok(layout) = Layout::from_size_align(size, eff_align) {
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
    }
}

static GLOBAL_MEMORY: OnceLock<Mutex<MemoryManager>> = OnceLock::new();

pub fn global_memory() -> &'static Mutex<MemoryManager> {
    GLOBAL_MEMORY.get_or_init(|| Mutex::new(MemoryManager::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_alignment_and_size_overflow_are_checked_before_allocation() {
        let mut memory = MemoryManager::new();
        let allocation = memory.alloc_aligned(MemoryPool::Graphics, 127, 1024 * 1024).unwrap();
        assert_eq!(allocation.as_ptr() as usize % (1024 * 1024), 0);
        memory.free(allocation).unwrap();
        let meta = AllocMetadata { large_page_granularity: true, ..Default::default() };
        assert_eq!(memory.alloc_with_metadata(MemoryPool::Title, usize::MAX, 64, meta), Err(MemoryError::SizeOverflow));
        assert_eq!(memory.allocate_physical_pages(usize::MAX), Err(MemoryError::SizeOverflow));
        assert!(matches!(memory.map_physical_pages_contiguous(MemoryPool::Graphics, u64::MAX, 2, None), Err(MemoryError::SizeOverflow)));
        assert_eq!(memory.stats().live_bytes, 0);
        assert_eq!(memory.stats().physical_pages_allocated, 0);
    }

    #[test]
    fn audio_heap_reuses_freed_offsets_with_persistent_buffers() {
        let mut heap = ApuHeapMapper::new();
        let (persistent, persistent_offset) = heap.alloc(64, 64).unwrap();
        let (middle, reusable_offset) = heap.alloc(4096, 4096).unwrap();
        let (last, last_offset) = heap.alloc(64, 64).unwrap();
        assert!(heap.free(middle));
        for _ in 0..128 {
            let (address, offset) = heap.alloc(4096, 4096).unwrap();
            assert_eq!(offset, reusable_offset);
            assert_eq!(heap.map_apu_to_virtual(offset + 4095), Some(address + 4095));
            assert_eq!(heap.map_apu_to_virtual(persistent_offset), Some(persistent));
            assert_eq!(heap.map_apu_to_virtual(last_offset), Some(last));
            assert!(heap.free(address));
        }
        assert!(heap.free(persistent));
        assert!(heap.free(last));
        assert_eq!(heap.backing.stats().audio_bytes, 0);
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    #[test]
    fn host_staging_rejects_duplicate_aliases_and_stale_backing_access() {
        let mut memory = MemoryManager::new();
        let pages = memory.allocate_physical_pages(2).unwrap();
        assert!(memory.map_physical_pages_scatter(
            MemoryPool::Streaming, &[pages[0], pages[0]], None).is_err());
        assert_eq!(memory.stats().active_physical_mappings, 0);
        let mapping = memory.map_physical_pages_scatter(MemoryPool::Streaming, &pages, None).unwrap();
        assert_eq!(mapping.mode, PhysicalMappingMode::HostStagedFallback);
        unsafe { *mapping.base.as_ptr() = 197; }
        let mut output = [0];
        assert_eq!(memory.read_physical_page(pages[0], 0, &mut output),
            Err(MemoryError::PhysicalPageStillMapped(pages[0])));
        assert_eq!(memory.write_physical_page(pages[0], 0, &[33]),
            Err(MemoryError::PhysicalPageStillMapped(pages[0])));
        memory.unmap_physical_mapping(mapping.base).unwrap();
        memory.read_physical_page(pages[0], 0, &mut output).unwrap();
        assert_eq!(output, [197]);
        memory.free_physical_pages(&pages).unwrap();
        assert_eq!(memory.stats().streaming_bytes, 0);
    }

    #[test]
    fn audio_heap_alignment_and_32_bit_capacity_are_real() {
        let mut heap = ApuHeapMapper::new();
        let (address, apu) = heap.alloc(2048, 4096).unwrap();
        assert_eq!(address % 4096, 0);
        assert_eq!(apu % 4096, 0);
        assert_eq!(heap.alloc(u32::MAX as usize, 64), Err(MemoryError::SizeOverflow));
        assert_eq!(heap.alloc(100, 3), Err(MemoryError::InvalidAlignment(3)));
        assert!(heap.free(address));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn windows_aliases_share_writes_and_fixed_address_never_relocates() {
        let mut memory = MemoryManager::new();
        let pages = memory.allocate_physical_pages(2).unwrap();
        let first = memory.map_physical_pages_scatter(MemoryPool::Graphics, &pages, None).unwrap();
        let second = memory.map_physical_pages_scatter(MemoryPool::Graphics, &pages, None).unwrap();
        assert_ne!(first.base, second.base);
        unsafe { *first.base.as_ptr().add(PAGE_SIZE_64K + 19) = 197; }
        assert_eq!(unsafe { *second.base.as_ptr().add(PAGE_SIZE_64K + 19) }, 197);
        assert!(memory.map_physical_pages_scatter(MemoryPool::Graphics, &pages, Some(first.base.as_ptr() as usize)).is_err());
        memory.unmap_physical_mapping(first.base).unwrap();
        memory.unmap_physical_mapping(second.base).unwrap();
        memory.free_physical_pages(&pages).unwrap();
        assert_eq!(memory.stats().graphics_bytes, 0);
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    #[test]
    fn host_alias_cannot_overwrite_an_existing_mapping_record() {
        let mut memory = MemoryManager::new();
        let pages = memory.allocate_physical_pages(1).unwrap();
        let first = memory.map_physical_pages_scatter(MemoryPool::Streaming, &pages, None).unwrap();
        assert!(memory.map_physical_pages_scatter(MemoryPool::Streaming, &pages, None).is_err());
        assert_eq!(memory.stats().streaming_bytes, PAGE_SIZE_64K as u64);
        memory.unmap_physical_mapping(first.base).unwrap();
        memory.free_physical_pages(&pages).unwrap();
        assert_eq!(memory.stats().streaming_bytes, 0);
    }

    #[test]
    fn aligned_pool_allocations_and_metadata_are_exact() {
        let mut mgr = MemoryManager::new();
        let meta = AllocMetadata {
            allocator_id: 7,
            object_type: 0x123,
            zero_initialize: true,
            large_page_granularity: false,
        };
        let a = mgr
            .alloc_with_metadata(MemoryPool::Title, 1024, 64, meta)
            .unwrap();
        assert_eq!((a.as_ptr() as usize) % 64, 0);
        assert_eq!(mgr.allocation_metadata(a), Some(meta));
        assert_eq!(mgr.bytes_for_allocator(7), 1024);

        let large_meta = AllocMetadata {
            allocator_id: 9,
            object_type: 0x200,
            zero_initialize: false,
            large_page_granularity: true,
        };
        let b = mgr
            .alloc_with_metadata(MemoryPool::Graphics, 10_000, 64, large_meta)
            .unwrap();
        assert_eq!((b.as_ptr() as usize) % PAGE_SIZE_64K, 0);
        assert_eq!(mgr.bytes_for_allocator(9), PAGE_SIZE_64K as u64);

        let s = mgr.stats();
        assert_eq!(s.live_allocations, 2);
        assert_eq!(s.title_bytes, 1024);
        assert_eq!(s.graphics_bytes, PAGE_SIZE_64K as u64);

        mgr.free(a).unwrap();
        mgr.free(b).unwrap();
        let s2 = mgr.stats();
        assert_eq!(s2.live_allocations, 0);
        assert_eq!(s2.live_bytes, 0);
        assert_eq!(mgr.bytes_for_allocator(7), 0);
        assert_eq!(mgr.bytes_for_allocator(9), 0);
    }

    #[test]
    fn physical_pages_single_page_mapping_is_true_shared_alias() {
        let mut mgr = MemoryManager::new();
        let pages = mgr.allocate_physical_pages(1).unwrap();
        mgr.write_physical_page(pages[0], 0, b"SHARED_V1").unwrap();

        let map = mgr
            .map_physical_pages_scatter(MemoryPool::Streaming, &pages, None)
            .unwrap();
        assert_eq!(map.mode, PhysicalMappingMode::SharedVirtualAlias);

        // Mutate through the mapped pointer and verify immediate visibility via physical page read.
        unsafe {
            std::ptr::copy_nonoverlapping(b"ALIAS_OK!".as_ptr(), map.base.as_ptr(), 9);
        }
        let mut verify = [0u8; 9];
        mgr.read_physical_page(pages[0], 0, &mut verify).unwrap();
        assert_eq!(&verify, b"ALIAS_OK!");

        // Freeing a still-mapped physical page must fail cleanly.
        assert_eq!(
            mgr.free_physical_pages(&pages),
            Err(MemoryError::PhysicalPageStillMapped(pages[0]))
        );

        mgr.unmap_physical_mapping(map.base).unwrap();
        mgr.free_physical_pages(&pages).unwrap();
        assert_eq!(mgr.stats().physical_pages_allocated, 0);
    }

    #[test]
    fn physical_pages_scatter_and_contiguous_maps_preserve_contents() {
        let mut mgr = MemoryManager::new();
        let pages = mgr.allocate_physical_pages(2).unwrap();
        mgr.write_physical_page(pages[0], 0, b"PAGE0_HDR").unwrap();
        mgr.write_physical_page(pages[1], 16, b"PAGE1_DATA").unwrap();

        let mapped = mgr
            .map_physical_pages_contiguous(MemoryPool::Streaming, pages[0], 2, None)
            .unwrap();
        unsafe {
            let slice = std::slice::from_raw_parts(mapped.base.as_ptr(), PAGE_SIZE_64K * 2);
            assert_eq!(&slice[0..9], b"PAGE0_HDR");
            assert_eq!(
                &slice[PAGE_SIZE_64K + 16..PAGE_SIZE_64K + 26],
                b"PAGE1_DATA"
            );
        }
        mgr.unmap_physical_mapping(mapped.base).unwrap();
        mgr.free_physical_pages(&pages).unwrap();
        assert_eq!(mgr.stats().physical_pages_allocated, 0);
    }

    #[test]
    fn apu_heap_maps_virtual_and_apu_addresses_bidirectionally() {
        let mut heap = ApuHeapMapper::new();
        let (va, apu) = heap.alloc(4096, 256).unwrap();
        assert_eq!(apu % 256, 0);
        assert!(heap.is_virtual_address_valid(va + 128));
        assert_eq!(heap.map_virtual_to_apu(va + 128), Some(apu + 128));
        assert_eq!(heap.map_apu_to_virtual(apu + 128), Some(va + 128));
        assert!(heap.free(va));
        assert!(!heap.is_virtual_address_valid(va));
    }
}
