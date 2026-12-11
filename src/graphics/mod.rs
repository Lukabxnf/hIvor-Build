//! Native DirectX 12 graphics subsystem core: GPU capability descriptors,
//! descriptor heap free-list allocator, triple-buffered frame synchronization ring,
//! and Windows x64 D3D12 renderer.

pub mod settings;

#[cfg(all(windows, target_arch = "x86_64"))]
pub mod d3d12_win;

#[cfg(all(windows, target_arch = "x86_64", has_native_sdk_bridge))]
pub mod native_sdk;

#[cfg(all(windows, target_arch = "x86_64"))]
pub use d3d12_win::D3D12Renderer;

pub const FRAME_BUFFER_COUNT: usize = 3;

/// Extended DirectX 12 feature capabilities probed via official `DirectX-Headers`
/// (`CD3DX12FeatureSupport` in `native/sdk_bridge.cpp`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtendedD3D12Caps {
    pub valid: bool,
    pub wave_ops: bool,
    pub wave_lane_count_min: u32,
    pub wave_lane_count_max: u32,
    pub standard_swizzle_64kb: bool,
    pub sampler_feedback_tier: u32,
    pub vrs_tier: u32,
    pub gpu_upload_heap_supported: bool,
    pub work_graphs_tier: u32,
    pub max_gpu_va_bits_per_resource: u32,
    pub max_gpu_va_bits_per_process: u32,
    pub tight_alignment_tier: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VramPressure {
    Low,
    Moderate,
    High,
    OverBudget,
}

/// Conservative VRAM & DirectStorage staging budget policy tuned for discrete PC GPUs
/// (specifically guarding 8 GiB cards such as GeForce RTX 5060 against staging oversubscription).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VramBudgetPolicy {
    pub effective_budget_bytes: u64,
    pub soft_cap_bytes: u64,
    pub hard_cap_bytes: u64,
    pub recommended_staging_mb: u32,
    pub recommended_upload_ring_mb: u32,
    pub pressure: VramPressure,
}

impl VramBudgetPolicy {
    pub fn for_adapter(
        dedicated_vram_bytes: u64,
        dxgi_budget_bytes: u64,
        dxgi_usage_bytes: u64,
        uma: bool,
    ) -> Self {
        let effective = if dxgi_budget_bytes > 0 {
            dxgi_budget_bytes
        } else {
            dedicated_vram_bytes
        };
        const GIB: u64 = 1024 * 1024 * 1024;
        let (staging_mb, upload_ring_mb) = if uma {
            (64, 64)
        } else if effective <= 8 * GIB + (512 * 1024 * 1024) {
            // 8 GiB discrete GPUs (e.g. RTX 5060): keep DirectStorage staging & upload ring tight
            // so texture/geometry residency retains maximum headroom.
            (32, 32)
        } else if effective <= 12 * GIB + (512 * 1024 * 1024) {
            (64, 64)
        } else {
            (128, 128)
        };
        let soft_cap = effective.saturating_mul(80) / 100;
        let hard_cap = effective.saturating_mul(92) / 100;
        let pressure = if effective == 0 {
            VramPressure::Low
        } else if dxgi_usage_bytes >= effective {
            VramPressure::OverBudget
        } else if dxgi_usage_bytes >= hard_cap {
            VramPressure::High
        } else if dxgi_usage_bytes >= soft_cap {
            VramPressure::Moderate
        } else {
            VramPressure::Low
        };
        Self {
            effective_budget_bytes: effective,
            soft_cap_bytes: soft_cap,
            hard_cap_bytes: hard_cap,
            recommended_staging_mb: staging_mb,
            recommended_upload_ring_mb: upload_ring_mb,
            pressure,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GpuCapabilities {
    pub adapter_name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub dedicated_vram_bytes: u64,
    pub shared_system_bytes: u64,
    pub vram_budget_bytes: u64,
    pub vram_current_usage_bytes: u64,
    pub is_warp: bool,
    pub uma: bool,
    pub cache_coherent_uma: bool,
    pub agility_sdk_version: Option<u32>,
    pub feature_level: &'static str,
    pub resource_binding_tier: u32,
    pub raytracing_tier: u32,
    pub mesh_shader_tier: u32,
    pub enhanced_barriers: bool,
    pub shader_model: &'static str,
    /// Numeric `D3D_SHADER_MODEL` (high nibble major, low nibble minor).
    pub shader_model_value: u32,
    pub tearing_supported: bool,
    pub extended: ExtendedD3D12Caps,
}

/// CPU-to-GPU staging reservations on one queue's strictly increasing fence timeline.
/// Cursors include alignment/wrap padding, so an exact-full ring cannot alias an
/// empty ring. Unsubmitted reservations are never retired implicitly.
#[derive(Debug, Clone)]
pub struct GpuUploadRing {
    capacity: u64,
    head: u64,
    tail: u64,
    submitted_head: u64,
    last_submitted_fence: u64,
    in_flight: std::collections::VecDeque<(u64, u64)>,
}

impl GpuUploadRing {
    pub fn new(capacity_bytes: u64) -> Self {
        Self {
            capacity: capacity_bytes.max(65_536),
            head: 0,
            tail: 0,
            submitted_head: 0,
            last_submitted_fence: 0,
            in_flight: std::collections::VecDeque::new(),
        }
    }

    pub fn allocate(&mut self, size: u64, alignment: u64) -> Option<u64> {
        let align = alignment.max(256);
        if size == 0 || !align.is_power_of_two() || size > self.capacity {
            return None;
        }
        let offset = self.head % self.capacity;
        let aligned = offset.checked_add(align - 1)? & !(align - 1);
        let (start, result) = if aligned.checked_add(size)? <= self.capacity {
            (self.head.checked_add(aligned - offset)?, aligned)
        } else {
            (self.head.checked_add(self.capacity - offset)?, 0)
        };
        let end = start.checked_add(size)?;
        if end.checked_sub(self.tail)? > self.capacity {
            return None;
        }
        self.head = end;
        Some(result)
    }

    /// Seal all outstanding reservations after their queue submission. Rejects
    /// non-monotonic values and UINT64_MAX (D3D12's device-removed sentinel).
    pub fn mark_submitted(&mut self, fence_value: u64) -> bool {
        if fence_value <= self.last_submitted_fence || fence_value == u64::MAX {
            return false;
        }
        self.last_submitted_fence = fence_value;
        if self.submitted_head != self.head {
            self.in_flight.push_back((fence_value, self.head));
            self.submitted_head = self.head;
        }
        true
    }

    pub fn retire_completed(&mut self, completed_fence: u64) {
        if completed_fence == u64::MAX {
            return; // Device removal is not successful GPU completion.
        }
        while let Some(&(fence, end)) = self.in_flight.front() {
            if fence > completed_fence {
                break;
            }
            self.tail = end;
            self.in_flight.pop_front();
        }
        if self.in_flight.is_empty() && self.tail == self.head {
            self.head = 0;
            self.tail = 0;
            self.submitted_head = 0;
        }
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }
}

/// Retain resources until every dependency in their single-queue fence timeline
/// has completed. Entries may be retired out of order by different producers.
#[derive(Debug)]
pub struct DeferredReleaseQueue<T> {
    entries: Vec<(u64, T)>,
}

impl<T> Default for DeferredReleaseQueue<T> {
    fn default() -> Self { Self { entries: Vec::new() } }
}

impl<T> DeferredReleaseQueue<T> {
    pub fn retire(&mut self, fence: u64, resource: T) {
        self.entries.push((fence, resource));
    }

    pub fn collect(&mut self, completed: u64) {
        if completed != u64::MAX {
            self.entries.retain(|(fence, _)| *fence > completed);
        }
    }

    pub fn pending(&self) -> usize { self.entries.len() }
}

#[derive(Debug, Clone)]
pub struct OffscreenSelfTestReport {
    pub root_signature_bytes: usize,
    pub fence_completed_value: u64,
    pub dxr_prebuild_result_bytes: Option<u64>,
    pub texture_mip_levels: u32,
    pub texture_roundtrip_bytes: u64,
    pub texture_bcn_verified: bool,
    pub allocator_budget_bytes: u64,
}

/// O(1) free-list allocator for fixed-capacity D3D12 descriptor heaps (RTV / DSV / CBV-SRV-UAV).
#[derive(Debug)]
pub struct DescriptorAllocator {
    capacity: u32,
    next_fresh: u32,
    free_list: Vec<u32>,
}

impl DescriptorAllocator {
    pub fn new(capacity: u32) -> Self {
        Self {
            capacity,
            next_fresh: 0,
            free_list: Vec::new(),
        }
    }

    pub fn allocate(&mut self) -> Option<u32> {
        if let Some(slot) = self.free_list.pop() {
            return Some(slot);
        }
        if self.next_fresh < self.capacity {
            let slot = self.next_fresh;
            self.next_fresh += 1;
            return Some(slot);
        }
        None
    }

    pub fn free(&mut self, index: u32) -> bool {
        if index >= self.next_fresh || self.free_list.contains(&index) {
            return false;
        }
        self.free_list.push(index);
        true
    }

    pub fn used(&self) -> u32 {
        self.next_fresh.saturating_sub(self.free_list.len() as u32)
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }
}

/// Deterministic CPU-GPU fence value ring for N frames in flight.
#[derive(Debug, Clone)]
pub struct FrameSyncRing {
    slot_fences: [u64; FRAME_BUFFER_COUNT],
    next_fence_value: u64,
}

impl FrameSyncRing {
    pub fn new() -> Self {
        Self {
            slot_fences: [0; FRAME_BUFFER_COUNT],
            next_fence_value: 1,
        }
    }

    /// Fence value that must be completed by the GPU before reusing `slot`.
    pub fn required_fence_for_slot(&self, slot: usize) -> u64 {
        self.slot_fences[slot % FRAME_BUFFER_COUNT]
    }

    /// Allocate and record the fence value signaled after submitting work for `slot`.
    pub fn mark_slot_submitted(&mut self, slot: usize) -> u64 {
        let val = self.mark_queue_submitted();
        self.slot_fences[slot % FRAME_BUFFER_COUNT] = val;
        val
    }

    /// Reserve a unique value for queue drains as well as frame submissions.
    /// Reusing a completed value would falsely authorize allocator/resource reuse.
    pub fn mark_queue_submitted(&mut self) -> u64 {
        let val = self.next_fence_value;
        assert!(val < u64::MAX, "D3D12 fence timeline exhausted");
        self.next_fence_value += 1;
        val
    }

    pub fn highest_submitted(&self) -> u64 {
        self.next_fence_value - 1
    }
}

impl Default for FrameSyncRing {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute a smooth atmospheric clear color (Miami / Vice sunset gradient cycle) for live verification.
pub fn compute_clear_color(elapsed_secs: f64, boost: f32) -> [f32; 4] {
    let phase = (elapsed_secs * 0.45) as f32;
    let b = boost.clamp(0.0, 0.25);
    let r = (0.07 + 0.05 * phase.sin() + b).clamp(0.0, 1.0);
    let g = (0.09 + 0.04 * (phase + 2.09).sin() + b * 0.5).clamp(0.0, 1.0);
    let bl = (0.16 + 0.07 * (phase + 4.18).sin() + b * 0.7).clamp(0.0, 1.0);
    [r, g, bl, 1.0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_allocator_reuses_freed_slots_without_leaking() {
        let mut alloc = DescriptorAllocator::new(3);
        let s0 = alloc.allocate().unwrap();
        let s1 = alloc.allocate().unwrap();
        let s2 = alloc.allocate().unwrap();
        assert_eq!((s0, s1, s2), (0, 1, 2));
        assert_eq!(alloc.allocate(), None);
        assert_eq!(alloc.used(), 3);

        assert!(alloc.free(s1));
        assert!(!alloc.free(s1)); // double-free rejected
        assert_eq!(alloc.used(), 2);
        assert_eq!(alloc.allocate(), Some(1));
        assert_eq!(alloc.used(), 3);
    }

    #[test]
    fn frame_sync_ring_tracks_triple_buffered_fences() {
        let mut ring = FrameSyncRing::new();
        assert_eq!(ring.required_fence_for_slot(0), 0);
        let f0 = ring.mark_slot_submitted(0);
        let f1 = ring.mark_slot_submitted(1);
        let f2 = ring.mark_slot_submitted(2);
        assert_eq!((f0, f1, f2), (1, 2, 3));
        assert_eq!(ring.required_fence_for_slot(0), 1);
        assert_eq!(ring.highest_submitted(), 3);
    }

    #[test]
    fn clear_color_stays_within_normalized_range() {
        for i in 0..20 {
            let c = compute_clear_color(i as f64 * 0.5, 0.2);
            for ch in c {
                assert!((0.0..=1.0).contains(&ch));
            }
            assert_eq!(c[3], 1.0);
        }
    }

    #[test]
    fn vram_budget_policy_caps_staging_for_8gb_discrete_gpus() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // 8 GiB discrete GPU (e.g., GeForce RTX 5060)
        let p8 = VramBudgetPolicy::for_adapter(8 * GIB, 7_500_000_000, 1_000_000_000, false);
        assert_eq!(p8.recommended_staging_mb, 32);
        assert_eq!(p8.recommended_upload_ring_mb, 32);
        assert_eq!(p8.pressure, VramPressure::Low);

        // Over soft cap (80%)
        let p_mod = VramBudgetPolicy::for_adapter(8 * GIB, 8 * GIB, 7 * GIB, false);
        assert_eq!(p_mod.pressure, VramPressure::Moderate);

        // 16 GiB discrete GPU scales up staging buffer cleanly
        let p16 = VramBudgetPolicy::for_adapter(16 * GIB, 15 * GIB, 1 * GIB, false);
        assert_eq!(p16.recommended_staging_mb, 128);
        assert_eq!(p16.pressure, VramPressure::Low);
    }
    #[test]
    fn queue_drains_never_reuse_completed_fence_values() {
        let mut ring = FrameSyncRing::new();
        assert_eq!(ring.mark_slot_submitted(0), 1);
        assert_eq!(ring.mark_queue_submitted(), 2);
        assert_eq!(ring.mark_queue_submitted(), 3);
        assert_eq!(ring.mark_slot_submitted(0), 4);
        assert_eq!(ring.required_fence_for_slot(0), 4);
        assert_eq!(ring.highest_submitted(), 4);
    }

    #[test]
    fn upload_ring_keeps_wrapped_allocations_disjoint_until_their_fence() {
        let mut ring = GpuUploadRing::new(65_536);
        assert_eq!(ring.allocate(40_000, 256), Some(0));
        assert!(ring.mark_submitted(1));
        assert_eq!(ring.allocate(20_000, 256), Some(40_192));
        assert!(ring.mark_submitted(2));
        assert_eq!(ring.allocate(40_000, 256), None);
        ring.retire_completed(1);
        assert_eq!(ring.allocate(40_000, 256), Some(0));
        assert!(ring.mark_submitted(3));
        assert_eq!(ring.allocate(256, 256), None);
        ring.retire_completed(2);
        assert_eq!(ring.allocate(256, 256), Some(40_192));
    }

    #[test]
    fn upload_ring_preserves_full_and_unsubmitted_ranges() {
        let mut ring = GpuUploadRing::new(65_536);
        assert_eq!(ring.allocate(65_536, 256), Some(0));
        ring.retire_completed(100);
        assert_eq!(ring.allocate(256, 256), None);
        assert!(ring.mark_submitted(101));
        assert!(!ring.mark_submitted(101));
        assert!(!ring.mark_submitted(u64::MAX));
        ring.retire_completed(u64::MAX);
        assert_eq!(ring.allocate(256, 256), None);
        ring.retire_completed(101);
        assert_eq!(ring.allocate(65_536, 512), Some(0));
    }

    #[test]
    fn deferred_resources_survive_until_completion_even_out_of_order() {
        use std::cell::Cell;
        use std::rc::Rc;
        struct Tracked(Rc<Cell<usize>>);
        impl Drop for Tracked {
            fn drop(&mut self) { self.0.set(self.0.get() + 1); }
        }
        let dropped = Rc::new(Cell::new(0));
        let mut queue = DeferredReleaseQueue::default();
        queue.retire(5, Tracked(dropped.clone()));
        queue.retire(2, Tracked(dropped.clone()));
        queue.collect(1);
        assert_eq!(dropped.get(), 0);
        queue.collect(2);
        assert_eq!(dropped.get(), 1);
        queue.collect(u64::MAX);
        assert_eq!(queue.pending(), 1);
        queue.collect(5);
        assert_eq!(dropped.get(), 2);
    }

}
