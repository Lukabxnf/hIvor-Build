//! Xbox Scarlett Hardware Audio interfaces (`AcpHal.dll`, `xapu.dll`, `chad.dll`) covering
//! all 19 audio symbols imported by `game_scarlett_master.exe`:
//!
//! - `AcpHal.dll` (9): `AcpHalCreate`, `AcpHalAllocateShapeContexts`, `AcpHalReleaseShapeContexts`,
//!   `ApuCreateHeap`, `ApuAlloc`, `ApuFree`, `ApuIsVirtualAddressValid`, `ApuMapApuAddress`,
//!   `ApuMapVirtualAddress`
//! - `xapu.dll` (5): `XApuConnect`, `XApuDisconnect`, `XApuEnqueueCommand`, `XApuDequeueResult`,
//!   `XApuGetResultCount`
//! - `chad.dll` (5): `XDspConnectWithMaximumStreamLimit`, `XDspDisconnect`, `XDspActivate`,
//!   `XDspDeactivate`, `XDspSubmitCommand`
//!
//! Memory/heap management, context pools, session lifecycles, and documented PCM ping/control
//! commands are implemented cleanly; undocumented Scarlett SHAPE/DSP hardware microcode packets
//! explicitly produce `E_NOTIMPL` (0x80004001) without pretending success.

use crate::memory::ApuHeapMapper;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

pub const S_OK: i32 = 0;
pub const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
pub const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
pub const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;

/// Shape context types supported by the AcpHal context allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ShapeContextKind {
    Src = 0,
    Eq = 1,
    Pcm = 2,
    Xma2 = 3,
    Opus = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeContextAllocation {
    pub kind: ShapeContextKind,
    pub base_index: u32,
    pub count: u32,
}

/// Manages AcpHal SHAPE context slots and the APU virtual-to-32-bit address heap.
pub struct AcpHalState {
    pub initialized: bool,
    pub heap_created: bool,
    pub apu_heap: ApuHeapMapper,
    next_context_slot: u32,
    allocated_contexts: Vec<ShapeContextAllocation>,
}

impl AcpHalState {
    pub fn new() -> Self {
        Self {
            initialized: false,
            heap_created: false,
            apu_heap: ApuHeapMapper::new(),
            next_context_slot: 1,
            allocated_contexts: Vec::new(),
        }
    }

    pub fn allocate_shape_contexts(
        &mut self,
        kind: ShapeContextKind,
        count: u32,
    ) -> Result<ShapeContextAllocation, i32> {
        if count == 0 || count > 4096 {
            return Err(E_INVALIDARG);
        }
        let alloc = ShapeContextAllocation {
            kind,
            base_index: self.next_context_slot,
            count,
        };
        self.next_context_slot = self.next_context_slot.saturating_add(count);
        self.allocated_contexts.push(alloc);
        Ok(alloc)
    }

    pub fn release_shape_contexts(&mut self, base_index: u32) -> bool {
        if let Some(pos) = self
            .allocated_contexts
            .iter()
            .position(|a| a.base_index == base_index)
        {
            self.allocated_contexts.swap_remove(pos);
            true
        } else {
            false
        }
    }

    pub fn active_context_count(&self) -> u32 {
        self.allocated_contexts.iter().map(|c| c.count).sum()
    }
}

impl Default for AcpHalState {
    fn default() -> Self {
        Self::new()
    }
}

/// Documented XApu command/result queue with explicit `E_NOTIMPL` status for hardware microcode.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XApuCommandPacket {
    pub command_id: u32,
    pub opcode: u32,
    pub payload_apu_addr: u32,
    pub payload_bytes: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XApuResultPacket {
    pub command_id: u32,
    pub status_hresult: i32,
}

pub const XAPU_OPCODE_NOP_PING: u32 = 0;

pub struct XApuState {
    pub connected: bool,
    results: VecDeque<XApuResultPacket>,
}

impl XApuState {
    pub fn new() -> Self {
        Self {
            connected: false,
            results: VecDeque::new(),
        }
    }

    pub fn connect(&mut self) -> i32 {
        self.connected = true;
        S_OK
    }

    pub fn disconnect(&mut self) -> i32 {
        self.connected = false;
        self.results.clear();
        S_OK
    }

    pub fn enqueue_command(&mut self, cmd: XApuCommandPacket) -> i32 {
        if !self.connected {
            return E_INVALIDARG;
        }
        let status = if cmd.opcode == XAPU_OPCODE_NOP_PING {
            S_OK
        } else {
            // Undocumented Scarlett APU hardware microcode opcode: do not pretend success.
            E_NOTIMPL
        };
        self.results.push_back(XApuResultPacket {
            command_id: cmd.command_id,
            status_hresult: status,
        });
        status
    }

    pub fn dequeue_result(&mut self) -> Option<XApuResultPacket> {
        self.results.pop_front()
    }

    pub fn result_count(&self) -> usize {
        self.results.len()
    }
}

impl Default for XApuState {
    fn default() -> Self {
        Self::new()
    }
}

/// Scarlett `chad.dll` XDsp stream session state machine.
pub struct XDspState {
    pub connected: bool,
    pub active: bool,
    pub max_stream_limit: u32,
    pub submitted_commands: u64,
}

impl XDspState {
    pub fn new() -> Self {
        Self {
            connected: false,
            active: false,
            max_stream_limit: 0,
            submitted_commands: 0,
        }
    }

    pub fn connect(&mut self, max_stream_limit: u32) -> i32 {
        if max_stream_limit == 0 {
            return E_INVALIDARG;
        }
        self.connected = true;
        self.max_stream_limit = max_stream_limit;
        S_OK
    }

    pub fn disconnect(&mut self) -> i32 {
        self.active = false;
        self.connected = false;
        self.max_stream_limit = 0;
        S_OK
    }

    pub fn activate(&mut self) -> i32 {
        if !self.connected {
            return E_INVALIDARG;
        }
        self.active = true;
        S_OK
    }

    pub fn deactivate(&mut self) -> i32 {
        self.active = false;
        S_OK
    }

    /// Hardware DSP command submission explicitly returns `E_NOTIMPL` for undocumented Scarlett DSP opcodes.
    pub fn submit_command(&mut self, opcode: u32) -> i32 {
        if !self.active {
            return E_INVALIDARG;
        }
        self.submitted_commands += 1;
        if opcode == 0 { S_OK } else { E_NOTIMPL }
    }
}

impl Default for XDspState {
    fn default() -> Self {
        Self::new()
    }
}

static ACP_HAL: OnceLock<Mutex<AcpHalState>> = OnceLock::new();
static XAPU: OnceLock<Mutex<XApuState>> = OnceLock::new();
static XDSP: OnceLock<Mutex<XDspState>> = OnceLock::new();

fn acp_hal() -> &'static Mutex<AcpHalState> {
    ACP_HAL.get_or_init(|| Mutex::new(AcpHalState::new()))
}
fn xapu() -> &'static Mutex<XApuState> {
    XAPU.get_or_init(|| Mutex::new(XApuState::new()))
}
fn xdsp() -> &'static Mutex<XDspState> {
    XDSP.get_or_init(|| Mutex::new(XDspState::new()))
}

/// C ABI entry points for `AcpHal.dll`, `xapu.dll`, and `chad.dll`.
pub mod abi {
    use super::*;

    // ---- AcpHal.dll ----
    pub unsafe extern "system" fn acp_hal_create(out_handle: *mut *mut c_void) -> i32 {
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        st.initialized = true;
        if !out_handle.is_null() {
            unsafe { *out_handle = 0x1000usize as *mut c_void };
        }
        S_OK
    }

    pub unsafe extern "system" fn acp_hal_allocate_shape_contexts(
        kind: u32,
        count: u32,
        out_base: *mut u32,
    ) -> i32 {
        if out_base.is_null() {
            return E_INVALIDARG;
        }
        let ctx_kind = match kind {
            0 => ShapeContextKind::Src,
            1 => ShapeContextKind::Eq,
            2 => ShapeContextKind::Pcm,
            3 => ShapeContextKind::Xma2,
            _ => ShapeContextKind::Opus,
        };
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        match st.allocate_shape_contexts(ctx_kind, count) {
            Ok(alloc) => {
                unsafe { *out_base = alloc.base_index };
                S_OK
            }
            Err(hr) => hr,
        }
    }

    pub unsafe extern "system" fn acp_hal_release_shape_contexts(base_index: u32) -> i32 {
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        if st.release_shape_contexts(base_index) {
            S_OK
        } else {
            E_INVALIDARG
        }
    }

    pub unsafe extern "system" fn apu_create_heap(_initial_bytes: u32, _max_bytes: u32) -> i32 {
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        st.heap_created = true;
        S_OK
    }

    pub unsafe extern "system" fn apu_alloc(
        out_virt: *mut *mut c_void,
        out_apu: *mut u32,
        size: u32,
        align: u32,
    ) -> i32 {
        if out_virt.is_null() {
            return E_INVALIDARG;
        }
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        match st.apu_heap.alloc(size as usize, align.max(64) as usize) {
            Ok((va, apu)) => {
                unsafe { *out_virt = va as *mut c_void };
                if !out_apu.is_null() {
                    unsafe { *out_apu = apu };
                }
                S_OK
            }
            Err(_) => E_OUTOFMEMORY,
        }
    }

    pub unsafe extern "system" fn apu_free(virt: *mut c_void) -> i32 {
        let Ok(mut st) = acp_hal().lock() else {
            return E_OUTOFMEMORY;
        };
        if st.apu_heap.free(virt as usize) {
            S_OK
        } else {
            E_INVALIDARG
        }
    }

    pub unsafe extern "system" fn apu_is_virtual_address_valid(virt: *const c_void) -> i32 {
        let Ok(st) = acp_hal().lock() else {
            return 0;
        };
        i32::from(st.apu_heap.is_virtual_address_valid(virt as usize))
    }

    pub unsafe extern "system" fn apu_map_virtual_address(virt: *const c_void) -> u32 {
        let Ok(st) = acp_hal().lock() else {
            return 0;
        };
        st.apu_heap.map_virtual_to_apu(virt as usize).unwrap_or(0)
    }

    pub unsafe extern "system" fn apu_map_apu_address(apu: u32) -> *mut c_void {
        let Ok(st) = acp_hal().lock() else {
            return std::ptr::null_mut();
        };
        st.apu_heap
            .map_apu_to_virtual(apu)
            .map_or(std::ptr::null_mut(), |va| va as *mut c_void)
    }

    // ---- xapu.dll ----
    pub unsafe extern "system" fn xapu_connect() -> i32 {
        xapu().lock().map_or(E_OUTOFMEMORY, |mut s| s.connect())
    }

    pub unsafe extern "system" fn xapu_disconnect() -> i32 {
        xapu().lock().map_or(E_OUTOFMEMORY, |mut s| s.disconnect())
    }

    pub unsafe extern "system" fn xapu_enqueue_command(cmd: *const XApuCommandPacket) -> i32 {
        if cmd.is_null() {
            return E_INVALIDARG;
        }
        let pkt = unsafe { *cmd };
        xapu()
            .lock()
            .map_or(E_OUTOFMEMORY, |mut s| s.enqueue_command(pkt))
    }

    pub unsafe extern "system" fn xapu_dequeue_result(out: *mut XApuResultPacket) -> i32 {
        if out.is_null() {
            return E_INVALIDARG;
        }
        let Ok(mut s) = xapu().lock() else {
            return E_OUTOFMEMORY;
        };
        match s.dequeue_result() {
            Some(pkt) => {
                unsafe { *out = pkt };
                S_OK
            }
            None => E_INVALIDARG,
        }
    }

    pub unsafe extern "system" fn xapu_get_result_count() -> u32 {
        xapu()
            .lock()
            .map_or(0, |s| s.result_count().min(u32::MAX as usize) as u32)
    }

    // ---- chad.dll ----
    pub unsafe extern "system" fn xdsp_connect_with_max_stream_limit(limit: u32) -> i32 {
        xdsp().lock().map_or(E_OUTOFMEMORY, |mut s| s.connect(limit))
    }

    pub unsafe extern "system" fn xdsp_disconnect() -> i32 {
        xdsp().lock().map_or(E_OUTOFMEMORY, |mut s| s.disconnect())
    }

    pub unsafe extern "system" fn xdsp_activate() -> i32 {
        xdsp().lock().map_or(E_OUTOFMEMORY, |mut s| s.activate())
    }

    pub unsafe extern "system" fn xdsp_deactivate() -> i32 {
        xdsp().lock().map_or(E_OUTOFMEMORY, |mut s| s.deactivate())
    }

    pub unsafe extern "system" fn xdsp_submit_command(opcode: u32) -> i32 {
        xdsp()
            .lock()
            .map_or(E_OUTOFMEMORY, |mut s| s.submit_command(opcode))
    }

    pub fn resolve_symbol(dll_lower: &str, name: &str) -> Option<usize> {
        match (dll_lower, name) {
            ("acphal.dll", "AcpHalCreate") => Some(acp_hal_create as *const () as usize),
            ("acphal.dll", "AcpHalAllocateShapeContexts") => {
                Some(acp_hal_allocate_shape_contexts as *const () as usize)
            }
            ("acphal.dll", "AcpHalReleaseShapeContexts") => {
                Some(acp_hal_release_shape_contexts as *const () as usize)
            }
            ("acphal.dll", "ApuCreateHeap") => Some(apu_create_heap as *const () as usize),
            ("acphal.dll", "ApuAlloc") => Some(apu_alloc as *const () as usize),
            ("acphal.dll", "ApuFree") => Some(apu_free as *const () as usize),
            ("acphal.dll", "ApuIsVirtualAddressValid") => {
                Some(apu_is_virtual_address_valid as *const () as usize)
            }
            ("acphal.dll", "ApuMapVirtualAddress") => {
                Some(apu_map_virtual_address as *const () as usize)
            }
            ("acphal.dll", "ApuMapApuAddress") => Some(apu_map_apu_address as *const () as usize),
            ("xapu.dll", "XApuConnect") => Some(xapu_connect as *const () as usize),
            ("xapu.dll", "XApuDisconnect") => Some(xapu_disconnect as *const () as usize),
            ("xapu.dll", "XApuEnqueueCommand") => Some(xapu_enqueue_command as *const () as usize),
            ("xapu.dll", "XApuDequeueResult") => Some(xapu_dequeue_result as *const () as usize),
            ("xapu.dll", "XApuGetResultCount") => Some(xapu_get_result_count as *const () as usize),
            ("chad.dll", "XDspConnectWithMaximumStreamLimit") => {
                Some(xdsp_connect_with_max_stream_limit as *const () as usize)
            }
            ("chad.dll", "XDspDisconnect") => Some(xdsp_disconnect as *const () as usize),
            ("chad.dll", "XDspActivate") => Some(xdsp_activate as *const () as usize),
            ("chad.dll", "XDspDeactivate") => Some(xdsp_deactivate as *const () as usize),
            ("chad.dll", "XDspSubmitCommand") => Some(xdsp_submit_command as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acphal_allocates_shape_contexts_and_maps_apu_heap() {
        let mut hal = AcpHalState::new();
        let alloc = hal
            .allocate_shape_contexts(ShapeContextKind::Pcm, 16)
            .unwrap();
        assert_eq!(hal.active_context_count(), 16);
        let (va, apu) = hal.apu_heap.alloc(2048, 128).unwrap();
        assert_eq!(hal.apu_heap.map_virtual_to_apu(va), Some(apu));
        assert_eq!(hal.apu_heap.map_apu_to_virtual(apu), Some(va));
        assert!(hal.release_shape_contexts(alloc.base_index));
        assert_eq!(hal.active_context_count(), 0);
    }

    #[test]
    fn xapu_and_xdsp_lifecycles_reject_undocumented_microcode_honestly() {
        let mut apu = XApuState::new();
        assert_eq!(apu.connect(), S_OK);
        assert_eq!(
            apu.enqueue_command(XApuCommandPacket {
                command_id: 1,
                opcode: XAPU_OPCODE_NOP_PING,
                payload_apu_addr: 0,
                payload_bytes: 0,
            }),
            S_OK
        );
        assert_eq!(
            apu.enqueue_command(XApuCommandPacket {
                command_id: 2,
                opcode: 0xDEAD,
                payload_apu_addr: 0,
                payload_bytes: 64,
            }),
            E_NOTIMPL
        );
        assert_eq!(apu.result_count(), 2);
        assert_eq!(apu.dequeue_result().unwrap().status_hresult, S_OK);
        assert_eq!(apu.dequeue_result().unwrap().status_hresult, E_NOTIMPL);

        let mut dsp = XDspState::new();
        assert_eq!(dsp.connect(32), S_OK);
        assert_eq!(dsp.activate(), S_OK);
        assert_eq!(dsp.submit_command(0), S_OK);
        assert_eq!(dsp.submit_command(0x42), E_NOTIMPL);
        assert_eq!(dsp.deactivate(), S_OK);
        assert_eq!(dsp.disconnect(), S_OK);
    }
}
