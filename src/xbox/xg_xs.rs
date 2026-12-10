//! Xbox Graphics (`xg_xs.dll`) Texture Address Computer interface:
//! - `XGSuggestSwizzleMode`
//! - `XGCreateTextureComputer`
//!
//! Implements deterministic mip-chain layout computation (D3D12 256-byte row-pitch alignment,
//! BC1..BC7 4x4 block math), 64KB standard swizzle (`D3D12_TEXTURE_LAYOUT_64KB_STANDARD_SWIZZLE`)
//! Morton tile addressing, and CPU swizzle/deswizzle conversion for desktop D3D12 upload.
//! Proprietary console-only micro-swizzle hardware layouts are explicitly rejected rather than
//! silently producing corrupted textures.

use std::fmt;

pub const D3D12_TEXTURE_DATA_PITCH_ALIGNMENT: u64 = 256;
pub const D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT: u64 = 512;
pub const TILE_SIZE_64K: u64 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum XgSwizzleMode {
    Linear = 0,
    StandardSwizzle4KB = 1,
    StandardSwizzle64KB = 2,
    Displayable64KB = 3,
    DepthStencil64KB = 4,
    UndocumentedConsolePrivate = 0xFFFF,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum XgFormat {
    R8Unorm = 61,
    R8G8Unorm = 49,
    R8G8B8A8Unorm = 28,
    R8G8B8A8UnormSrgb = 29,
    R16G16B16A16Float = 10,
    R32Float = 41,
    D32Float = 40,
    Bc1Unorm = 71,
    Bc3Unorm = 77,
    Bc4Unorm = 80,
    Bc5Unorm = 83,
    Bc6hUf16 = 95,
    Bc7Unorm = 98,
}

impl XgFormat {
    /// Returns `(bytes_per_block, block_width_texels, block_height_texels)`.
    pub fn block_metrics(self) -> (u32, u32, u32) {
        match self {
            Self::R8Unorm => (1, 1, 1),
            Self::R8G8Unorm => (2, 1, 1),
            Self::R8G8B8A8Unorm | Self::R8G8B8A8UnormSrgb | Self::R32Float | Self::D32Float => {
                (4, 1, 1)
            }
            Self::R16G16B16A16Float => (8, 1, 1),
            Self::Bc1Unorm | Self::Bc4Unorm => (8, 4, 4),
            Self::Bc3Unorm | Self::Bc5Unorm | Self::Bc6hUf16 | Self::Bc7Unorm => (16, 4, 4),
        }
    }

    pub fn is_depth(self) -> bool {
        matches!(self, Self::D32Float)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct XgTextureDesc {
    pub width: u32,
    pub height: u32,
    pub depth_or_array_size: u16,
    pub mip_levels: u16,
    pub format: XgFormat,
    pub swizzle_mode: XgSwizzleMode,
    pub is_render_target: bool,
    pub is_depth_stencil: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XgMipLayout {
    pub width: u32,
    pub height: u32,
    pub blocks_x: u32,
    pub blocks_y: u32,
    pub row_pitch_bytes: u64,
    pub slice_pitch_bytes: u64,
    pub offset_bytes: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XgResourceLayout {
    pub total_bytes: u64,
    pub base_alignment_bytes: u64,
    pub swizzle_mode: XgSwizzleMode,
    pub mips: Vec<XgMipLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XgError {
    InvalidDimensions,
    InvalidMip(u16),
    OutOfBounds,
    UndocumentedHardwareTileMode(XgSwizzleMode),
}

impl fmt::Display for XgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions => write!(f, "texture width/height/depth must be non-zero"),
            Self::InvalidMip(m) => write!(f, "mip level {m} out of range"),
            Self::OutOfBounds => write!(f, "texel coordinates or buffer size out of bounds"),
            Self::UndocumentedHardwareTileMode(m) => {
                write!(f, "undocumented console-private hardware swizzle mode {m:?}")
            }
        }
    }
}

impl std::error::Error for XgError {}

/// Documented desktop-compatible equivalent of `XGSuggestSwizzleMode`.
pub fn suggest_swizzle_mode(desc: &XgTextureDesc) -> XgSwizzleMode {
    if desc.is_depth_stencil || desc.format.is_depth() {
        return XgSwizzleMode::DepthStencil64KB;
    }
    if desc.is_render_target {
        return XgSwizzleMode::Displayable64KB;
    }
    let (bpb, bw, bh) = desc.format.block_metrics();
    let approx_bytes =
        ((desc.width.div_ceil(bw)) as u64) * ((desc.height.div_ceil(bh)) as u64) * (bpb as u64);
    if approx_bytes <= 4096 {
        XgSwizzleMode::StandardSwizzle4KB
    } else {
        XgSwizzleMode::StandardSwizzle64KB
    }
}

/// Independent implementation of `XGTextureAddressComputer` supporting Linear and
/// documented D3D12 64KB/4KB standard Morton swizzle tile addressing.
#[derive(Debug, Clone)]
pub struct XgTextureComputer {
    desc: XgTextureDesc,
    layout: XgResourceLayout,
    tile_blocks_x: u32,
    tile_blocks_y: u32,
}

impl XgTextureComputer {
    pub fn create(desc: XgTextureDesc) -> Result<Self, XgError> {
        if desc.width == 0 || desc.height == 0 || desc.depth_or_array_size == 0 {
            return Err(XgError::InvalidDimensions);
        }
        if matches!(desc.swizzle_mode, XgSwizzleMode::UndocumentedConsolePrivate) {
            return Err(XgError::UndocumentedHardwareTileMode(desc.swizzle_mode));
        }

        let (bpb, bw, bh) = desc.format.block_metrics();
        let max_mips = (32 - desc.width.max(desc.height).leading_zeros()) as u16;
        let mip_count = if desc.mip_levels == 0 {
            max_mips.max(1)
        } else {
            desc.mip_levels.min(max_mips.max(1))
        };

        // Standard D3D12 64KB tile dimensions in blocks (power-of-two Morton macro-tiles).
        let (tile_blocks_x, tile_blocks_y, base_align) = match desc.swizzle_mode {
            XgSwizzleMode::Linear => (1, 1, D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT),
            XgSwizzleMode::StandardSwizzle4KB => {
                let total_blocks = 4096 / bpb.max(1);
                let tx = 1u32 << ((31 - total_blocks.leading_zeros()).div_ceil(2));
                let ty = (total_blocks / tx).max(1);
                (tx, ty, 4096)
            }
            XgSwizzleMode::StandardSwizzle64KB
            | XgSwizzleMode::Displayable64KB
            | XgSwizzleMode::DepthStencil64KB => {
                let total_blocks = 65536 / bpb.max(1);
                let tx = 1u32 << ((31 - total_blocks.leading_zeros()).div_ceil(2));
                let ty = (total_blocks / tx).max(1);
                (tx, ty, TILE_SIZE_64K)
            }
            XgSwizzleMode::UndocumentedConsolePrivate => unreachable!(),
        };

        let mut mips = Vec::with_capacity(mip_count as usize);
        let mut cursor = 0u64;
        for m in 0..mip_count {
            let mw = (desc.width >> m).max(1);
            let mh = (desc.height >> m).max(1);
            let bx = mw.div_ceil(bw);
            let by = mh.div_ceil(bh);

            let (row_pitch, slice_pitch) = if desc.swizzle_mode == XgSwizzleMode::Linear {
                let raw_row = (bx as u64) * (bpb as u64);
                let aligned_row = align_up(raw_row, D3D12_TEXTURE_DATA_PITCH_ALIGNMENT);
                let slice = aligned_row * (by as u64);
                (aligned_row, slice)
            } else {
                let tiles_x = bx.div_ceil(tile_blocks_x) as u64;
                let tiles_y = by.div_ceil(tile_blocks_y) as u64;
                let tile_bytes = (tile_blocks_x as u64) * (tile_blocks_y as u64) * (bpb as u64);
                let row_pitch = tiles_x * (tile_blocks_x as u64) * (bpb as u64);
                let slice = tiles_x * tiles_y * tile_bytes;
                (row_pitch, slice)
            };

            let mip_size = slice_pitch * (desc.depth_or_array_size as u64);
            cursor = align_up(cursor, D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT);
            mips.push(XgMipLayout {
                width: mw,
                height: mh,
                blocks_x: bx,
                blocks_y: by,
                row_pitch_bytes: row_pitch,
                slice_pitch_bytes: slice_pitch,
                offset_bytes: cursor,
                size_bytes: mip_size,
            });
            cursor = cursor.saturating_add(mip_size);
        }

        let total_bytes = align_up(cursor, base_align);
        Ok(Self {
            desc,
            layout: XgResourceLayout {
                total_bytes,
                base_alignment_bytes: base_align,
                swizzle_mode: desc.swizzle_mode,
                mips,
            },
            tile_blocks_x,
            tile_blocks_y,
        })
    }

    pub fn layout(&self) -> &XgResourceLayout {
        &self.layout
    }

    /// Compute exact byte offset of block `(block_x, block_y, slice)` in `mip`.
    pub fn block_byte_offset(
        &self,
        mip: u16,
        block_x: u32,
        block_y: u32,
        slice: u16,
    ) -> Result<u64, XgError> {
        let ml = self
            .layout
            .mips
            .get(mip as usize)
            .ok_or(XgError::InvalidMip(mip))?;
        if block_x >= ml.blocks_x
            || block_y >= ml.blocks_y
            || slice >= self.desc.depth_or_array_size
        {
            return Err(XgError::OutOfBounds);
        }

        let (bpb, _, _) = self.desc.format.block_metrics();
        let slice_base = ml.offset_bytes + (slice as u64) * ml.slice_pitch_bytes;

        if self.desc.swizzle_mode == XgSwizzleMode::Linear {
            return Ok(slice_base + (block_y as u64) * ml.row_pitch_bytes + (block_x as u64) * (bpb as u64));
        }

        let tile_x = block_x / self.tile_blocks_x;
        let tile_y = block_y / self.tile_blocks_y;
        let in_tile_x = block_x % self.tile_blocks_x;
        let in_tile_y = block_y % self.tile_blocks_y;

        let tiles_per_row = ml.blocks_x.div_ceil(self.tile_blocks_x) as u64;
        let tile_index = (tile_y as u64) * tiles_per_row + (tile_x as u64);
        let tile_bytes = (self.tile_blocks_x as u64) * (self.tile_blocks_y as u64) * (bpb as u64);
        let intra_tile_index = morton_2d(in_tile_x, in_tile_y) as u64;
        Ok(slice_base + tile_index * tile_bytes + intra_tile_index * (bpb as u64))
    }

    /// Swizzle linear tightly-packed subresource bytes into this computer's tiled layout.
    pub fn copy_linear_to_tiled(
        &self,
        mip: u16,
        slice: u16,
        linear_src: &[u8],
        linear_row_pitch: usize,
        tiled_dst: &mut [u8],
    ) -> Result<(), XgError> {
        let ml = self
            .layout
            .mips
            .get(mip as usize)
            .ok_or(XgError::InvalidMip(mip))?;
        let (bpb, _, _) = self.desc.format.block_metrics();
        let bpb_usize = bpb as usize;
        for by in 0..ml.blocks_y {
            for bx in 0..ml.blocks_x {
                let src_off = (by as usize) * linear_row_pitch + (bx as usize) * bpb_usize;
                let dst_off = self.block_byte_offset(mip, bx, by, slice)? as usize;
                if src_off + bpb_usize > linear_src.len() || dst_off + bpb_usize > tiled_dst.len() {
                    return Err(XgError::OutOfBounds);
                }
                tiled_dst[dst_off..dst_off + bpb_usize]
                    .copy_from_slice(&linear_src[src_off..src_off + bpb_usize]);
            }
        }
        Ok(())
    }

    /// Detile (deswizzle) tiled subresource bytes back into linear D3D12 desktop upload layout.
    pub fn copy_tiled_to_linear(
        &self,
        mip: u16,
        slice: u16,
        tiled_src: &[u8],
        linear_dst: &mut [u8],
        linear_row_pitch: usize,
    ) -> Result<(), XgError> {
        let ml = self
            .layout
            .mips
            .get(mip as usize)
            .ok_or(XgError::InvalidMip(mip))?;
        let (bpb, _, _) = self.desc.format.block_metrics();
        let bpb_usize = bpb as usize;
        for by in 0..ml.blocks_y {
            for bx in 0..ml.blocks_x {
                let src_off = self.block_byte_offset(mip, bx, by, slice)? as usize;
                let dst_off = (by as usize) * linear_row_pitch + (bx as usize) * bpb_usize;
                if src_off + bpb_usize > tiled_src.len() || dst_off + bpb_usize > linear_dst.len() {
                    return Err(XgError::OutOfBounds);
                }
                linear_dst[dst_off..dst_off + bpb_usize]
                    .copy_from_slice(&tiled_src[src_off..src_off + bpb_usize]);
            }
        }
        Ok(())
    }
}

fn align_up(value: u64, alignment: u64) -> u64 {
    if alignment <= 1 {
        value
    } else {
        (value.saturating_add(alignment - 1)) & !(alignment - 1)
    }
}

/// Interleave lower 16 bits of `x` and `y` into a 32-bit 2D Morton Z-order index.
pub fn morton_2d(x: u32, y: u32) -> u32 {
    part1_by1(x) | (part1_by1(y) << 1)
}

fn part1_by1(mut n: u32) -> u32 {
    n &= 0x0000_FFFF;
    n = (n ^ (n << 8)) & 0x00FF_00FF;
    n = (n ^ (n << 4)) & 0x0F0F_0F0F;
    n = (n ^ (n << 2)) & 0x3333_3333;
    n = (n ^ (n << 1)) & 0x5555_5555;
    n
}

/// C ABI entry points for `xg_xs.dll`.
pub mod abi {
    use super::*;

    pub unsafe extern "system" fn xg_suggest_swizzle_mode(
        width: u32,
        height: u32,
        depth: u16,
        format: u32,
    ) -> u32 {
        let fmt = match format {
            40 => XgFormat::D32Float,
            71 => XgFormat::Bc1Unorm,
            77 => XgFormat::Bc3Unorm,
            98 => XgFormat::Bc7Unorm,
            _ => XgFormat::R8G8B8A8Unorm,
        };
        let desc = XgTextureDesc {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_size: depth.max(1),
            mip_levels: 1,
            format: fmt,
            swizzle_mode: XgSwizzleMode::StandardSwizzle64KB,
            is_render_target: false,
            is_depth_stencil: fmt.is_depth(),
        };
        suggest_swizzle_mode(&desc) as u32
    }

    pub unsafe extern "system" fn xg_create_texture_computer(
        _desc: *const std::ffi::c_void,
        _out_computer: *mut *mut std::ffi::c_void,
    ) -> i32 {
        // Console COM vtable ABI for XGTextureAddressComputer requires Scarlett-specific struct
        // verification; return E_NOTIMPL on direct raw Xbox binary calls rather than risking ABI corruption.
        eprintln!(
            "[gta-vi-native][xg_xs] Direct raw XGCreateTextureComputer COM ABI call returned E_NOTIMPL; use XgTextureComputer Rust API."
        );
        0x8000_4001u32 as i32
    }

    pub fn resolve_symbol(name: &str) -> Option<usize> {
        match name {
            "XGSuggestSwizzleMode" => Some(xg_suggest_swizzle_mode as *const () as usize),
            "XGCreateTextureComputer" => Some(xg_create_texture_computer as *const () as usize),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bc7_mip_chain_and_swizzle_deswizzle_roundtrip() {
        let desc = XgTextureDesc {
            width: 64,
            height: 64,
            depth_or_array_size: 1,
            mip_levels: 4,
            format: XgFormat::Bc7Unorm,
            swizzle_mode: XgSwizzleMode::StandardSwizzle64KB,
            is_render_target: false,
            is_depth_stencil: false,
        };
        assert_eq!(
            suggest_swizzle_mode(&desc),
            XgSwizzleMode::StandardSwizzle4KB
        );
        let comp = XgTextureComputer::create(desc).unwrap();
        assert_eq!(comp.layout().mips.len(), 4);
        assert_eq!(comp.layout().mips[0].blocks_x, 16);
        assert_eq!(comp.layout().mips[0].blocks_y, 16);

        let row_pitch = 16 * 16; // 16 BC7 blocks * 16 bytes
        let linear_src: Vec<u8> = (0..(row_pitch * 16)).map(|i| (i * 31 % 251) as u8).collect();
        let mut tiled = vec![0u8; comp.layout().total_bytes as usize];
        let mut roundtrip = vec![0u8; linear_src.len()];

        comp.copy_linear_to_tiled(0, 0, &linear_src, row_pitch, &mut tiled)
            .unwrap();
        comp.copy_tiled_to_linear(0, 0, &tiled, &mut roundtrip, row_pitch)
            .unwrap();
        assert_eq!(linear_src, roundtrip);
    }

    #[test]
    fn rejects_undocumented_console_private_tile_mode() {
        let desc = XgTextureDesc {
            width: 128,
            height: 128,
            depth_or_array_size: 1,
            mip_levels: 1,
            format: XgFormat::R8G8B8A8Unorm,
            swizzle_mode: XgSwizzleMode::UndocumentedConsolePrivate,
            is_render_target: false,
            is_depth_stencil: false,
        };
        assert!(matches!(
            XgTextureComputer::create(desc),
            Err(XgError::UndocumentedHardwareTileMode(_))
        ));
    }
}
