//! CPU-side linear upload-layout helpers for documented desktop DXGI formats.
//! Actual texture creation, plane layouts and upload footprints use DirectXTex and
//! ID3D12Device::GetCopyableFootprints in the native SDK bridge. Morton ordering is
//! a spatial algorithm, not a proven mapping for D3D12 or console hardware swizzles.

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

/// CPU staging always uses a linear layout. GPU resources select their actual
/// opaque/tiled layout through the documented D3D12 resource creation APIs.
pub fn suggest_swizzle_mode(_desc: &XgTextureDesc) -> XgSwizzleMode { XgSwizzleMode::Linear }

/// Application-owned layout for 2D texture arrays. `depth_or_array_size` denotes
/// the array count here; volume textures and planar formats use DirectXTex instead.
#[derive(Debug, Clone)]
pub struct XgTextureComputer {
    desc: XgTextureDesc,
    layout: XgResourceLayout,
    subresource_offsets: Vec<u64>,
}

impl XgTextureComputer {
    pub fn create(desc: XgTextureDesc) -> Result<Self, XgError> {
        if desc.width == 0 || desc.height == 0 || desc.depth_or_array_size == 0 {
            return Err(XgError::InvalidDimensions);
        }
        if desc.swizzle_mode != XgSwizzleMode::Linear {
            return Err(XgError::UndocumentedHardwareTileMode(desc.swizzle_mode));
        }
        let (bpb, bw, bh) = desc.format.block_metrics();
        let max_mips = (32 - desc.width.max(desc.height).leading_zeros()) as u16;
        let mip_count = if desc.mip_levels == 0 { max_mips } else { desc.mip_levels };
        if mip_count > max_mips { return Err(XgError::InvalidMip(mip_count)); }
        let mut mips = Vec::with_capacity(mip_count as usize);
        for m in 0..mip_count {
            let width = (desc.width >> m).max(1);
            let height = (desc.height >> m).max(1);
            let blocks_x = width.div_ceil(bw);
            let blocks_y = height.div_ceil(bh);
            let row_pitch_bytes = align_up(u64::from(blocks_x) * u64::from(bpb), D3D12_TEXTURE_DATA_PITCH_ALIGNMENT)?;
            let slice_pitch_bytes = row_pitch_bytes.checked_mul(u64::from(blocks_y)).ok_or(XgError::OutOfBounds)?;
            mips.push(XgMipLayout { width, height, blocks_x, blocks_y, row_pitch_bytes,
                slice_pitch_bytes, offset_bytes: 0, size_bytes: slice_pitch_bytes });
        }
        // D3D12 subresource ordering: mip + arraySlice * mipCount (one format plane).
        let mut offsets = Vec::new();
        offsets.try_reserve_exact(usize::from(mip_count) * usize::from(desc.depth_or_array_size))
            .map_err(|_| XgError::OutOfBounds)?;
        let mut cursor = 0u64;
        for slice in 0..desc.depth_or_array_size {
            for mip in &mut mips {
                cursor = align_up(cursor, D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT)?;
                offsets.push(cursor);
                if slice == 0 { mip.offset_bytes = cursor; }
                cursor = cursor.checked_add(mip.size_bytes).ok_or(XgError::OutOfBounds)?;
            }
        }
        let total_bytes = align_up(cursor, D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT)?;
        if total_bytes > isize::MAX as u64 { return Err(XgError::OutOfBounds); }
        Ok(Self { desc, layout: XgResourceLayout {
            total_bytes, base_alignment_bytes: D3D12_TEXTURE_DATA_PLACEMENT_ALIGNMENT,
            swizzle_mode: XgSwizzleMode::Linear, mips,
        }, subresource_offsets: offsets })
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
        let index = usize::from(slice) * self.layout.mips.len() + usize::from(mip);
        let slice_base = self.subresource_offsets[index];
        Ok(slice_base + u64::from(block_y) * ml.row_pitch_bytes + u64::from(block_x) * u64::from(bpb))
    }

    /// Copy rows into the validated linear staging layout (legacy method name).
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
        let row_bytes = (ml.blocks_x as usize).checked_mul(bpb_usize).ok_or(XgError::OutOfBounds)?;
        if slice >= self.desc.depth_or_array_size || linear_row_pitch < row_bytes {
            return Err(XgError::OutOfBounds);
        }
        let required = (ml.blocks_y as usize - 1).checked_mul(linear_row_pitch)
            .and_then(|n| n.checked_add(row_bytes)).ok_or(XgError::OutOfBounds)?;
        if required > linear_src.len() || self.layout.total_bytes > tiled_dst.len() as u64 {
            return Err(XgError::OutOfBounds);
        }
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

    /// Copy rows from the validated linear staging layout (legacy method name).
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
        let row_bytes = (ml.blocks_x as usize).checked_mul(bpb_usize).ok_or(XgError::OutOfBounds)?;
        if slice >= self.desc.depth_or_array_size || linear_row_pitch < row_bytes {
            return Err(XgError::OutOfBounds);
        }
        let required = (ml.blocks_y as usize - 1).checked_mul(linear_row_pitch)
            .and_then(|n| n.checked_add(row_bytes)).ok_or(XgError::OutOfBounds)?;
        if required > linear_dst.len() || self.layout.total_bytes > tiled_src.len() as u64 {
            return Err(XgError::OutOfBounds);
        }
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

fn align_up(value: u64, alignment: u64) -> Result<u64, XgError> {
    value.checked_add(alignment - 1).map(|sum| sum & !(alignment - 1))
        .ok_or(XgError::OutOfBounds)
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

/// The private XG console ABI is unresolved. Desktop helpers above use only
/// project-owned Rust structures and are never installed as console exports.
pub mod abi {
    pub fn resolve_symbol(_name: &str) -> Option<usize> { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unverified_swizzles_and_short_rows_before_writing() {
        let mut desc = XgTextureDesc { width: 8, height: 8, depth_or_array_size: 2, mip_levels: 2,
            format: XgFormat::R8G8B8A8Unorm, swizzle_mode: XgSwizzleMode::Linear,
            is_render_target: false, is_depth_stencil: false };
        for mode in [XgSwizzleMode::StandardSwizzle4KB, XgSwizzleMode::StandardSwizzle64KB,
            XgSwizzleMode::Displayable64KB, XgSwizzleMode::DepthStencil64KB] {
            desc.swizzle_mode = mode;
            assert!(XgTextureComputer::create(desc).is_err());
        }
        desc.swizzle_mode = XgSwizzleMode::Linear;
        let computer = XgTextureComputer::create(desc).unwrap();
        assert!(computer.block_byte_offset(0, 0, 0, 1).unwrap() > computer.block_byte_offset(1, 0, 0, 0).unwrap());
        let source = vec![11u8; 8 * 8 * 4];
        let mut output = vec![99u8; computer.layout().total_bytes as usize];
        assert_eq!(computer.copy_linear_to_tiled(0, 1, &source, 31, &mut output), Err(XgError::OutOfBounds));
        assert!(output.iter().all(|&byte| byte == 99));
        computer.copy_linear_to_tiled(0, 1, &source, 32, &mut output).unwrap();
        let mut roundtrip = vec![0; source.len()];
        computer.copy_tiled_to_linear(0, 1, &output, &mut roundtrip, 32).unwrap();
        assert_eq!(roundtrip, source);
    }

    #[test]
    fn computes_bc7_linear_mip_chain_and_roundtrip() {
        let desc = XgTextureDesc {
            width: 64,
            height: 64,
            depth_or_array_size: 1,
            mip_levels: 4,
            format: XgFormat::Bc7Unorm,
            swizzle_mode: XgSwizzleMode::Linear,
            is_render_target: false,
            is_depth_stencil: false,
        };
        assert_eq!(
            suggest_swizzle_mode(&desc),
            XgSwizzleMode::Linear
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
