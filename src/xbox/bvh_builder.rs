//! Desktop DXR helpers and independent CPU spatial-ordering utilities.
//! These do not implement the private XboxBvhBuilder C++ ABI or decode a console
//! acceleration-structure stream. GPU allocation sizes come from the device query.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BvhType {
    TopLevel,
    BottomLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BvhCopyMode {
    Clone = 0,
    Compact = 1,
    VisualizationDecodeForTools = 2,
    Serialize = 3,
    Deserialize = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BvhPrebuildRequest {
    pub kind: BvhType,
    pub primitive_or_instance_count: u32,
    pub allow_update: bool,
    pub allow_compaction: bool,
    pub prefer_fast_trace: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BvhPrebuildInfo {
    pub result_data_max_size_bytes: u64,
    pub scratch_data_size_bytes: u64,
    pub update_scratch_data_size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BvhBatchedBuildDesc {
    pub kind: BvhType,
    pub dest_acceleration_structure_va: u64,
    pub scratch_acceleration_structure_va: u64,
    pub source_acceleration_structure_va: u64,
    pub primitive_or_instance_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Aabb {
    pub min: [f32; 3],
    pub max: [f32; 3],
}

impl Aabb {
    pub fn empty() -> Self {
        Self {
            min: [f32::INFINITY; 3],
            max: [f32::NEG_INFINITY; 3],
        }
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            min: [
                self.min[0].min(other.min[0]),
                self.min[1].min(other.min[1]),
                self.min[2].min(other.min[2]),
            ],
            max: [
                self.max[0].max(other.max[0]),
                self.max[1].max(other.max[1]),
                self.max[2].max(other.max[2]),
            ],
        }
    }

    pub fn centroid(&self) -> [f32; 3] {
        [
            0.5 * (self.min[0] + self.max[0]),
            0.5 * (self.min[1] + self.max[1]),
            0.5 * (self.min[2] + self.max[2]),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BvhError {
    EmptyBatch,
    InvalidGpuAddress,
    DxrNotSupported,
    MissingGeometry,
    ProprietaryScarlettBvh4Blob(&'static str),
}

impl fmt::Display for BvhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBatch => write!(f, "batched BVH build descriptor slice is empty"),
            Self::InvalidGpuAddress => write!(f, "acceleration structure GPU virtual address must be 256-byte aligned and non-zero"),
            Self::DxrNotSupported => write!(f, "adapter did not return a usable DXR prebuild size"),
            Self::MissingGeometry => write!(f, "BLAS prebuild requires actual geometry descriptors"),
            Self::ProprietaryScarlettBvh4Blob(msg) => {
                write!(f, "proprietary Scarlett offline BVH4 binary format not supported: {msg}")
            }
        }
    }
}

impl std::error::Error for BvhError {}

/// Encode normalized `[0.0, 1.0]` 3D coordinates into a 30-bit Morton code (10 bits/axis).
pub fn encode_morton_3d_u32(x: f32, y: f32, z: f32) -> u32 {
    let qx = (x.clamp(0.0, 1.0) * 1023.0).round() as u32;
    let qy = (y.clamp(0.0, 1.0) * 1023.0).round() as u32;
    let qz = (z.clamp(0.0, 1.0) * 1023.0).round() as u32;
    expand_bits_10(qx) | (expand_bits_10(qy) << 1) | (expand_bits_10(qz) << 2)
}

/// Encode normalized `[0.0, 1.0]` 3D coordinates into a 63-bit Morton code (21 bits/axis, 64-bit mode).
pub fn encode_morton_3d_u64(x: f32, y: f32, z: f32) -> u64 {
    const MAX_21: f64 = ((1u64 << 21) - 1) as f64;
    let qx = (f64::from(x.clamp(0.0, 1.0)) * MAX_21).round() as u64;
    let qy = (f64::from(y.clamp(0.0, 1.0)) * MAX_21).round() as u64;
    let qz = (f64::from(z.clamp(0.0, 1.0)) * MAX_21).round() as u64;
    expand_bits_21(qx) | (expand_bits_21(qy) << 1) | (expand_bits_21(qz) << 2)
}

fn expand_bits_10(mut v: u32) -> u32 {
    v &= 0x3FF;
    v = (v | (v << 16)) & 0x0300_00FF;
    v = (v | (v << 8)) & 0x0300_F00F;
    v = (v | (v << 4)) & 0x030C_30C3;
    v = (v | (v << 2)) & 0x0924_9249;
    v
}

fn expand_bits_21(v: u64) -> u64 {
    let mut x = v & 0x1F_FFFF;
    x = (x | (x << 32)) & 0x001F_0000_0000_FFFF;
    x = (x | (x << 16)) & 0x001F_0000_FF00_00FF;
    x = (x | (x << 8)) & 0x100F_00F0_0F00_F00F;
    x = (x | (x << 4)) & 0x10C3_0C30_C30C_30C3;
    x = (x | (x << 2)) & 0x1249_2492_4924_9249;
    x
}

/// Project-owned helper; its Rust layout is not the XboxBvhBuilder C++ object layout.
#[derive(Debug, Clone)]
pub struct XboxBvhBuilder {
    use_64bit_morton_codes: bool,
    validated_descriptors: u64,
    total_copies: u64,
}

impl XboxBvhBuilder {
    pub fn new(use_64bit_morton_codes: bool) -> Self {
        Self {
            use_64bit_morton_codes,
            validated_descriptors: 0,
            total_copies: 0,
        }
    }

    pub fn set_64bit_morton_codes(&mut self, enabled: bool) {
        self.use_64bit_morton_codes = enabled;
    }

    pub fn uses_64bit_morton_codes(&self) -> bool {
        self.use_64bit_morton_codes
    }

    /// Validate addresses only; no command list submission occurs in this function.
    pub fn validate_batch(&mut self, batch: &[BvhBatchedBuildDesc]) -> Result<usize, BvhError> {
        if batch.is_empty() {
            return Err(BvhError::EmptyBatch);
        }
        for desc in batch {
            if desc.dest_acceleration_structure_va == 0
                || desc.dest_acceleration_structure_va % 256 != 0
                || desc.scratch_acceleration_structure_va == 0
                || desc.scratch_acceleration_structure_va % 256 != 0
                || desc.source_acceleration_structure_va % 256 != 0
                || desc.dest_acceleration_structure_va == desc.scratch_acceleration_structure_va
            {
                return Err(BvhError::InvalidGpuAddress);
            }
        }
        self.validated_descriptors += batch.len() as u64;
        Ok(batch.len())
    }

    /// Sort primitive AABBs by 30-bit or 64-bit Morton code for deterministic BVH construction.
    pub fn sort_primitives_by_morton(&self, bounds: &[Aabb]) -> Vec<usize> {
        if bounds.is_empty() {
            return Vec::new();
        }
        let mut scene = Aabb::empty();
        for b in bounds {
            scene = scene.union(*b);
        }
        let extent = [
            (scene.max[0] - scene.min[0]).max(1e-6),
            (scene.max[1] - scene.min[1]).max(1e-6),
            (scene.max[2] - scene.min[2]).max(1e-6),
        ];

        let mut indexed: Vec<(u64, usize)> = bounds
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let c = b.centroid();
                let nx = (c[0] - scene.min[0]) / extent[0];
                let ny = (c[1] - scene.min[1]) / extent[1];
                let nz = (c[2] - scene.min[2]) / extent[2];
                let key = if self.use_64bit_morton_codes {
                    encode_morton_3d_u64(nx, ny, nz)
                } else {
                    u64::from(encode_morton_3d_u32(nx, ny, nz))
                };
                (key, i)
            })
            .collect();
        indexed.sort_unstable_by_key(|&(key, index)| (key, index));
        indexed.into_iter().map(|(_, i)| i).collect()
    }

    /// Explicit honest boundary for Scarlett offline-baked BVH4 rehydration streams (`core_bvh4.rpf`).
    pub fn rehydrate_scarlett_stream(
        &self,
        stream_header_magic: &[u8; 4],
    ) -> Result<(), BvhError> {
        let _ = stream_header_magic;
        // A four-byte marker cannot validate the driver's GUID, serialized header,
        // structure size or compatibility. No rehydration occurred here.
        Err(BvhError::ProprietaryScarlettBvh4Blob(
            "requires authorized geometry or a complete driver-compatible DXR serialized structure",
        ))
    }

    /// Real Windows x64 DXR 1.1 `ID3D12Device5::GetRaytracingAccelerationStructurePrebuildInfo` query.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn query_dxr_prebuild(
        &self,
        device5: &windows::Win32::Graphics::Direct3D12::ID3D12Device5,
        req: &BvhPrebuildRequest,
    ) -> Result<BvhPrebuildInfo, BvhError> {
        if req.kind == BvhType::BottomLevel { return Err(BvhError::MissingGeometry); }
        if req.primitive_or_instance_count == 0 { return Err(BvhError::EmptyBatch); }
        use windows::Win32::Graphics::Direct3D12::{
            D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS, D3D12_ELEMENTS_LAYOUT_ARRAY,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_ALLOW_COMPACTION,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_ALLOW_UPDATE,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_NONE,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_PREFER_FAST_TRACE,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL,
            D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL,
        };

        let mut flags = D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_NONE;
        if req.allow_update {
            flags |= D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_ALLOW_UPDATE;
        }
        if req.allow_compaction {
            flags |= D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_ALLOW_COMPACTION;
        }
        if req.prefer_fast_trace {
            flags |= D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAG_PREFER_FAST_TRACE;
        }

        let inputs = D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS {
            Type: match req.kind {
                BvhType::TopLevel => D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL,
                BvhType::BottomLevel => D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL,
            },
            Flags: flags,
            NumDescs: req.primitive_or_instance_count,
            DescsLayout: D3D12_ELEMENTS_LAYOUT_ARRAY,
            ..Default::default()
        };
        let mut out = D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO::default();
        unsafe { device5.GetRaytracingAccelerationStructurePrebuildInfo(&inputs, &mut out) };
        if out.ResultDataMaxSizeInBytes == 0 { return Err(BvhError::DxrNotSupported); }
        Ok(BvhPrebuildInfo {
            result_data_max_size_bytes: out.ResultDataMaxSizeInBytes,
            scratch_data_size_bytes: out.ScratchDataSizeInBytes,
            update_scratch_data_size_bytes: out.UpdateScratchDataSizeInBytes,
        })
    }

    /// Query BLAS sizes using caller-supplied desktop geometry descriptors. The
    /// slice remains alive for the complete synchronous device query.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn query_dxr_blas_prebuild(
        &self,
        device: &windows::Win32::Graphics::Direct3D12::ID3D12Device5,
        geometries: &[windows::Win32::Graphics::Direct3D12::D3D12_RAYTRACING_GEOMETRY_DESC],
        flags: windows::Win32::Graphics::Direct3D12::D3D12_RAYTRACING_ACCELERATION_STRUCTURE_BUILD_FLAGS,
    ) -> Result<BvhPrebuildInfo, BvhError> {
        use windows::Win32::Graphics::Direct3D12::*;
        if geometries.is_empty() || geometries.len() > u32::MAX as usize { return Err(BvhError::MissingGeometry); }
        let inputs = D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS {
            Type: D3D12_RAYTRACING_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL,
            Flags: flags, NumDescs: geometries.len() as u32, DescsLayout: D3D12_ELEMENTS_LAYOUT_ARRAY,
            Anonymous: D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS_0 { pGeometryDescs: geometries.as_ptr() },
        };
        let mut out = D3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO::default();
        unsafe { device.GetRaytracingAccelerationStructurePrebuildInfo(&inputs, &mut out); }
        if out.ResultDataMaxSizeInBytes == 0 { return Err(BvhError::DxrNotSupported); }
        Ok(BvhPrebuildInfo {
            result_data_max_size_bytes: out.ResultDataMaxSizeInBytes,
            scratch_data_size_bytes: out.ScratchDataSizeInBytes,
            update_scratch_data_size_bytes: out.UpdateScratchDataSizeInBytes,
        })
    }

    /// Real Windows x64 DXR `CopyRaytracingAccelerationStructure` dispatch on `ID3D12GraphicsCommandList4`.
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub fn copy_dxr_acceleration_structure(
        &mut self,
        cmd_list4: &windows::Win32::Graphics::Direct3D12::ID3D12GraphicsCommandList4,
        dst_va: u64,
        src_va: u64,
        mode: BvhCopyMode,
    ) -> Result<(), BvhError> {
        use windows::Win32::Graphics::Direct3D12::D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE;
        if dst_va == 0 || src_va == 0 || dst_va % 256 != 0 || src_va % 256 != 0 {
            return Err(BvhError::InvalidGpuAddress);
        }
        unsafe {
            cmd_list4.CopyRaytracingAccelerationStructure(
                dst_va,
                src_va,
                D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE(mode as i32),
            );
        }
        self.total_copies += 1;
        Ok(())
    }

    /// Counts validated descriptors and recorded copy commands; neither proves GPU execution.
    pub fn stats(&self) -> (u64, u64) {
        (self.validated_descriptors, self.total_copies)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morton_codes_preserve_spatial_ordering() {
        let m0 = encode_morton_3d_u64(0.0, 0.0, 0.0);
        let m1 = encode_morton_3d_u64(0.5, 0.5, 0.5);
        let m2 = encode_morton_3d_u64(1.0, 1.0, 1.0);
        assert!(m0 < m1 && m1 < m2);

        let builder = XboxBvhBuilder::new(true);
        let bounds = [
            Aabb {
                min: [10.0, 10.0, 10.0],
                max: [11.0, 11.0, 11.0],
            },
            Aabb {
                min: [0.0, 0.0, 0.0],
                max: [1.0, 1.0, 1.0],
            },
            Aabb {
                min: [5.0, 5.0, 5.0],
                max: [6.0, 6.0, 6.0],
            },
        ];
        let order = builder.sort_primitives_by_morton(&bounds);
        assert_eq!(order, vec![1, 2, 0]);
    }

    #[test]
    fn batch_address_validation_never_claims_blob_rehydration() {
        let mut builder = XboxBvhBuilder::new(false);
        builder.set_64bit_morton_codes(true);
        let batch = [BvhBatchedBuildDesc {
            kind: BvhType::BottomLevel,
            dest_acceleration_structure_va: 0x1000_0000,
            scratch_acceleration_structure_va: 0x2000_0000,
            source_acceleration_structure_va: 0,
            primitive_or_instance_count: 1024,
        }];
        assert_eq!(builder.validate_batch(&batch).unwrap(), 1);

        assert!(builder.rehydrate_scarlett_stream(b"DXRS").is_err());
        assert!(matches!(
            builder.rehydrate_scarlett_stream(b"BVH4"),
            Err(BvhError::ProprietaryScarlettBvh4Blob(_))
        ));
    }
}
