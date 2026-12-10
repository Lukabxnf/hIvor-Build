//! Explicit ABI & import contract registry for Windows x64 desktop vs Xbox Scarlett imports.
//!
//! Every imported DLL and symbol is classified honestly:
//! - `NativeSystem`: resolved directly from Windows System32 (or Windows GameInput runtime).
//! - `ImplementedBridge`: documented C API implemented independently in our Rust runtime
//!   (e.g., WinHTTP-backed `libHttpClient.GDK.dll`, DirectStorage, D3D12 root signature, XMem core).
//! - `ProvisionalXboxBridge`: console-specific Scarlett API whose exact C/COM call-site layout
//!   requires binary verification against the full 120 MB `game_scarlett_master.exe`.
//! - `CleanRedistributableRequired`: requires an unmodified official PC redistributable DLL
//!   (explicitly rejecting tainted third-party copies importing `gta6_runtime.dll`).
//! - `UnimplementedXboxAbi`: undocumented Scarlett-only COM/C++ class ABI; bound to per-symbol
//!   executable x64 diagnostic traps returning `E_NOTIMPL (0x80004001)`.

use super::pe::{ImportSymbol, PeImage};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractStatus {
    NativeSystem,
    ImplementedBridge {
        subsystem: &'static str,
        target: &'static str,
    },
    ProvisionalXboxBridge {
        subsystem: &'static str,
        note: &'static str,
    },
    CleanRedistributableRequired {
        candidate_dll: &'static str,
        subsystem: &'static str,
    },
    UnimplementedXboxAbi {
        subsystem: &'static str,
        reason: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolContract {
    pub dll: String,
    pub symbol: String,
    pub iat_rva: u32,
    pub status: ContractStatus,
}

#[derive(Debug, Default, Clone)]
pub struct ImportAuditReport {
    pub total_modules: usize,
    pub total_symbols: usize,
    pub native_system_symbols: usize,
    pub implemented_bridge_symbols: usize,
    pub provisional_xbox_symbols: usize,
    pub clean_redistributable_symbols: usize,
    pub unimplemented_xbox_symbols: usize,
    pub contracts: Vec<SymbolContract>,
}

impl ImportAuditReport {
    pub fn unimplemented_list(&self) -> Vec<&SymbolContract> {
        self.contracts
            .iter()
            .filter(|c| matches!(c.status, ContractStatus::UnimplementedXboxAbi { .. }))
            .collect()
    }
}

/// Classify a single `(dll, symbol)` pair using documented Windows desktop vs Scarlett API boundaries.
pub fn classify_import(dll: &str, symbol: &ImportSymbol) -> ContractStatus {
    let dll_lower = dll.to_ascii_lowercase();
    let sym_name = match symbol {
        ImportSymbol::Named { name, .. } => Some(name.as_str()),
        ImportSymbol::Ordinal { .. } => None,
    };

    match dll_lower.as_str() {
        "d3d12_xs.dll" => match sym_name {
            Some("D3D12SerializeVersionedRootSignature") => ContractStatus::ImplementedBridge {
                subsystem: "xbox/d3d12_xs",
                target: "d3d12.dll!D3D12SerializeVersionedRootSignature",
            },
            Some("D3D12ConfigureVirtualMemoryX") => ContractStatus::ProvisionalXboxBridge {
                subsystem: "xbox/d3d12_xs",
                note: "Scarlett VM config struct layout requires binary call-site verification",
            },
            Some("D3D12XboxCreateDevice") => ContractStatus::ProvisionalXboxBridge {
                subsystem: "xbox/d3d12_xs",
                note: "Returns shared desktop ID3D12Device for standard IIDs; ID3D12DeviceX Scarlett COM vtable unverified",
            },
            _ => ContractStatus::UnimplementedXboxAbi {
                subsystem: "xbox/d3d12_xs",
                reason: "Undocumented d3d12_xs.dll symbol",
            },
        },
        "xmem.dll" => match sym_name {
            Some(
                "XMemAlloc"
                | "XMemAllocDefault"
                | "XMemFree"
                | "XMemFreeDefault"
                | "XMemVirtualAlloc"
                | "XMemGetWorkingSetStatistics"
                | "XMemIsToolsMemAvailable",
            ) => ContractStatus::ImplementedBridge {
                subsystem: "xbox/xmem",
                target: "gta_vi_native::xbox::xmem::abi",
            },
            Some(
                "XMemAllocatePhysicalPages"
                | "XMemFreePhysicalPages"
                | "XMemMapPhysicalPages"
                | "XMemMapPhysicalPagesScatter"
                | "XMemTransferMemory",
            ) => ContractStatus::ProvisionalXboxBridge {
                subsystem: "xbox/xmem",
                note: "Backed by Windows VirtualAlloc2+MapViewOfFile3 shared aliasing; NDA Scarlett parameter order requires call-site verification",
            },
            _ => ContractStatus::UnimplementedXboxAbi {
                subsystem: "xbox/xmem",
                reason: "Unknown xmem.dll symbol",
            },
        },
        "xcrdapi.dll" => match sym_name {
            Some("DStorageGetFactory") => ContractStatus::ImplementedBridge {
                subsystem: "xbox/dstorage",
                target: "dstoragecore.dll + dstorage.dll!DStorageGetFactory",
            },
            _ => ContractStatus::UnimplementedXboxAbi {
                subsystem: "xbox/dstorage",
                reason: "Undocumented XCRDAPI.dll symbol",
            },
        },
        "gameinput.dll" => ContractStatus::NativeSystem,
        "libhttpclient.gdk.dll" => match sym_name {
            Some(name) if crate::xbox::http_client::abi::resolve_symbol(name).is_some() => {
                ContractStatus::ImplementedBridge {
                    subsystem: "xbox/http_client",
                    target: "gta_vi_native::xbox::http_client (independent WinHTTP backend)",
                }
            }
            _ => ContractStatus::UnimplementedXboxAbi {
                subsystem: "xbox/http_client",
                reason: "Unmapped libHttpClient.GDK.dll symbol",
            },
        },
        "bink2scarlett.dll" => ContractStatus::CleanRedistributableRequired {
            candidate_dll: "bink2w64.dll",
            subsystem: "xbox/bink2",
        },
        "xg_xs.dll" => match sym_name {
            Some("XGSuggestSwizzleMode") => ContractStatus::ProvisionalXboxBridge {
                subsystem: "xbox/xg_xs",
                note: "XG_TEXTURE2D_DESC layout vs Scarlett ABI requires call-site verification",
            },
            _ => ContractStatus::UnimplementedXboxAbi {
                subsystem: "xbox/xg_xs",
                reason: "Raw Scarlett XGTextureAddressComputer COM vtable differs from Rust XgTextureComputer API",
            },
        },
        "xboxbvhbuilder.dll" => ContractStatus::UnimplementedXboxAbi {
            subsystem: "xbox/bvh_builder",
            reason: "Raw C++ MSVC Scarlett XboxBvhBuilder class ABI; use gta_vi_native::xbox::bvh_builder for DXR 1.1",
        },
        "amd_fidelityfx_loader_xbox.dll" => ContractStatus::ImplementedBridge {
            subsystem: "xbox/ffx",
            target: "gta_vi_native::xbox::ffx::abi (returns NO_PROVIDER until clean desktop FFX DLL is bound)",
        },
        "acphal.dll" => ContractStatus::ProvisionalXboxBridge {
            subsystem: "xbox/audio_xbox",
            note: "APU heap & SHAPE context pool; console DSP microcode unavailable on desktop",
        },
        "xapu.dll" => ContractStatus::ProvisionalXboxBridge {
            subsystem: "xbox/audio_xbox",
            note: "Command/result ring modeled; hardware APU microcode returns E_NOTIMPL",
        },
        "chad.dll" => ContractStatus::ProvisionalXboxBridge {
            subsystem: "xbox/audio_xbox",
            note: "Session manager modeled; Scarlett DSP opcodes return E_NOTIMPL",
        },
        _ => ContractStatus::NativeSystem,
    }
}

/// Audit all static imports of a parsed PE32+ image.
pub fn audit_pe_imports(pe: &PeImage) -> ImportAuditReport {
    let mut report = ImportAuditReport {
        total_modules: pe.imports.len(),
        total_symbols: pe.import_symbol_count(),
        ..Default::default()
    };

    for module in &pe.imports {
        for sym in &module.symbols {
            let status = classify_import(&module.dll, sym);
            match &status {
                ContractStatus::NativeSystem => report.native_system_symbols += 1,
                ContractStatus::ImplementedBridge { .. } => report.implemented_bridge_symbols += 1,
                ContractStatus::ProvisionalXboxBridge { .. } => {
                    report.provisional_xbox_symbols += 1
                }
                ContractStatus::CleanRedistributableRequired { .. } => {
                    report.clean_redistributable_symbols += 1
                }
                ContractStatus::UnimplementedXboxAbi { .. } => {
                    report.unimplemented_xbox_symbols += 1
                }
            }
            report.contracts.push(SymbolContract {
                dll: module.dll.clone(),
                symbol: sym.display_name(),
                iat_rva: sym.iat_rva(),
                status,
            });
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::pe::{ImportModule, PeImage};

    #[test]
    fn classifies_known_scarlett_and_native_imports_honestly() {
        let native = classify_import(
            "api-ms-win-core-file-l1-1-0.dll",
            &ImportSymbol::Named {
                name: "CreateFileW".into(),
                iat_rva: 0,
            },
        );
        assert_eq!(native, ContractStatus::NativeSystem);

        let root_sig = classify_import(
            "d3d12_xs.dll",
            &ImportSymbol::Named {
                name: "D3D12SerializeVersionedRootSignature".into(),
                iat_rva: 0,
            },
        );
        assert!(matches!(root_sig, ContractStatus::ImplementedBridge { .. }));

        let xbox_dev = classify_import(
            "d3d12_xs.dll",
            &ImportSymbol::Named {
                name: "D3D12XboxCreateDevice".into(),
                iat_rva: 0,
            },
        );
        assert!(matches!(
            xbox_dev,
            ContractStatus::ProvisionalXboxBridge { .. }
        ));

        let http = classify_import(
            "libHttpClient.GDK.dll",
            &ImportSymbol::Named {
                name: "HCHttpCallPerformAsync".into(),
                iat_rva: 0,
            },
        );
        assert!(matches!(http, ContractStatus::ImplementedBridge { .. }));

        let bink = classify_import(
            "Bink2Scarlett.dll",
            &ImportSymbol::Named {
                name: "BinkOpenWithOptions".into(),
                iat_rva: 0,
            },
        );
        assert!(matches!(
            bink,
            ContractStatus::CleanRedistributableRequired {
                candidate_dll: "bink2w64.dll",
                ..
            }
        ));
    }

    #[test]
    fn audit_counts_all_categories() {
        let mut pe = PeImage::parse(&crate::platform::pe::tests::build_synthetic_pe32_plus())
            .expect("synthetic PE");
        pe.imports.push(ImportModule {
            dll: "XboxBvhBuilder.dll".into(),
            symbols: vec![ImportSymbol::Named {
                name: "??1XboxBvhBuilder@@QEAA@XZ".into(),
                iat_rva: 0x2080,
            }],
        });
        let report = audit_pe_imports(&pe);
        assert_eq!(report.total_modules, 2);
        assert_eq!(report.total_symbols, 2);
        assert_eq!(report.implemented_bridge_symbols, 1);
        assert_eq!(report.unimplemented_xbox_symbols, 1);
    }

    #[test]
    fn classifies_all_11_scarlett_modules_consistently() {
        let cases: [(&str, &str); 11] = [
            ("d3d12_xs.dll", "D3D12SerializeVersionedRootSignature"),
            ("d3d12_xs.dll", "D3D12XboxCreateDevice"),
            ("xmem.dll", "XMemAllocatePhysicalPages"),
            ("XCRDAPI.dll", "DStorageGetFactory"),
            ("libHttpClient.GDK.dll", "HCInitialize"),
            ("Bink2Scarlett.dll", "BinkOpenWithOptions"),
            ("xg_xs.dll", "XGSuggestSwizzleMode"),
            ("XboxBvhBuilder.dll", "??1XboxBvhBuilder@@QEAA@XZ"),
            ("amd_fidelityfx_loader_xbox.dll", "ffxCreateContext"),
            ("chad.dll", "XDspActivate"),
            ("AcpHal.dll", "AcpHalCreate"),
        ];
        for (dll, sym) in cases {
            let status = classify_import(
                dll,
                &ImportSymbol::Named {
                    name: sym.into(),
                    iat_rva: 0,
                },
            );
            assert!(
                !matches!(status, ContractStatus::NativeSystem),
                "Scarlett module {dll}!{sym} must never be misclassified as NativeSystem"
            );
        }
    }
}
