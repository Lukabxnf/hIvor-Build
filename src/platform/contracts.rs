//! Explicit ABI & import contract registry for Windows x64 desktop vs Xbox Scarlett imports.
//!
//! Every imported DLL and symbol is classified honestly:
//! - `NativeSystem`: resolved directly from Windows System32 (or Windows GameInput runtime).
//! - `ImplementedBridge`: documented C API implemented independently in our Rust runtime
//!   under its own public desktop contract, never inferred from a console import name.
//! - `ProvisionalXboxBridge`: console-specific Scarlett API whose exact C/COM call-site layout
//!   requires authorized documentation and integration verification.
//! - `CleanRedistributableRequired`: requires an unmodified official PC redistributable DLL
//!   (explicitly rejecting tainted third-party copies importing `gta6_runtime.dll`).
//! - `UnimplementedXboxAbi`: undocumented Scarlett-only COM/C++ class ABI; bound to per-symbol
//!   unresolved in diagnostic maps; never invoked under an invented return convention.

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

/// Classify contracts without loading DLLs or treating matching export names as ABI proof.
/// Public PC APIs can be consumed directly by our own desktop code. Redirecting a
/// console import requires an authorized contract for the originating SDK version.
pub fn classify_import(dll: &str, symbol: &ImportSymbol) -> ContractStatus {
    let dll_lower = dll.to_ascii_lowercase();
    let pending = |subsystem, note| ContractStatus::ProvisionalXboxBridge { subsystem, note };
    match dll_lower.as_str() {
        "d3d12_xs.dll" => pending("graphics", "Requires authorized Scarlett D3D12 device/vtable, VM and root-signature contracts; a desktop export with the same name is insufficient"),
        "xmem.dll" => pending("memory", "Requires authorized XALLOC_ATTRIBUTES, parameter order, physical-page, hook and ownership contracts"),
        "xcrdapi.dll" => pending("streaming", "Requires authorized IDStorageFactoryX/queue IIDs, vtables, request layouts and proprietary codec contracts"),
        "libhttpclient.gdk.dll" => pending("http", "Independent libHttpClient.GDK.dll forwards public C exports to the MIT desktop provider; the original engine's GDK XAsync/queue ownership and tracing ABI still require integration validation"),
        "bink2scarlett.dll" => ContractStatus::UnimplementedXboxAbi {
            subsystem: "video", reason: "Requires licensed Bink SDK and authorized Scarlett-to-PC interface/format compatibility; bink2w64.dll is not an automatic replacement",
        },
        "xg_xs.dll" => pending("textures", "Requires authorized Scarlett swizzle/tiling, texture descriptors and XGTextureAddressComputer COM layout"),
        "xboxbvhbuilder.dll" => pending("raytracing", "Requires authorized C++ MSVC class ABI and acceleration-structure conversion contracts; DXR size estimates are not a replacement"),
        "amd_fidelityfx_loader_xbox.dll" => pending("fidelityfx", "Requires authorized Xbox descriptors/providers and engine color/depth/motion-vector integration; desktop provider availability does not establish Xbox equivalence"),
        "acphal.dll" | "xapu.dll" | "chad.dll" => pending("audio", "Requires authorized DSP command formats, codec behavior, context layouts and synchronization contracts; XAudio2 is a desktop backend only"),
        // Microsoft public GDK PC 2410.5.1966, GameKit/Lib/amd64/GameInput.lib:
        // COFF import object GameInputCreate, IMPORT_ORDINAL, ordinal 1.
        // GDK headers expose the legacy v0 interface on Windows and Xbox.
        // The Windows loader must additionally check that #1 aliases the named
        // GameInputCreate export; never resolve an arbitrary ordinal by number.
        "gameinput.dll" if matches!(symbol, ImportSymbol::Ordinal { ordinal: 1, .. }) => ContractStatus::NativeSystem,
        "gameinput.dll" if matches!(symbol, ImportSymbol::Ordinal { .. }) => pending("input", "Only the public GameInputCreate v0 import ordinal 1 has a registered ABI; other ordinals are unverified"),
        "mfplat.dll" | "mfreadwrite.dll" => {
            if matches!(symbol, ImportSymbol::Named { name, .. }
                if super::media_foundation::is_desktop_import(&dll_lower, name)) {
                ContractStatus::NativeSystem
            } else {
                ContractStatus::UnimplementedXboxAbi {
                    subsystem: "media", reason: "Only the seven named Media Foundation imports with registered public Windows SDK signatures are supported; this name or ordinal has no registered contract",
                }
            }
        },
        "kernel32.dll" | "kernelbase.dll" | "ntdll.dll" | "user32.dll" | "gdi32.dll"
        | "advapi32.dll" | "ole32.dll" | "oleaut32.dll" | "shell32.dll" | "shlwapi.dll"
        | "ws2_32.dll" | "winhttp.dll" | "winmm.dll" | "bcrypt.dll" | "crypt32.dll"
        | "secur32.dll" | "rpcrt4.dll" | "version.dll" | "setupapi.dll" | "cfgmgr32.dll"
        | "dxgi.dll" | "d3d12.dll" | "d3d11.dll" | "d3dcompiler_47.dll"
        | "xaudio2_9.dll" | "xinput1_4.dll" | "gameinput.dll" | "combase.dll"
        | "ucrtbase.dll" | "msvcp140.dll" | "vcruntime140.dll" | "vcruntime140_1.dll"
        | "concrt140.dll" => ContractStatus::NativeSystem,
        name if name.starts_with("api-ms-win-") || name.starts_with("ext-ms-win-") => ContractStatus::NativeSystem,
        _ => ContractStatus::UnimplementedXboxAbi {
            subsystem: "platform", reason: "Dependency contract is not registered; do not assume an arbitrary module is a Windows system API",
        },
    }
}

/// Refuse execution before TLS callbacks or IAT calls when any ABI is unverified.
/// This does not prevent independent desktop subsystems from being exercised.
pub fn validate_execution_contracts(report: &ImportAuditReport) -> Result<(), String> {
    let mut missing: std::collections::BTreeMap<String, (usize, &'static str)> =
        std::collections::BTreeMap::new();
    for c in &report.contracts {
        let reason = match &c.status {
            ContractStatus::ProvisionalXboxBridge { note, .. } => *note,
            ContractStatus::UnimplementedXboxAbi { reason, .. } => *reason,
            ContractStatus::CleanRedistributableRequired { .. } => "An official redistributable and its versioned interface contract must be validated",
            _ => continue,
        };
        let entry = missing
            .entry(c.dll.to_ascii_lowercase())
            .or_insert((0, reason));
        entry.0 += 1;
    }
    if missing.is_empty() { return Ok(()); }
    let total: usize = missing.values().map(|(count, _)| count).sum();
    let details = missing
        .iter()
        .map(|(dll, (count, reason))| format!("  {dll} ({count} imports): {reason}"))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!(
        "Engine execution is not implemented for {} dependency modules ({} imports):\n{}\nNo TLS callback or engine entry point was executed. Desktop self-tests remain available with --mode self-test.",
        missing.len(), total, details
    ))
}

/// Audit all static imports of a parsed PE32+ image.
pub fn audit_pe_imports(pe: &PeImage) -> ImportAuditReport {
    let mut report = ImportAuditReport {
        total_modules: pe.all_imports().count(),
        total_symbols: pe.import_symbol_count(),
        ..Default::default()
    };

    for module in pe.all_imports() {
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
        assert!(matches!(root_sig, ContractStatus::ProvisionalXboxBridge { .. }));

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
        assert!(matches!(http, ContractStatus::ProvisionalXboxBridge { .. }));

        let bink = classify_import(
            "Bink2Scarlett.dll",
            &ImportSymbol::Named {
                name: "BinkOpenWithOptions".into(),
                iat_rva: 0,
            },
        );
        assert!(matches!(
            bink,
            ContractStatus::UnimplementedXboxAbi { .. }
        ));
    }

    #[test]
    fn gameinput_only_the_official_v0_factory_ordinal_is_native() {
        assert_eq!(classify_import("GameInput.DLL", &ImportSymbol::Ordinal {
            ordinal: 1, iat_rva: 0,
        }), ContractStatus::NativeSystem);
        for ordinal in [0, 2, 3, u16::MAX] {
            assert!(matches!(classify_import("GameInput.dll", &ImportSymbol::Ordinal {
                ordinal, iat_rva: 0,
            }), ContractStatus::ProvisionalXboxBridge { .. }));
        }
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
        assert_eq!(report.implemented_bridge_symbols, 0);
        assert_eq!(report.provisional_xbox_symbols, 2);
        assert!(validate_execution_contracts(&report).is_err());
    }

    #[test]
    fn execution_diagnostic_counts_only_unresolved_imports_per_module() {
        let cases = [
            ("Example.dll", ContractStatus::NativeSystem),
            ("EXAMPLE.dll", ContractStatus::ProvisionalXboxBridge {
                subsystem: "test", note: "missing public contract",
            }),
            ("example.DLL", ContractStatus::UnimplementedXboxAbi {
                subsystem: "test", reason: "missing private contract",
            }),
            ("official.dll", ContractStatus::CleanRedistributableRequired {
                candidate_dll: "official.dll", subsystem: "test",
            }),
            ("verified.dll", ContractStatus::ImplementedBridge {
                subsystem: "test", target: "verified test contract",
            }),
        ];
        let report = ImportAuditReport {
            contracts: cases.into_iter().map(|(dll, status)| SymbolContract {
                dll: dll.into(), symbol: "TestSymbol".into(), iat_rva: 0, status,
            }).collect(),
            ..Default::default()
        };
        let error = validate_execution_contracts(&report).expect_err("unresolved imports must block");
        assert!(error.contains("2 dependency modules (3 imports)"), "{error}");
        assert!(error.contains("example.dll (2 imports): missing public contract"), "{error}");
        assert!(error.contains("official.dll (1 imports)"), "{error}");
        assert_eq!(error.matches("example.dll (").count(), 1, "DLL names are case-insensitive");
        assert!(!error.contains("verified.dll"), "{error}");
        assert!(error.contains("No TLS callback or engine entry point was executed."));
    }

    #[test]
    fn media_foundation_registers_only_exact_public_named_imports() {
        for (dll, names) in [
            ("MFPlat.DLL", super::super::media_foundation::MFPLAT_IMPORTS),
            ("MFReadWrite.dll", super::super::media_foundation::MFREADWRITE_IMPORTS),
        ] {
            for name in names {
                assert_eq!(classify_import(dll, &ImportSymbol::Named {
                    name: (*name).into(), iat_rva: 0,
                }), ContractStatus::NativeSystem, "{dll}!{name}");
            }
            assert!(matches!(classify_import(dll, &ImportSymbol::Ordinal {
                ordinal: 1, iat_rva: 0,
            }), ContractStatus::UnimplementedXboxAbi { .. }));
        }
        for (dll, name) in [
            ("mfplat.dll", "MFCreateSourceReaderFromMediaSource"),
            ("mfreadwrite.dll", "MFStartup"),
            ("mfplat.dll", "mfstartup"),
            ("mfplat.dll", "MFUnregisteredPrivateExport"),
            ("mfreadwrite.dll", "MFCreateSourceReaderFromURL"),
        ] {
            assert!(matches!(classify_import(dll, &ImportSymbol::Named {
                name: name.into(), iat_rva: 0,
            }), ContractStatus::UnimplementedXboxAbi { .. }), "{dll}!{name}");
        }
    }

    #[test]
    fn media_foundation_audit_removes_only_the_two_public_dll_blockers() {
        let mut pe = PeImage::parse(&crate::platform::pe::tests::build_synthetic_pe32_plus())
            .expect("synthetic PE");
        for (dll, names) in [
            ("MFPlat.DLL", super::super::media_foundation::MFPLAT_IMPORTS),
            ("MFReadWrite.dll", super::super::media_foundation::MFREADWRITE_IMPORTS),
        ] {
            pe.imports.push(ImportModule {
                dll: dll.into(),
                symbols: names.iter().map(|name| ImportSymbol::Named {
                    name: (*name).into(), iat_rva: 0,
                }).collect(),
            });
        }
        let report = audit_pe_imports(&pe);
        assert_eq!(report.native_system_symbols, 7);
        assert_eq!(report.provisional_xbox_symbols, 1);
        let error = validate_execution_contracts(&report).expect_err("console ABI remains unresolved");
        assert!(error.contains("d3d12_xs.dll"));
        assert!(!error.contains("mfplat.dll"));
        assert!(!error.contains("mfreadwrite.dll"));
        pe.imports.retain(|module| module.dll.to_ascii_lowercase().starts_with("mf"));
        assert!(validate_execution_contracts(&audit_pe_imports(&pe)).is_ok());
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
