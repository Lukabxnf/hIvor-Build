# GTA VI Native — Port Independente para Windows x64 / DirectX 12

Executável nativo independente para Windows x64 em Rust stable + ponte nativa C++20 compilada diretamente contra os SDKs oficiais do repositório (`reference/sdk/`), projetado para ser colocado diretamente na pasta da instalação (`C:\Games\GTA VI\`) e iniciado com dois cliques, sem código do LARP, sem DLLs contaminadas de outros ports e sem código proprietário do jogo.

## Integração efetiva com os SDKs oficiais (`reference/sdk/` e `native/`)

- **`native/sdk_bridge.cpp` + `build.rs`**: ponte C++20 compilada no Windows x64 (MSVC) diretamente contra os cabeçalhos oficiais do repositório com `static_assert`s de alinhamento ABI em tempo de compilação:
  - **DirectX-Headers (`reference/sdk/DirectX-Headers/`)**: utiliza `CD3DX12FeatureSupport` (`d3dx12.h` / SDK 621) para sondar `WaveOps`, `WaveLaneCountMin/Max`, `StandardSwizzle64KB`, `SamplerFeedbackTier`, `VariableShadingRateTier`, `GPUUploadHeapSupported` (Resizable BAR), `WorkGraphsTier`, `TightAlignmentSupportTier` e limites de GPU VA.
  - **DirectStorage 1.4.0 (`reference/sdk/DirectStorage/`)**: pré-carrega `dstoragecore.dll` validado antes de `dstorage.dll`, configura o orçamento conservador de *staging buffer* via `SetStagingBufferSize` (32 MiB em GPUs de 8 GiB como RTX 5060), aplica fallback `DStorageSetConfiguration1` (`ForceMappingLayer`/`DisableBypassIO`/`ForceFileBuffering`) quando ocorre `E_NOTIMPL (0x80004001)`, verifica `IDStorageFactory1`, sonda codecs `GDeflate` e `Zstd`, e executa um teste vivo real de fila `Memory -> Memory` + `IDStorageStatusArray`.
  - **Microsoft libHttpClient (`reference/sdk/libHttpClient/`)**:
    - Compilado oficialmente em `libHttpClient.dll` limpa via CMake + MSVC (`WinHTTP` + `XAsync` + `XTaskQueue` + WebSockets, exportando todos os 155 símbolos do `.def` oficial, incluindo os 38 importados pelo executável original).
    - Fallback nativo em `src/xbox/http_client.rs` corrigido contra `httpClient.h` (`HCHttpCallPerformAsync` com assinatura exata de 2 argumentos, defaults globais quando `call == nullptr` e contagem de referências `HCInitialize`/`HCCleanupAsync`).
  - **AMD FidelityFX (`reference/sdk/FidelityFX/`)**: traduz cadeias `FFX_API_BACKEND_ID_XBOX (0x02000000)` para `ffxCreateBackendDX12Desc` com o `ID3D12Device*` desktop compartilhado, implementa `GET_VERSIONS`/`GLOBALDEBUG` segundo `ffx_api.cpp`, carrega dinamicamente uma `amd_fidelityfx_dx12.dll`/`amd_fidelityfx_loader_dx12.dll` limpa se presente e retorna `FFX_API_RETURN_NO_PROVIDER (4)` honestamente quando ausente.

## Arquitetura dos subsistemas (`src/`)

- `src/platform/`:
  - `mod.rs`: modo padrão `launch` (dois cliques na pasta do jogo com autodescoberta de `game_scarlett_master.exe` e dos arquivos locais, log automático em `gta-vi-native.log` e diálogo Win32 em caso de erro), além dos modos `--mode self-test`, `--mode inspect`, `--mode probe-load` e `--mode dx12-smoke`.
  - `cpu.rs`: detecção segura de ISA x86-64 em tempo de execução (SSE4.2, AVX2, FMA, BMI1/2, F16C, POPCNT, AVX-512), garantindo operação segura em CPUs Intel Xeon Broadwell sem AVX-512 e escalando trabalhadores de streaming.
  - `pe.rs`, `contracts.rs`, `loader.rs`: parser e mapeador virtual PE32+ com guarda de proveniência (`verify_dll_independence` recusando qualquer DLL que importe `gta6_runtime.dll`/`gta6_native.exe`/`larp.dll`), TLS estático + callbacks, SEH `.pdata`, `__XMemAllocationHooks__`, thunks diagnósticos x64 por símbolo (`E_NOTIMPL`) e Vectored Exception Handler.
- `src/graphics/`:
  - Motor DirectX 12 nativo (`d3d12_win.rs` + `mod.rs`) com DirectX 12 Agility SDK dinâmico (`D3D12\D3D12Core.dll`), sondagem descendente de Shader Model (`6.9 -> 5.1`), `ExtendedD3D12Caps`, `VramBudgetPolicy` (orçamento conservador para GPUs dedicadas de 8 GiB como RTX 5060), `GpuUploadRing` e compartilhamento do `ID3D12Device`.
- `src/memory/` e `src/xbox/xmem.rs`:
  - Pools alinhados (`XALLOC_ATTRIBUTES`) e páginas físicas 64 KiB com aliasing real de memória compartilhada no Windows x64 (`CreateFileMappingW` + `VirtualAlloc2` + `MapViewOfFile3` + `UnmapViewOfFile2`).
- `src/streaming/` e `src/xbox/dstorage.rs`:
  - Validação somente leitura de `9FPR` (`.rpf`) e `RDS5` (`.ttpf`), decodificação completa de `dstorageerr.h` e ponte `XCRDAPI.dll!DStorageGetFactory` com inspeção de COM IID (encaminhando IIDs desktop para `dstorage.dll` oficial e retornando `E_NOINTERFACE` com diagnóstico explícito para IIDs `IDStorageFactoryX*` exclusivos de Scarlett).
- `src/audio/`, `src/input/` e demais módulos em `src/xbox/`:
  - XAudio2.9 nativo + interfaces `AcpHal`/`xapu`/`chad`, sondagem viva de `GameInput.dll` ordinal #1 + XInput/teclado, guarda limpa para `Bink2Scarlett.dll`, `xg_xs` e `XboxBvhBuilder` (DXR 1.1).

## Compilação e distribuição (GitHub Releases e local)

### Opção 1: GitHub Releases automático (`.github/workflows/windows-build.yml`)

Cada push em `main` (ou execução manual via `workflow_dispatch`) compila no `windows-2022` (compatibilidade com o gerador CMake Visual Studio 17 2022):
1. `libHttpClient.dll` oficial limpa via CMake + MSVC a partir de `reference/sdk/libHttpClient/`.
2. `hIvor.exe` em Release (`x86_64-pc-windows-msvc`, `RUSTFLAGS="-D warnings"`) com a ponte C++20 `native/sdk_bridge.cpp` e todos os testes unitários.
3. Publica `Windows-x64.zip` + `SHA256SUMS.txt` contendo `hIvor.exe`, `libHttpClient.dll`, `THIRD_PARTY_NOTICES.txt` e `README.md`.

### Opção 2: Script PowerShell local

```powershell
.\build-windows.ps1 -GameDir "C:\Games\GTA VI" -RunSelfTest
```

### Uso direto na pasta do jogo

1. Extraia `Windows-x64.zip` (`hIvor.exe`, `libHttpClient.dll`, `THIRD_PARTY_NOTICES.txt`) para `C:\Games\GTA VI\`.
2. Garanta que `game_scarlett_master.exe` (120.181.760 bytes) e as redistribuíveis oficiais limpas (`D3D12\D3D12Core.dll`, `dstorage.dll` + `dstoragecore.dll`, e uma `bink2w64.dll` oficial sem imports de `gta6_runtime.dll`) estejam presentes.
3. Inicie `hIvor.exe` com **dois cliques**. Todo o diagnóstico é gravado em `C:\Games\GTA VI\gta-vi-native.log`.

### Modos explícitos de diagnóstico (CLI)

```powershell
.\hIvor.exe --mode self-test --game-dir "C:\Games\GTA VI"
.\hIvor.exe --mode inspect --exe "C:\Games\GTA VI\game_scarlett_master.exe" --game-dir "C:\Games\GTA VI"
.\hIvor.exe --mode probe-load --exe "C:\Games\GTA VI\game_scarlett_master.exe" --game-dir "C:\Games\GTA VI"
.\hIvor.exe --mode launch --dry-run --game-dir "C:\Games\GTA VI"
.\hIvor.exe --mode dx12-smoke --width 1280 --height 720 --frames 120
```

## Limites honestos e licenças

Consulte `THIRD_PARTY_NOTICES.txt` para os avisos MIT dos SDKs oficiais utilizados. Como `inputs/game_scarlett_master.exe` permanece como ponteiro Git LFS neste ambiente, contratos exclusivos de console não documentados publicamente (`ID3D12DeviceX` COM vtable, `IDStorageFactoryX*` IIDs/vtables, `XGTextureAddressComputer` COM vtable, layout C++ MSVC de `XboxBvhBuilder.dll` e microcódigo DSP de `AcpHal`/`xapu`/`chad`) permanecem classificados transparentemente como `ProvisionalXboxBridge` ou `UnimplementedXboxAbi`, registrando exatamente quais símbolos e RVAs o motor aciona em `gta-vi-native.log`.

### hIvor: synchronizacao e reutilizacao de descritores

O binario principal agora se chama hIvor.exe. O projeto mantem suas proprias
dependencias; MiniXS.exe nao e executado, carregado ou incorporado.
A politica de nao reutilizar descritores antes da conclusao da GPU foi estudada
em MiniXS v2.1.1, modulo larp-gpu/src/slotfree.rs, e implementada separadamente
no alocador D3D12 local. Nao foram copiados modulos GPL nem hooks do outro runtime.
A referencia de estudo nao comprova equivalencia de ABI nem jogabilidade.
### hIvor 0.2.0 - source-linked runtime

The prior fully independent-only design has been revised at the owner's
request. The main executable links MiniXS source v2.1.1 at commit
429399a417afa48695d3f4d3e610ad3c75b7c94a, using a local path dependency and
the root CLI as controller. Native SDK diagnostics remain available with
the existing --mode flags. This is not a process wrapper around MiniXS.exe.
Official D3D12MA 3.3.1 source already in reference/sdk is compiled instead
of duplicating the upstream 3.3.0 SDK. Upstream GPL license and notices are
retained. The BCPack table not covered by the GPL is excluded and its
absence is an explicit compatibility limitation. No game file is changed.
A successfully linked executable is not evidence of authorized title
execution or complete gameplay.

## hIvor-Build source snapshot

This is a separate source snapshot with the latest local hIvor changes,
pinned Rust dependencies and official desktop SDK acquisition. It contains
neither the original title executable nor game archives nor the BCPack table
excluded from upstream's license. The original repository and its history
are unchanged. Upstream GPL and third-party notices remain applicable.

- Build prerequisites: Windows x64, Python 3.12+, Git LFS, Rustup,
  Visual Studio 2022 C++ build tools and CMake.
- Clone with LFS enabled; run git lfs pull if the dependency archive is a pointer.
- Run .\build-windows.ps1 to verify dependencies and build. The prepare_build.py
  helper restores locked registry crates, verifies vendored source files
  and obtains pinned official SDKs directly from NuGet.
- Compiler installation is a host prerequisite, not a bundled proprietary SDK.
- Build output: dist/Windows-x64.zip, including D3D12 and license folders.
- When Cargo.lock changes, regenerate the vendor archive and manifest.
- Workflow uses a full checkout and private build artifacts, not automatic releases.
- Source presence, package integrity and compilation do not validate gameplay.

## Local game input contract and graphics menu preservation

The spec/original-pe.json and spec/windows-preflight.json files describe the
original PE32+ engine imports and platform contract requirements.
The spec/game-install.json manifest identifies every verified original archive
from the local installation without storing game executable or archive bytes
in Git. Verification uses size, signature and sampled SHA-256 per archive, plus
full SHA-256 of the executable and required Bink DLL.

Verify the owner's local install:
    python tools/game_install.py verify "C:\Games\GTA VI"

For a different legitimate game build, generate a new manifest using snapshot.
The script never copies game content. The actual game engine and archived
textures, audio and world data remain in the original installation directory.

The current F10 settings menu, F3 performance overlay, resolution, frame rate,
texture detail, DLSS/FSR, Reflex and input options live in
reference/runtime/MiniXS/crates/larp-game, larp-hle and larp-gpu. These modules
are an upstream GPL-based implementation, not first-party original source.
Preserve their behavior when building the first-party port daemon.
The tools/test_graphics_contract.py tests guard the existing controls.
The config/game/controls.ini and options.ini files preserve the owner's
current settings byte-for-byte; generated releases must never overwrite
live game settings.

The asset manifest is a verified input index, not a replacement for the game
files or a representation that every original engine ABI is implemented.
