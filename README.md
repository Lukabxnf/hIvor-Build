# hIvor: port nativo independente para Windows x64

Projeto do port próprio em Rust e C++20, com DirectX 12, DirectStorage,
XAudio2, entrada Win32 e contratos de compatibilidade Xbox implementados
no código-fonte. **A árvore atual não inclui MiniXS nem sua dependência LARP.**

## Dois executáveis de referência

A análise foi feita de forma somente-leitura; nenhum executável original foi
alterado ou publicado no repositório.

| Executável | Bytes | DLLs importadas | Símbolos importados | Entrada RVA |
|---|---:|---:|---:|---:|
| game_scarlett_master.exe | 120181760 | 68 | 587 | 0x56a1ec8 |
| GTA6_Native.exe | 120217600 | 69 | 588 | 0xb06d000 |

O segundo executável contém seções adicionais (.ntext, .ndata e .rsrc), ponto
de entrada modificado e importações diferentes. Ele deve ser tratado como
**candidato alterado**, não como segunda versão original comprovada.
Metadados em `spec/engine-executables.json`, `spec/original-pe.json` e
`spec/windows-preflight.json`.

## Código e serviços

- `src/platform`: loader PE32+, TLS/SEH, realocação e contratos de importação.
- `src/graphics`: renderer D3D12 e novo controlador de configurações próprio,
  em `src/graphics/settings.rs` (F10 gráficos, F3 desempenho).
- `src/xbox`: pontes Xbox implementadas no projeto.
- `src/input`, `src/audio`, `src/memory`, `src/streaming`: subsistemas próprios.
- `native/sdk_bridge.cpp`: ponte nativa C++20.
- `reference/sdk`: DirectX-Headers, DirectXMath, DirectXTex,
  D3D12MemoryAllocator, DirectStorage, FidelityFX e libHttpClient.
- `build-deps` e `tools/prepare_build.py`: versões, hashes e preparação de SDKs.
- `tools/game_install.py`: confere os arquivos existentes na instalação,
  sem copiar executáveis ou arquivos proprietários para o GitHub.

## Menu gráfico

O modelo **próprio** mantém opções de resolução, FPS, VSync, detalhes de
textura, upscaling, frame generation, Reflex, TAA, motion blur e gamma.
O suporte integral a efeitos e menus na execução do jogo depende da integração
do novo renderer; valores de preferência não devem ser anunciados como
efeitos em funcionamento antes disso. As opções já existentes nos arquivos
`config/game/controls.ini` e `config/game/options.ini` foram mantidas.

## Build Windows

Pré-requisitos: Windows x64, Python 3.12+, Rust 1.98.1, Visual Studio 2022
C++ Build Tools, CMake e Git LFS.

1. `git lfs pull`
2. `.\build-windows.ps1`
3. Artefato: `dist/Windows-x64.zip`

O GitHub Actions faz checkout completo, executa testes e compila o executável
com os SDKs oficiais. Os arquivos legítimos do jogo permanecem na instalação
do usuário, fora do repositório. Compilação de código e jogabilidade são
verificações diferentes: a primeira não substitui testes do jogo.
