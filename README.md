# HivorBuild — port próprio Windows x64 / DirectX 12

Implementação independente em Rust e C++20, com APIs públicas e SDKs oficiais. O produto de desenvolvimento é um executável Windows x64 e suas dependências permitidas. Não utiliza código, runtime, shaders substitutos ou DLLs modificadas de outros ports.

**O motor original ainda não inicia e não há jogabilidade comprovada.** Compilação, reconhecimento de arquivos e testes desktop não estabelecem compatibilidade com interfaces proprietárias de console. O modo padrão informa os contratos ausentes antes de executar callbacks TLS ou o ponto de entrada do motor. Não devolve sucesso artificial para esses contratos.

## Componentes implementados

| Área | Implementação e validação disponível |
| --- | --- |
| Gráficos | Dispositivo, filas, fences e apresentação D3D12; timeline monotônica, espera antes de reutilizar allocators, retenção de uploads até conclusão e detecção de device removal. |
| Memória gráfica | D3D12MemoryAllocator compilado das fontes oficiais; criação de recursos, orçamento DXGI e vida útil conjunta de recurso/alocação/allocator. O orçamento depende do adaptador detectado. |
| Texturas desktop | DirectXTex + DirectXMath + DirectX-Headers compilados; DDS, mipmaps, conversões e BCn; uploads com footprints D3D12. O teste compara bytes de uma textura 7×5 e seus mipmaps após upload/readback, arrays, cubemaps, volumes 3D e transferências GPU BC1/3/5/7. Isso não decodifica tiling proprietário de console. |
| FidelityFX desktop | Loader e upscaler oficiais AMD com versão/hash fixados; ponte C++ sobre a API pública. O self-test cria um contexto FSR 3.1.6, despacha dois frames e confere o readback. A execução com color/depth/motion vectors do motor ainda depende da integração dele. |
| Memória CPU | Alocação alinhada com verificação de overflow, páginas compartilhadas/aliasing por APIs Windows, rollback de falhas e heap de áudio alinhado. |
| Streaming | Filas com prioridades, limites configuráveis de requests/bytes, admissão de lotes, cancelamento, encerramento e estado explícito de resultado consumido. DirectStorage 1.4.0 executa leitura real de arquivo e round-trips GDeflate/Zstd. Não presume que RPF/TTPF usem esses codecs. |
| HTTP | DLL libHttpClient oficial compilada a partir das fontes fixadas, com WinHTTP, XAsync, XTaskQueue, WebSockets e gzip. Sem reimplementação incompleta dos callbacks. Testes de ciclo de vida/cleanup e HTTP loopback verificam comportamentos concretos; não certificam todas as APIs upstream. |
| Áudio | Mixer PCM f32 por frames completos, controle/liberação de vozes e XAudio2.9 com submissão real de buffers. Amostras permanecem alocadas até consumo ou destruição sincronizada da voz. |
| Media Foundation | Os sete imports públicos de MFPlat/MFReadWrite são resolvidos pelo Windows. A validação usa COM, source resolver e source reader para ler PCM em memória, comparar os samples e verificar o encerramento dos recursos. |
| Entrada | XInput, botões, deadzones, gatilhos, vibração, teclado e cursor Windows. A sondagem GameInput usa apenas a factory pública nomeada; não interpreta um ordinal desconhecido nem representa integração completa de GameInput. |
| PE e inicialização | Parser PE32+ com limites/overflows, relocations, imports normais/tardios, exports, forwarders, callbacks TLS e campos de load configuration. O lançamento usa um processo criado pelo Windows quando o hash e todas as dependências reais estão validados; o mapa de diagnóstico é liberado antes disso. Bridges internos ao launcher não são considerados dependências disponíveis para o processo filho. |

As implementações públicas são reutilizáveis pelos subsistemas próprios. A quantidade de símbolos com nomes correspondentes não comprova ABI do motor original.

## Dependências reproduzíveis

O script obtém os pacotes oficiais e confere os hashes registrados em `AGENTS.md`:

- Microsoft.Direct3D.D3D12 **1.620.2**: `D3D12/D3D12Core.dll` para o Agility SDK. A camada de debug não é uma dependência obrigatória do pacote Release.
- Microsoft.Direct3D.DirectStorage **1.4.0**: `dstorage.dll` e `dstoragecore.dll` x64.
- libHttpClient: fontes oficiais já presentes em `reference/sdk/libHttpClient`, com zlib no commit/hash fixado pelo build upstream.
- DirectXTex, DirectXMath, DirectX-Headers e D3D12MemoryAllocator: fontes fixadas em `reference/sdk/`, vinculadas estaticamente onde aplicável.
- FidelityFX: loader e upscaler DX12 assinados pela AMD, do commit `7539ae8b6568ad29ed78a753404351daf3b5cca7`, com SHA-256 e licença de redistribuição verificados. São binários oficiais; o projeto compila a ponte de integração. O snapshot público não fornece o pipeline necessário para reconstruir todas as permutações de shaders desses providers.
- CRT Visual C++: apenas DLLs Release realmente importadas e permitidas para redistribuição, obtidas do toolchain de build.

`tools/verify_package.py` verifica arquitetura, dependências estáticas/tardias/forwarders, exports HTTP, hashes das DLLs fixadas, licenças e fechamento do pacote. Reconhecer imports não prova autenticidade de uma DLL arbitrária: a origem oficial e os hashes são verificados separadamente.

O Rust 1.98.1 e as fontes das 18 dependências estão fixados em `rust-toolchain.toml`, `Cargo.lock` e no arquivo público LFS de `build-deps/`. `tools/prepare_build.py --vendor-only` restaura e verifica cada fonte pelo checksum; o build usa Cargo offline. `tools/dependencies.ps1` obtém somente os SDKs e redistribuíveis efetivamente usados pela integração atual.

O build x64 não usa instruções AVX-512 nem tuning para a CPU do servidor. A detecção de CPU é feita em tempo de execução. Nenhuma medição de FPS no Xeon Broadwell/RTX 5060 é inferida dos testes WARP.

## Build e pacote

Pré-requisitos: Windows x64, Rust 1.98.1, Visual Studio 2022 com ferramentas C++ e Windows SDK, CMake, PowerShell 7 e Python x64.

```powershell
.\build-windows.ps1 -RunSelfTest -Warp
```

O build local também aceita LLVM/clang-cl com Ninja e um SDK/CRT x64 no layout xwin. Coloque `clang-cl.exe`, `lld-link.exe`, CMake, Ninja e Python no PATH do processo e informe as pastas explicitamente:

```powershell
.\build-windows.ps1 -Toolchain ClangCL -SdkRoot "$env:USERPROFILE\.xwin" -CrtDirectory "$env:SystemRoot\System32" -RunSelfTest
```

O diretório de CRT fornece somente as DLLs Release realmente importadas, cuja assinatura Microsoft e arquitetura x64 são verificadas. O script restaura as variáveis de compilação ao terminar. O Actions continua usando Visual Studio 2022.

Execute `git lfs pull --include=build-deps/rust-vendor.zip` após clonar para obter o arquivo público de dependências Rust.

O script resolve dependências, compila libHttpClient e Rust/C++ em Release, roda testes, verifica e cria:

- `dist/Windows-x64.zip`
- `dist/SHA256SUMS.txt`

O ZIP contém o runtime, DLLs oficiais necessárias, licenças e checksums internos. Não contém o executável original, os recursos do jogo, shaders de outros ports ou dumps. Os SDKs, `Cargo.lock`, `spec/` e `tools/` permanecem no repositório; o checkout CI é completo. Nenhum executável original é necessário para estes testes. O repositório contém somente os metadados dos dois executáveis em `spec/engine-executables.json`; o segundo é identificado como modificado, sem equivalência presumida com o original.

O Actions usa `windows-2022` com o gerador CMake **Visual Studio 17 2022**. Publica uma **prerelease de desenvolvimento por commit** somente após passar os gates. A página de cada execução fornece a evidência dessa versão específica; o texto deste README não substitui uma execução concluída.

## Configurações existentes

`src/graphics/settings.rs`, `config/game/controls.ini` e `config/game/options.ini` permanecem preservados. O teste explícito de apresentação mantém o menu Win32 F10 e a leitura de desempenho F3. As opções de upscaling, texturas, frame generation, Reflex, TAA e motion blur continuam preferências; sua presença no menu não significa integração desses efeitos ao motor. O estado de teclado, foco e menu pertence a cada janela, e o encerramento aguarda a liberação do renderer antes de destruir o HWND.

## Uso

Extraia o pacote validado na pasta escolhida, como `C:\Games\GTA VI`, preservando o subdiretório `D3D12/`. Para instalação pelo script, use explicitamente `-Install -GameDir`; o build comum não altera a instalação do jogo.

```powershell
.\hivorbuild.exe --mode self-test --warp
.\hivorbuild.exe --mode self-test
.\hivorbuild.exe --mode inspect --exe "C:\Games\game_scarlett_master.exe"
.\hivorbuild.exe --mode probe-load --exe "C:\Games\game_scarlett_master.exe"
.\hivorbuild.exe --mode launch --dry-run --game-dir "C:\Games\GTA VI" --exe "C:\Games\game_scarlett_master.exe"
```

`self-test` valida componentes desktop. DirectStorage/HTTP ausentes ou resultados incorretos falham o teste. Sem endpoint de áudio, a verificação física é marcada **SKIP**; inicialização de XAudio2 ou polling de controles não são comprovação de som audível ou entrada física. `probe-load`/`--dry-run` não executam o motor. `dx12-smoke` permanece um teste explícito de apresentação, não um jogo nem modo padrão.

O inventário independente exige o executável original e os 79 arquivos RPF/TTPF registrados; a DLL Bink modificada não é uma entrada válida. O original pode ficar fora da pasta dos recursos:

```powershell
python.exe tools/game_install.py verify "C:\Games\GTA VI" --original "C:\Games\game_scarlett_master.exe"
```

Essa verificação compara tamanho, cabeçalho e hashes amostrais dos arquivos de recursos, além do SHA-256 completo do original. Não decodifica os recursos nem demonstra compatibilidade do motor. Um `--original` inválido falha sem escolher outro executável silenciosamente.

O script executa o self-test com um monitor Windows que registra exceção, parâmetros de fast-fail, módulo e pilha no terminal. Mantém o resultado real do processo e o timeout, sem criar dumps. As DLLs DirectStorage precisam ficar junto do executável, conforme o mecanismo de localização do loader oficial.

`--version` informa a versão do HivorBuild. `--check-startup` verifica o hash original e os contratos de inicialização e retorna erro enquanto contratos obrigatórios estiverem ausentes. Dois cliques executam a verificação de integração e mostram um único erro legível quando faltam dependências/contratos. Modos CLI não abrem diálogos modais de erro.

O nome do produto e do executável foi sincronizado com a versão do projeto no PC: `HivorBuild` / `hivorbuild.exe`. O modo `launch` verifica a identidade do original, resolve suas dependências e usa a criação normal de processo do Windows; não chama a entrada PE como uma função dentro do launcher. A validação do hospedeiro usa um executável próprio para conferir identidade do módulo principal, TLS estático em duas threads, diretório de trabalho e propagação do código de saída. Os contratos de console pendentes continuam impedindo a execução do original.

## O que falta para o motor original

- Contratos autorizados de D3D12.X/ID3D12DeviceX, XMem/XALLOC e hooks, XG/tiling, XboxBvhBuilder, XCRDAPI/IDStorageFactoryX, DSP/áudio e interfaces GameInput/GDK na versão importada pelo motor.
- Conectar implementações compatíveis das dependências originais ao hospedeiro de processo Windows. Endereços de funções e recursos alocados dentro do launcher não atendem automaticamente os imports do processo filho. O Windows administra identidade do processo, TLS e load configuration; o suporte do motor ainda depende dos seus contratos reais.
- Decodificação documentada/autorizada dos recursos originais, shaders, texturas e geometria. `9FPR` e `RDS5` são apenas cabeçalhos observados.
- Vídeo Bink com SDK/licença adequados e equivalência comprovada das interfaces; uma `bink2w64.dll` com imports independentes não comprova essa equivalência.
- FidelityFX: conectar os recursos e a cadência reais do motor ao provider desktop; comprovar os contratos das chamadas originais. O teste FSR desktop não demonstra upscaling, frame generation ou denoising ativos no jogo.
- Completar a renderização de geometria e os pipelines/shaders do motor, a integração completa de GameInput, áudio espacial e sincronização audiovisual. A implementação desktop atual não cobre essas funcionalidades.
- Execução autorizada no hardware real para validar água, terreno, vegetação, iluminação, LOD, áudio, entrada, estabilidade e frametime. WARP e testes sintéticos não fornecem essa evidência.

Não há porcentagem de conclusão nem alegação de port jogável. Esses requisitos não impedem o desenvolvimento e os testes dos componentes desktop independentes.

## Referências técnicas

- [D3D12 command allocator e sincronização](https://learn.microsoft.com/windows/win32/api/d3d12/nf-d3d12-id3d12commandallocator-reset)
- [DirectXTex: criação e upload de texturas](https://github.com/microsoft/DirectXTex/wiki/CreateTexture)
- [DirectStorage oficial](https://github.com/microsoft/DirectStorage)
- [XAudio2: submissão e vida útil de buffers](https://learn.microsoft.com/windows/win32/api/xaudio2/nf-xaudio2-ixaudio2sourcevoice-submitsourcebuffer)
- [Formato PE/COFF](https://learn.microsoft.com/windows/win32/debug/pe-format)

Licenças e commits upstream: `THIRD_PARTY_NOTICES.txt`. As extensões locais de retenção de heaps em D3D12MemoryAllocator foram preservadas e identificadas como modificações do projeto. O código próprio mantém a licença existente em `LICENSE`.


### Public GDK contracts: local development

The public Microsoft GDK PC 2410.5.1966 package identifies the v0
GameInputCreate import as ordinal 1 in its GameInput.lib. HivorBuild
also requires the installed Windows ordinal to match the named factory.
Microsoft documents the legacy GameInput API and its version compatibility.

The independent libHttpClient.GDK.dll is an entry-free PE forwarder for
the 38 required names shared by the MIT libHttpClient Win32 and GDK
export definitions. The actual calls, handles and async work are owned by
the pinned, compiled libHttpClient.dll. It is not Microsoft's signed
GDK redistributable. The local GDK-header contract probe uses the SDK's
public declarations and provider-owned queues; it does not establish
compatibility with a foreign engine-owned XAsync block or private console
trace ABI. The original-engine execution gate therefore remains in place.

The SDK is a local compiler input, obtained from the official NuGet package
Microsoft.GDK.PC (2410.5.1966) under its terms. No GDK SDK binaries or
proprietary game files are added to this repository or release.


### Native XMem allocation-hook validation (development-only)

native/xmem_bridge contains four independent x64 entry points for the
public allocation pair and the executable's exported two-slot allocation
hooks. Its two source-built Windows EXEs test real LoadLibrary/GetProcAddress,
callback arguments, zero-fill, alignment, and corresponding frees. The
module intentionally does not ship with the game: physical page mapping,
GPU-visible allocations and the remaining imported functions must be
implemented and validated before the engine can load it.
