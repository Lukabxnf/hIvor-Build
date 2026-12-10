# Regras do projeto

- Implementação independente: não importar LARP, outros ports ou código proprietário do jogo.
- Trabalhar apenas com código próprio e APIs públicas documentadas. Não contornar DRM, licenciamento ou controles de acesso.
- Alvo Windows x64, Rust stable e DirectX 12 para a futura camada gráfica. Usar dependências somente quando justificadas.
- Nao incluir DLLs, recursos do jogo, caches, dumps, credenciais ou builds no Git. A referencia existente em inputs/game_scarlett_master.exe e rastreada via Git LFS; nao adicionar ou redistribuir outros executaveis ou recursos proprietarios sem autorizacao.
- Priorizar dependencias tecnicamente necessarias, independentemente do tamanho. Evitar apenas duplicacoes, caches, backups e arquivos sem utilidade tecnica.
- Organizar subsistemas quando implementados: plataforma, gráficos, memória, streaming, áudio e entrada. Não criar stubs que fingem sucesso.
- Desenvolver com testes sintéticos e interfaces documentadas. Não declarar compatibilidade ou desempenho sem evidência de execução.
- Não substituir arquivos da instalação existente sem uma build validada e autorização explícita.

## Referencias publicas de ABI

- reference/sdk/DirectStorage: headers oficiais MIT do pacote Microsoft.Direct3D.DirectStorage 1.4.0, https://www.nuget.org/packages/Microsoft.Direct3D.DirectStorage/1.4.0. Use dstorage.h e dstorageerr.h para as interfaces desktop.
- reference/sdk/libHttpClient: headers publicos MIT do repositorio https://github.com/microsoft/libHttpClient/tree/f6e56ea1c1c93ea52fb98320a941e519642d0058/Include, com licenca original. Use as assinaturas, tipos e contratos assincronos oficiais.
- reference/sdk/FidelityFX: headers publicos de API e DX12 do repositorio https://github.com/GPUOpen-LibrariesAndSDKs/FidelityFX-SDK/tree/7539ae8b6568ad29ed78a753404351daf3b5cca7/Kits/FidelityFX/api/include, com avisos de licenca preservados.
- Esses headers sao referencias oficiais de PC, nao comprovacao de equivalencia com ABI proprietaria de console. Nao inventar layouts, IIDs, assinaturas ou compatibilidade. Interfaces exclusivas de console exigem documentacao autorizada.
- Os arquivos bink2w64.dll e libHttpClient.Windows.dll da instalacao anterior importam gta6_runtime.dll. Nao usar essas versoes como dependencias da implementacao independente.
- Obter SDKs e redistribuiveis dos fornecedores oficiais. Nao incluir DLLs, pacotes inteiros ou recursos do jogo no Git. Nao carregar bibliotecas de outros ports.

## Codigo-fonte oficial adicional

- DirectX-Headers: https://github.com/microsoft/DirectX-Headers/tree/bd514ce9b0c3504610e27a5d51a2f9c31063c281. Headers e implementacoes auxiliares oficiais D3D12, IDL, GUIDs, layouts, helpers e testes.
- libHttpClient: https://github.com/microsoft/libHttpClient/tree/f6e56ea1c1c93ea52fb98320a941e519642d0058. Codigo-fonte publico e arquivos de build, incluindo backend Win32, operacoes assincronas e testes, na mesma pasta dos headers existentes. Obter dependencias externas pelo processo oficial de build.
- DirectStorage: https://github.com/microsoft/DirectStorage/tree/1a68f632f0c88cb69d393b02343d0f5bddc932a7. Exemplos de fila, leitura, descompressao de GPU, GDeflate e zstd em reference/sdk/DirectStorage/samples-source, alem dos headers oficiais existentes.
- FidelityFX: https://github.com/GPUOpen-LibrariesAndSDKs/FidelityFX-SDK/tree/7539ae8b6568ad29ed78a753404351daf3b5cca7/Kits/FidelityFX. Codigo-fonte MIT disponivel da API, backend DX12 e efeitos relacionados. Os headers agora seguem api/include para manter includes relativos originais. Binarios e arquivos sem permissao explicita de redistribuicao de fonte nao foram incluidos.
- Usar essas implementacoes e testes upstream ao projetar componentes desktop. Estas pastas sao referencias de fonte, nao integracao ja compilada: seguir builds upstream e verificar versoes, dependencias e licencas antes de integrar. Nao confundir compatibilidade desktop com ABI exclusiva do Xbox.
- GDK publico para PC: https://github.com/microsoft/GDK. O GDKX de console requer acesso autorizado; nao substituir documentacao faltante por estruturas inventadas.

## Referencias adicionais de texturas e memoria D3D12

- reference/sdk/DirectXTex: https://github.com/microsoft/DirectXTex/tree/6c491a1b7d80f028bf8e75902918b03e0bd98ed6. Codigo publico MIT para formatos DXGI, DDS, mipmaps, conversoes e compressao de texturas desktop, com fontes e arquivos de build.
- reference/sdk/DirectXMath: https://github.com/microsoft/DirectXMath/tree/df93130cf34b844ade7edd47998ed57884369176. Codigo publico MIT e dependencias matematicas de referencia; use quando necessario, incluindo suporte ao DirectXTex.
- reference/sdk/D3D12MemoryAllocator: https://github.com/GPUOpen-LibrariesAndSDKs/D3D12MemoryAllocator/tree/effc7adce42a12b4fec956826baaff19d7e26b19. Implementacao MIT para heaps, alinhamento, alocacao de recursos e orcamentos de memoria D3D12.
- Sao implementacoes desktop publicas, nao especificacoes dos layouts privados de console. Nao tratar conversao DDS, compressao BCn ou um alocador D3D12 como comprovacao de compatibilidade com XG, XMem ou formatos proprietarios.
- spec/windows-preflight.json foi regenerado com a instalacao real. Inclui verificacao de quatro bytes iniciais dos 79 recursos, metadados PE, hashes de binarios e a nova libHttpClient.dll com 38/38 exportacoes estaticas correspondentes. Isso nao valida a ABI nem a execucao do motor.
- No GitHub Actions, manter a imagem windows-2022 enquanto o gerador CMake for Visual Studio 17 2022; alterar ambos conjuntamente se migrar o toolchain.

## Dependencias oficiais verificadas e isolamento do port anterior

- O projeto e uma implementacao independente do zero. A jogabilidade do port anterior nao valida a arquitetura nova. Nao copiar, reaproveitar ou depender do codigo, runtime, executaveis modificados, shaders de substituicao, arquivos .views/.interface ou configuracoes especificas do LARP ou de outros ports. O material antigo nao constitui uma base de implementacao.
- Obter as dependencias desktop diretamente dos distribuidores oficiais. A verificacao de 10/12/2026 confirmou igualdade byte por byte dos quatro arquivos locais abaixo com os respectivos pacotes NuGet oficiais; isso identifica os componentes publicos de uso geral, mas nao valida sua integracao ou o comportamento do motor.
- Microsoft.Direct3D.D3D12 1.620.2: https://www.nuget.org/packages/Microsoft.Direct3D.D3D12/1.620.2
  - SHA-256 do pacote: 70489669c2bbeaf318b62d72b0ac3e753d521387bfc848c9763791c4e920bfcc
  - build/native/bin/x64/D3D12Core.dll (SHA-256 70a6d47d335b4a15180544c01a35b84474522a369dc582d85fe057313a3aeaa0)
  - build/native/bin/x64/d3d12SDKLayers.dll (SHA-256 3140822f550003d322b0a0681e0c40af7364c561296a1d7eeb96b3258c9cd32d; camada de diagnostico, nao obrigatoria em Release)
- Microsoft.Direct3D.DirectStorage 1.4.0: https://www.nuget.org/packages/Microsoft.Direct3D.DirectStorage/1.4.0
  - SHA-256 do pacote: 0838e7f71b14acfbd1ac7ecc5e943f6c95e4f4e679e8a67f8ff6e7c102414321
  - native/bin/x64/dstorage.dll (SHA-256 7f8d110fff4aaba15ba50135daf0584faa098942dc24f5853abfc66bd617e19d)
  - native/bin/x64/dstoragecore.dll (SHA-256 7a5d3c9b5dee9ac9ac10af6761f5bb46b498f57c45b87bfa50aaf95210490cd8)
- As duas bibliotecas sao dependencias reais referenciadas pelo codigo atual: src/graphics/d3d12_win.rs, src/streaming/mod.rs e native/sdk_bridge.cpp. Use as licencas LICENSE.txt e LICENSE-CODE.txt dos pacotes conforme aplicavel e verifique a compatibilidade das versoes dos headers. Nao adicione copias dos binarios da instalacao ao Git.
- libHttpClient.dll deve ser compilada a partir das fontes oficiais ja presentes em reference/sdk/libHttpClient. bink2w64.dll e libHttpClient.Windows.dll do port antigo nao sao dependencias aprovadas; bink2w64.dll oficial exige licenciamento adequado.
- dxcompiler.dll, dxil.dll, SDL3.dll e bibliotecas Streamline/DLSS nao sao dependencias diretas identificadas no codigo atual. So incluir suas fontes ou pacotes oficiais se a implementacao independente justificar sua necessidade, com testes de integracao. Nao adicionar por volume.
- DirectXTex, DirectXMath e D3D12MemoryAllocator sao fontes publicas de referencia, ainda nao comprovadas como integradas ao runtime. Nao tratar quantidade de arquivos como evidencia de funcionalidade.
## Updated architecture decision: source integration requested by owner

The 2026-12-10 owner request supersedes the earlier prohibition on using open
source MiniXS/LARP code. The local hIvor 0.2.0 build may link the pinned
GPL-3.0-or-later MiniXS source library in-process. Preserve its license and
NOTICE. The root executable owns dispatch and uses our existing official
SDKs; no MiniXS.exe or old-port DLL is a required dependency. Do not
import proprietary game resources, unauthorized tables or access-control
bypasses. Do not claim the imported code is independently authored.
The unlicensed BCPack table is deliberately excluded; its decoder must
report unavailable rather than fabricate results. Do not publish a combined
release without GPL corresponding source and permitted redistributables.

## Build snapshot policy

Use a full Git checkout and the pinned vendor/SDK manifest. Do not replace it
with an import truncated at 1,000 files. No web preview, Node.js or unrelated
services. Use licensed public SDKs and synthetic tests. Do not add game
executables, archives, unlicensed data, generated binaries or credentials to
this repository. For permitted large build inputs use Git LFS and check the
owner's storage quota. Maintain corresponding source and notices.
