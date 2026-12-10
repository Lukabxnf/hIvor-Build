# hIvor: convenções do port próprio

- Desenvolver somente a implementação nativa própria para Windows x64,
  Rust, C++20, DirectX 12 e serviços oficiais.
- Não importar ou criar dependência de MiniXS/LARP ou outros ports.
- Não restaurar a árvore de runtime removida.
- Preservar os valores das configurações gráficas e dos controles já existentes,
  reimplementando a UI no próprio port.
- Não publicar executáveis do jogo, arquivos RPF/TTPF, texturas, áudio,
  chaves, credenciais ou componentes proprietários sem direitos de distribuição.
- Os dois executáveis identificados devem ser analisados separadamente:
  game_scarlett_master.exe é a referência original; GTA6_Native.exe
  é um candidato modificado, não certificado como segundo original.
- O contrato de importações e as APIs devem ser implementados e validados,
  sem substituir implementações incompletas por falsas garantias.
- Usar somente as fontes oficiais em reference/sdk e dependências Rust verificadas.
- Não criar backups, cópias de projeto ou diretórios de artefatos desnecessários.
- Fazer testes automatizados e teste de inicialização antes de declarar
  funcionamento real do jogo.
