# Registro de decisões

Decisões de projeto do mfs e o que motivou cada uma.

## Tamanho de bloco fixo: 4096 bytes

Coincide com o tamanho de página mais comum e com o bloco de disco clássico,
o que torna os números fáceis de raciocinar quando o assunto é alocação.
Arquivos pequenos são empacotados (ver abaixo) para reduzir o desperdício, e
arquivos enormes precisam de listas longas de blocos no índice. Um bloco
variável traria fragmentação e complexidade sem caber no objetivo do
projeto: estudar alocação de forma transparente.

## Índice em JSON

O índice é serializado em JSON (indentado) em vez de um formato binário
compacto. Motivo: **legível e fácil de depurar** — abrir o contêiner com um
editor e ver caminhos, blocos e hashes poupa horas durante o
desenvolvimento, e o `jq` examina o estado do contêiner num pipeline.

Custos assumidos:

- o índice cresce linearmente com a quantidade de arquivos (não é adequado
  a milhões de entradas);
- toda alteração regrava o índice inteiro;
- os números de bloco ficam verbosos (um bloco por número, em decimal).

## Cabeçalho: checksum de 8 bytes

Guardamos apenas os 8 primeiros bytes do SHA-256 dos primeiros 40 bytes do
cabeçalho. Detecta corrupção e edição acidental; não resiste a um adversário
que recalcula o hash. Para o objetivo do projeto é suficiente, e o
tamanho fixo mantém o cabeçalho em 64 bytes.

## Gravação segura: journal (write-ahead log)

Toda alteração de contêiner existente registra os blocos pretendidos no
journal-irmão `<contêiner>.journal`, grava um marcador de conclusão durável,
aplica os blocos no contêiner e remove o journal. A recuperação na abertura
(`gravacao.Recover`) refaz journal com marcador e descarta journal sem marcador —
o contêiner nunca fica em estado misto.

Histórico: o MVP usava cópia integral do arquivo a cada escrita, marcada
como *shortcut: copia o arquivo inteiro a cada escrita, melhorar com
journal*. Foi exatamente o que a versão 2 do formato implementou; o custo
por escrita caiu de O(tamanho do contêiner) para O(bytes alterados).

O índice inteiro continua regravado a cada operação (via journal, sem cópia
integral) — parte dele cabe à decisão do JSON.

## Conteúdo carregado por blocos, índice inteiro em memória

Os arquivos são lidos e gravados bloco a bloco, sem carregar o conteúdo na
memória. O índice, por ser JSON, é materializado inteiro em memória a cada
operação — aceitável no MVP e coerente com a decisão do JSON.

## Campo `modificado` nas entradas

A especificação das entradas pedia caminho, tamanho, blocos e hash; a
listagem pedia data. O campo `modificado` (data de inclusão, RFC 3339)
resolve a listagem sem inventar estrutura extra. Não entra no cálculo de
integridade.

## Lista de livres como conjunto de números

Sem bitmap nem lista encadeada dentro do contêiner: a lista de livres é só
um array JSON. Duplas ou sobreposições são fáceis de detectar em `verificar`,
que é exatamente o exercício de integridade que o projeto quer propor.

## Sem concorrência

Não há trava de arquivo nem múltiplos processos concorrentes: o projeto é
para estudo, de processo único. Duas instâncias rodando ao mesmo tempo sobre
o mesmo contêiner disputariam a última gravação (a gravação segura protege a
consistência do arquivo, não a perda lógica de operações).

## Caminhos planos

Caminhos parecem caminhos (`/docs/a.txt`), mas são chaves planas: não há
diretórios reais, e o pai de um caminho não precisa existir. Simplicidade:
o objetivo é estudar alocação de blocos, não hierarquia de nomes.

## extrair sobrescreve o destino sem avisar

`extrair` grava a saída com rename atômico sobre o caminho pedido: se o
arquivo de destino já existe, é **substituído sem aviso**. Decisão
deliberadamente mantida (a revisão da fase 0 pediu só documentação, sem mudar
comportamento). Quem precisa preservar um destino existente deve conferir
antes de chamar. Um sinal tipo `--no-substituir` é candidato natural de
versão futura.

## Journal incompleto é descartado

Sem o marcador alinhado ao fim de um registro, o contêiner nunca foi tocado:
o journal truncado ou zerado é apagado na abertura. Um arquivo `.journal` que
não é do mfs não é apagado. `criar --forcar` elimina o journal antigo para
que ele não seja aplicado sobre o contêiner novo.

## Empacotamento de arquivos pequenos: append no fim do bloco

Arquivos que cabem em um bloco são empacotados: a cauda de um novo arquivo
pequeno vai para o fim do uso atual de um bloco já ocupado por outros
pequenos, com deslocamento registrado na entrada. Determinístico: escolhe
o menor número de bloco que couber.

**shortcut: empacotamento é append no fim do maior uso do bloco; buracos
deixados por remoção no meio do bloco não são reaproveitados, melhorar com
contabilidade de intervalos livres por bloco.**

Arquivos maiores que um bloco têm blocos dedicados (a cauda parcial do
último bloco não é empacotada): manter a alocação de grandes simples
compensa o desperdício de uma cauda isolada.

Remover um arquivo empacotado não devolve o bloco à lista de livres se
outra entrada ainda o usa: o espaço vira buraco no bloco (ver shortcut
acima).

## Criptografia por bloco: AES-256-GCM, PBKDF2 da biblioteca padrão

Contêiner com senha (MFS_SENHA no criar) nasce criptografado: salt aleatório
de 16 bytes no cabeçalho, chave AES-256 derivada por
PBKDF2-HMAC-SHA256 (210.000 iterações — MFS_ITERACOES reduz em testes,
nunca em uso real), blocos selados com AES-GCM.

- **Nonce aleatório por selagem** (crypto/rand, guardado no início do
  bloco): a versão 3 usava nonce determinístico salt[:4]+número do bloco,
  e isso é reutilização de nonce — cada reescrita do mesmo bloco usava a
  mesma chave e o mesmo nonce com conteúdo diferente, o que vaza o XOR
  dos claros e expõe a chave de autenticação GCM. Por isso a versão 4
  gera nonce novo a cada selagem (12 bytes no bloco; capacidade útil de
  dados cai de 4080 para 4068) e a versão 3 cifrada não é mais escrita.
- **Índice cifrado na versão 4**: a cadeia do índice também é selada —
  caminhos, tamanhos e hashes não aparecem em claro no arquivo (o
  contêiner sem senha mantém o índice em claro, como sempre teve). O
  ponteiro para o próximo bloco da cadeia fica dentro do payload cifrado;
  o JSON por bloco cai de 4088 para 4060 bytes. `verificar` sem senha em
  contêiner cifrado não roda — coerente com o alvo de sigilo.
- **v3 não é mais escrito, e não há conversão automática**: reescrever
  blocos v3 perpetuaria a reutilização de nonce. A leitura v3 continua
  para migração manual (extrair os arquivos e recriar o contêiner, já em
  v4) — mensagem de erro guia exatamente isso.
- **PBKDF2 da biblioteca padrão** (crypto/pbkdf2) em vez de
  golang.org/x/crypto: exige Go 1.24, atualizado no go.mod e no CI — o
  projeto continua cumprindo a promessa de só biblioteca padrão.
- **Senha de MFS_SENHA ou prompt**, nunca de argumento de linha de comando
  (apareceria no histórico e na lista de processos). O prompt da
  biblioteca padrão não oculta a digitação; para sigilo, MFS_SENHA.
- Capacidade útil por bloco: dados 4068, JSON do índice 4060 — a
  alocação/empacotamento consideram ambos.

## O que ficaria para versões futuras

- ~~journal (write-ahead log) no lugar da cópia integral por escrita~~ —
  implementado;
- ~~compactação de blocos por entrada (arquivos pequenos compartilham
  bloco)~~ — implementado como empacotamento com deslocamento;
- índice binário ou particionado para escalar em quantidade de arquivos;
- bitmap de alocação em disco;
- trava de arquivo para concorrência.
