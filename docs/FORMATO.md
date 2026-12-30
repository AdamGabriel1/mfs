# Formato do arquivo contêiner MFS1

Este documento especifica o formato binário do arquivo contêiner (por
exemplo `dados.mfs`). É a referência para implementar leitores de terceiros.

## Visão geral

- O contêiner é um arquivo comum, dividido em **blocos fixos de 4096 bytes**.
- O **bloco 0** é o cabeçalho (64 bytes, resto do bloco zerado).
- Os blocos de dados são **conteúdo bruto**, sem cabeçalho próprio: o que está
  em cada bloco é decidido pelo índice.
- O **índice** é um documento JSON gravado em uma cadeia de blocos apontada
  pelo cabeçalho.
- Todos os inteiros multi-byte estão em **little-endian**.

Layout geral:

```
bloco 0   ┌──────────────────────────────┐
          │ cabeçalho (64 bytes)          │
          ├──────────────────────────────┤
bloco 1.. │ índice (cadeia) e/ou dados   │
bloco N-1 │ livres podem ter dados antigos│
          └──────────────────────────────┘
```

## Cabeçalho (bloco 0, 64 bytes)

| offset | tamanho | campo                  | valor                                             |
|--------|---------|------------------------|---------------------------------------------------|
| 0      | 4       | magic                  | ASCII `MFS1`                                      |
| 4      | 2       | versão do formato      | `uint16`: 1 a 4 (ver seção Versões)                |
| 6      | 4       | tamanho do bloco       | `uint32`, sempre 4096 nesta versão                |
| 10     | 8       | posição do índice      | `uint64`, número do primeiro bloco da cadeia      |
| 18     | 8       | total de blocos       | `uint64`, inclui o bloco 0                        |
| 26     | 14      | reservado             | zeros                                             |
| 40     | 8       | checksum do cabeçalho | 8 primeiros bytes do SHA-256 dos bytes 0..39      |
| 48     | 16      | salt (versões 3 e 4)   | zeros = sem criptografia; não zero = cifrado     |

Sobre o checksum: o hash cobre os primeiros **40 bytes** do cabeçalho e são
guardados apenas **os 8 primeiros bytes do SHA-256**. Isso não é à prova de
colisão — é uma detecção rápida de corrupção acidental, não um mecanismo
criptográfico. A decisão está documentada em `docs/DECISOES.md`. O salt
(bytes 48..63) fica fora do checksum: a integridade dele é garantida
indiretamente pela tag AEAD dos blocos (salt alterado = chave errada = tag
que não confere).

## Criptografia por bloco (versão 4)

Contêiner com salt não zero é criptografado:

- Chave: AES-256, derivada da senha com PBKDF2-HMAC-SHA256 (210.000
  iterações; MFS_ITERACOES reduz em testes) sobre o salt do cabeçalho.
- Layout de cada **bloco cifrado** (dados e, na versão 4, blocos da cadeia
  do índice): nonce aleatório de 12 bytes + ciphertext + tag GCM de 16
  bytes, totalizando os 4096 bytes do bloco. A capacidade útil de dados é
  **4068** bytes (4096 − 12 − 16).
- O nonce é gerado com `crypto/rand` **a cada selagem**: reescrever o mesmo
  bloco produz nonce (e bloco) distinto. Reutilizar nonce sob a mesma chave
  vaza o XOR dos claros e compromete a chave de autenticação GCM — o
  formato da versão 3 fazia exatamente isso e por isso não é mais escrito.
- O cabeçalho fica **em claro** (inclusive o salt). Em contêiner cifrado da
  versão 4, os blocos da cadeia do índice também são selados no mesmo
  layout; o ponteiro para o próximo bloco fica dentro do payload cifrado.
  Contêiner sem senha mantém o índice em claro.
- Corrupção de byte em bloco cifrado é detectada pela tag AEAD (erro
  `senha incorreta ou contêiner corrompido`) antes mesmo do SHA-256.

A senha vem da variável de ambiente MFS_SENHA ou de prompt no terminal —
nunca de argumento de linha de comando.

### Capacidades úteis por formato

| formato            | dados | JSON do índice por bloco |
|--------------------|-------|--------------------------|
| v1/v2/v3 sem cifra | 4096  | 4088                     |
| v3 cifrado (só leitura) | 4080 | 4088 (índice em claro) |
| v4 cifrado         | 4068  | 4060                     |

### Versão 3 cifrada: somente leitura

Contêiner cifrado versão 3 é legível (o nonce determinístico
salt[:4] + número do bloco decifra os dados), mas **qualquer escrita é
recusada** com o erro "contêiner cifrado da versão 3 tem nonce reutilizado:
extraia os arquivos e recrie o contêiner". Para migrar: extraia os arquivos
com a senha, crie um contêiner novo (já sai na versão 4) e adicione-os de
volta. Não existe conversão automática.

O tamanho de arquivo esperado é `total de blocos × 4096`. Aberturas que
encontrem arquivo menor são recusadas.

Regras adicionais validadas na abertura:

- a posição do índice deve estar entre 1 e total de blocos − 1 (o bloco 0 é
  o cabeçalho, então o índice nunca pode ocupá-lo);
- total de blocos ≥ 2 (cabeçalho + índice);
- a versão deve estar entre 1 e 4 e o tamanho de bloco deve ser 4096.

Blocos liberados por `remover` ou `--substituir` **não são apagados**: o
conteúdo antigo fica no arquivo até o bloco ser reutilizado.

## Cadeia de blocos do índice

O índice é serializado em JSON e distribuído em blocos encadeados. Em
contêiner **sem cifra** (e nas versões 1 a 3, que sempre têm índice claro),
cada bloco da cadeia usa:

| offset | tamanho | conteúdo                                              |
|--------|---------|-------------------------------------------------------|
| 0      | 4088     | fragmento do JSON (payload)                           |
| 4088   | 8        | `uint64` com o número do próximo bloco (0 = fim)      |

Em contêiner **cifrado da versão 4**, cada bloco da cadeia é selado com
AES-GCM no layout de bloco cifrado: nonce aleatório + ciphertext + tag. O
payload decifrado (4068 bytes) usa os mesmos 8 bytes finais para o ponteiro
do próximo bloco — ou seja, 4060 bytes de JSON por bloco. Sem a senha, o
índice é ilegível (e caminhos/tamanhos não aparecem em claro no arquivo).

O cabeçalho aponta o primeiro bloco; a cadeia termina quando o ponteiro de
próximo vale 0. O último bloco completa o payload com zeros no fim — o
leitor corta os bytes nulos finais, o que é seguro porque JSON nunca contém
byte nulo. Um ponteiro para bloco fora do intervalo ou um ciclo torna o
índice inválido.

## JSON do índice

```json
{
  "entradas": [
    {
      "caminho": "/docs/a.txt",
      "tamanho": 5000,
      "blocos": [2, 3],
      "sha256": "…hex…",
      "modificado": "2026-01-02T15:04:05Z"
    },
    {
      "caminho": "/notas/b.txt",
      "tamanho": 11,
      "blocos": [2],
      "deslocamento": 4085,
      "sha256": "…hex…",
      "modificado": "2026-01-02T15:05:00Z"
    }
  ],
  "livres": [4, 5, 6]
}
```

- `caminho`: UTF-8, começa com `/`, sem `..`, sem barra duplicada ou final,
  sem byte nulo. É apenas uma chave plana — não existe hierarquia real de
  diretórios.
- `tamanho`: tamanho em bytes do conteúdo.
- `blocos`: números dos blocos que guardam o conteúdo, em ordem. O conteúdo é
  a concatenação desses blocos truncada em `tamanho` bytes. Arquivo vazio tem
  lista de blocos vazia.
- `deslocamento` (opcional, versão 2): empacotamento de arquivos pequenos.
  Bytes dentro do primeiro (e único) bloco onde o conteúdo começa. Presente
  apenas em entradas de bloco único cujo conteúdo cabe a partir do
  deslocamento; ausente ou zero significa blocos exclusivos clássicos.
  Vários arquivos pequenos podem compartilhar o mesmo bloco, cada um com seu
  deslocamento. Entradas com múltiplos blocos têm blocos dedicados e
  deslocamento zero.
- `sha256`: SHA-256 do conteúdo completo, em hexadecimal minúsculo.
- `modificado`: data de inclusão (RFC 3339). Serve apenas à listagem e não
  entra no cálculo de integridade.
- `livres`: números dos blocos que não pertencem a nenhuma entrada e não
  fazem parte da cadeia do índice.

Invariante de alocação: cada bloco de 1 a total−1 pertence a exatamente um
destes três conjuntos — blocos de alguma entrada, cadeia do índice, ou lista
de livres. Blocos de entradas podem ser compartilhados (empacotamento),
desde que os intervalos de bytes de cada entrada no bloco não se sobreponham.
O comando `verificar` confirma essas duas invariantes.

## Escrita segura

Versão 2 (corrente): toda alteração de contêiner existente usa um journal
(write-ahead log) — arquivo-irmão `<contêiner>.journal`. A sequência é:

1. gravar no journal os blocos pretendidos (um registro por bloco);
2. `Sync` do journal;
3. gravar o marcador de conclusão `MFSJCOMT` e sincronizar de novo;
4. aplicar os blocos no contêiner e sincronizá-lo;
5. remover o journal e sincronizar o diretório (quando o sistema permitir).

Queda antes do passo 3: o journal não tem marcador, é descartado na próxima
abertura — o contêiner permanece no estado anterior. Queda do passo 3 em
diante: a recuperação refaz as escritas (idempotente) e remove o journal —
o contêiner chega ao estado novo. Em nenhum caso fica estado misto.

### Formato do journal

| offset | tamanho | conteúdo |
|--------|---------|----------|
| 0      | 4       | magic `MFSJ` |
| 4      | 2       | versão do journal, `uint16`, 1 |
| 6      | 4       | tamanho de bloco do contêiner, `uint32` |
| 10     | 6       | reservado (zeros) |
| 16     | —       | registros: número do bloco `uint64` + bloco completo |
| fim    | 8       | marcador de conclusão ASCII `MFSJCOMT` |

A criação de contêiner novo mantém arquivo temporário + rename atômico: o
arquivo não existia antes, então o rename é a transição inteira.

## Versões

A versão do formato está no próprio arquivo (campo do cabeçalho). Versões
1 a 4 são legíveis:

- **1**: formato original (cópia integral na escrita).
- **2**: journal na escrita e empacotamento de arquivos pequenos
  (`deslocamento` na entrada).
- **3**: criptografia por bloco com nonce determinístico — **somente
  leitura** quando cifrado (ver seção acima); sem cifra, escrita normal.
- **4**: nonce aleatório por selagem e índice cifrado — versão corrente.

Contêineres não cifrados das versões 1 a 3 são atualizados para a versão
corrente na primeira alteração (só o campo de versão muda; sem senha
definida, o salt permanece zero e o contêiner segue sem criptografia);
entradas sem `deslocamento` continuam com o comportamento clássico de
blocos exclusivos. Contêiner cifrado da versão 3 nunca é atualizado
automaticamente: a escrita é recusada e a migração é manual (extrair e
recriar). Um leitor que encontrar versão fora do intervalo suportado
recusa a abertura com erro claro, em vez de tentar interpretar o que não
conhece.
