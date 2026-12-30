# mfs — mini file system

Um mini sistema de arquivos guardado dentro de **um único arquivo binário**
(por exemplo `dados.mfs`), escrito em Go usando **apenas a biblioteca
padrão**.

O objetivo é **estudar armazenamento**: formato binário, alocação de blocos,
integridade e gravação segura.

**O que este projeto não é:** não é um sistema de arquivos para produção.
Há journal e criptografia opcional, mas não há concorrência nem desempenho
pensado para carga real, e a cifra não passou por auditoria. É um experimento de estudo — trate-o como tal.

## Como compilar

Requer Go 1.24 ou superior (a criptografia usa `crypto/pbkdf2` da
biblioteca padrão):

```
go build ./cmd/mfs
```

Isso deixa o binário `mfs` no diretório atual. Ou instale com
`go install ./cmd/mfs`.

## Comandos

```
mfs criar <contêiner> [--blocos N] [--forcar]
mfs adicionar <contêiner> <arquivo-local> <caminho-no-contêiner> [--substituir]
mfs listar <contêiner>
mfs extrair <contêiner> <caminho-no-contêiner> <arquivo-local>
mfs remover <contêiner> <caminho-no-contêiner>
mfs verificar <contêiner>
mfs reparar <contêiner>
```

- `criar` faz um contêiner vazio com N blocos (padrão 256; cada bloco tem
  4096 bytes) e recusa sobrescrever um arquivo existente sem `--forcar`.
- `adicionar` grava o arquivo no contêiner e recusa caminho duplicado, a
  menos que `--substituir` libere os blocos antigos.
- `extrair` confere o SHA-256 antes de gravar a saída: se não conferir,
  falha sem criar o arquivo.
- `verificar` confere cabeçalho, índice, hash de cada arquivo, se nenhum
  bloco aparece em dois lugares e se todo bloco tem dono; sai com código 0
  se íntegro.
- `reparar` reconstrói a lista de livres a partir das entradas e da cadeia
  do índice, com gravação segura; não altera dados de entradas (hash
  divergente é reportado como aviso, não corrigido).

## Exemplo de sessão completa

```
$ go build -o mfs ./cmd/mfs
$ ./mfs criar dados.mfs --blocos 256
contêiner criado: dados.mfs (256 blocos)
$ echo "olá mundo" > bem-vindo.txt
$ head -c 5000 /dev/urandom > dados.bin
$ ./mfs adicionar dados.mfs bem-vindo.txt /docs/bem-vindo.txt
adicionado: /docs/bem-vindo.txt
$ ./mfs adicionar dados.mfs dados.bin /docs/dados.bin
adicionado: /docs/dados.bin
$ ./mfs listar dados.mfs
        11  2026-01-02 15:04  /docs/bem-vindo.txt
      5000  2026-01-02 15:04  /docs/dados.bin
2 arquivo(s), 253 bloco(s) livre(s)
$ ./mfs extrair dados.mfs /docs/bem-vindo.txt copia.txt
extraído: /docs/bem-vindo.txt -> copia.txt
$ cat copia.txt
olá mundo
$ ./mfs verificar dados.mfs
contêiner íntegro
$ ./mfs remover dados.mfs /docs/dados.bin
removido: /docs/dados.bin
$ ./mfs verificar dados.mfs
contêiner íntegro
```

## Criptografia (versão 4 do formato)

Com a variável de ambiente `MFS_SENHA` definida no `criar`, o contêiner
nasce criptografado: blocos de dados e blocos do índice selados com
AES-256-GCM (nonce aleatório por selagem), chave derivada da senha por
PBKDF2. A senha vem sempre de `MFS_SENHA` ou de prompt no terminal —
nunca de argumento de linha de comando. Sem terminal (script, CI, pipe) não
há prompt: defina `MFS_SENHA`, senão o comando falha na hora. Sem senha, o contêiner segue sem
criptografia e com o índice em claro.

Criptografia **não substitui controle de acesso ao arquivo**: o
contêiner, o cabeçalho e o salt ficam visíveis para quem tiver acesso ao
arquivo; a cifra protege o conteúdo e os nomes contra leitura sem senha,
não contra alteração ou remoção do arquivo.

Contêineres cifrados da versão 3 (formato antigo, nonce reutilizado) são
abertos somente para leitura: extraia os arquivos e recrie o contêiner —
a mensagem de erro orienta exatamente isso.

```
$ MFS_SENHA='minha senha' ./mfs criar segredo.mfs
$ MFS_SENHA='minha senha' ./mfs adicionar segredo.mfs nota.txt /nota.txt
$ MFS_SENHA='minha senha' ./mfs verificar segredo.mfs
```

## Gravação segura

Toda operação que altera um contêiner existente registra os blocos
pretendidos em um journal (write-ahead log, arquivo-irmão
`<contêiner>.journal`), grava um marcador de conclusão durável e só então
aplica as escritas no contêiner. Se o processo for interrompido no meio, a
recuperação na próxima abertura termina ou descarta a operação pendente — o
contêiner nunca fica em estado misto. A especificação completa do journal
está em `docs/FORMATO.md`.

## Limites conhecidos

- `extrair` sobrescreve o arquivo de destino sem avisar (decisão documentada
  em `docs/DECISOES.md`); só recusa quando o destino é o próprio contêiner.
- Remover não apaga o conteúdo: os bytes ficam nos blocos livres até serem
  reutilizados.
- O índice é carregado inteiro em memória e regravado por completo a cada
  operação (agora via journal, sem cópia integral do arquivo).
- Sem concorrência: não há trava de arquivo; um processo por vez.
- Caminhos são chaves planas — não há diretórios reais.
- Arquivos pequenos são empacotados no mesmo bloco (versão 2 do formato),
  com deslocamento por entrada; **shortcut: buracos deixados por remoção no
  meio do bloco não são reaproveitados** — ver `docs/DECISOES.md`.
- Arquivos maiores que um bloco têm blocos dedicados: a cauda parcial do
  último bloco não é empacotada.
- Criptografia: a cifra protege conteúdo e nomes contra leitura sem
  senha, mas não substitui controle de acesso ao arquivo (que fica visível
  e pode ser apagado). O prompt de senha não oculta a digitação (use
  MFS_SENHA para sigilo). Contêiner cifrado v3 é só leitura — migração
  manual (extrair e recriar).
- Em contêiner cifrado, cabeçalho e salt ficam em claro (o salt não é
  segredo; a tag AEAD detecta alteração).

## Documentação

- [docs/FORMATO.md](docs/FORMATO.md) — especificação completa do formato
  binário (cabeçalho, cadeia de blocos do índice, JSON do índice).
- [docs/DECISOES.md](docs/DECISOES.md) — registro de decisões de projeto.

## Testes

```
go test ./...
bash scripts/teste_integracao.sh
```

O script de integração roda o binário de ponta a ponta: criar, adicionar
três arquivos, listar, extrair, verificar, corromper um byte com `dd` e
verificar de novo, esperando falha.

## Licença

MIT — ver [LICENSE](LICENSE).
