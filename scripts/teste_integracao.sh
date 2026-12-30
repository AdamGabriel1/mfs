#!/usr/bin/env bash
# Teste de integração de ponta a ponta do binário mfs:
# criar, adicionar três arquivos, listar, extrair, verificar, corromper um
# byte com dd e verificar de novo esperando falha.
set -euo pipefail

raiz="$(cd "$(dirname "$0")/.." && pwd)"
cd "$raiz"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

go build -o "$tmp/mfs" ./cmd/mfs
mfs="$tmp/mfs"
c="$tmp/dados.mfs"

echo "== criar =="
"$mfs" criar "$c" --blocos 64

echo "== adicionar três arquivos =="
mkdir "$tmp/arqs"
# 5000 bytes de 'A': ocupa o bloco 2 (cabeçalho=0, índice=1), com conteúdo conhecido
head -c 5000 /dev/zero | tr '\0' 'A' > "$tmp/arqs/medio.txt"
printf 'segundo arquivo, pequeno\n' > "$tmp/arqs/pequeno.txt"
head -c 12000 /dev/zero | tr '\0' 'B' > "$tmp/arqs/grande.txt"
"$mfs" adicionar "$c" "$tmp/arqs/medio.txt" "/docs/medio.txt"
"$mfs" adicionar "$c" "$tmp/arqs/pequeno.txt" "/docs/pequeno.txt"
"$mfs" adicionar "$c" "$tmp/arqs/grande.txt" "/leia-me.txt"

echo "== listar =="
"$mfs" listar "$c"

echo "== extrair =="
"$mfs" extrair "$c" "/docs/medio.txt" "$tmp/medio-saida.txt"
cmp "$tmp/arqs/medio.txt" "$tmp/medio-saida.txt"
"$mfs" extrair "$c" "/docs/pequeno.txt" "$tmp/pequeno-saida.txt"
cmp "$tmp/arqs/pequeno.txt" "$tmp/pequeno-saida.txt"

echo "== verificar (íntegro) =="
"$mfs" verificar "$c"

echo "== remover e verificar de novo =="
"$mfs" remover "$c" "/docs/pequeno.txt"
"$mfs" verificar "$c"

echo "== corromper um byte com dd e verificar de novo =="
# primeiro bloco de dados: bloco 2, offset 2*4096+100, um byte 0xFF sobre 'A'
printf '\xff' | dd of="$c" bs=1 seek=$((2*4096+100)) conv=notrunc status=none
if "$mfs" verificar "$c" >/dev/null; then
  echo "FALHA: verificar deveria ter detectado a corrupção" >&2
  exit 1
fi
"$mfs" verificar "$c" || true

echo "== reparar: reporta hash divergente sem corrigir dados =="
if ! "$mfs" reparar "$c" | grep -q "hash divergente: /docs/medio.txt"; then
  echo "FALHA: reparar deveria reportar o hash divergente" >&2
  exit 1
fi
# o reparo não mexe nos dados: o hash divergente persiste em verificar
if "$mfs" verificar "$c" >/dev/null 2>&1; then
  echo "FALHA: hash divergente deveria persistir após reparo" >&2
  exit 1
fi

echo "== criptografia: criar com senha, adicionar, extrair, verificar =="
c2="$tmp/segredo.mfs"
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" criar "$c2" --blocos 64
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" adicionar "$c2" "$tmp/arqs/medio.txt" "/segredo.txt"
if grep -q "AAAAAAAA" "$c2"; then
  echo "FALHA: conteúdo em claro dentro do contêiner cifrado" >&2
  exit 1
fi
if grep -q "segredo.txt" "$c2"; then
  echo "FALHA: caminho do arquivo aparece em claro no contêiner cifrado" >&2
  exit 1
fi
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" extrair "$c2" "/segredo.txt" "$tmp/segredo-saida.txt"
cmp "$tmp/arqs/medio.txt" "$tmp/segredo-saida.txt"
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" verificar "$c2"

echo "== criar com 1000 blocos, com e sem senha =="
"$mfs" criar "$tmp/grande.mfs" --blocos 1000
"$mfs" adicionar "$tmp/grande.mfs" "$tmp/arqs/medio.txt" "/docs/medio.txt"
"$mfs" verificar "$tmp/grande.mfs" >/dev/null
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" criar "$tmp/grande-c.mfs" --blocos 1000
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" adicionar "$tmp/grande-c.mfs" "$tmp/arqs/medio.txt" "/docs/medio.txt"
MFS_SENHA="senha do teste" MFS_ITERACOES=1 "$mfs" verificar "$tmp/grande-c.mfs" >/dev/null

echo "== criptografia: sem senha, erro claro =="
saida=$(MFS_ITERACOES=1 "$mfs" verificar "$c2" < /dev/null 2>&1 || true)
if ! printf '%s' "$saida" | grep -q "MFS_SENHA"; then
  echo "FALHA: sem senha deveria pedir MFS_SENHA" >&2
  exit 1
fi
# o código de saída também deve ser diferente de zero
if MFS_ITERACOES=1 "$mfs" verificar "$c2" >/dev/null 2>&1; then
  echo "FALHA: verificar sem senha deveria falhar" >&2
  exit 1
fi

echo "== sem terminal não há prompt: falha mesmo com a senha no pipe =="
if printf 'senha do teste\n' | MFS_ITERACOES=1 timeout 10 "$mfs" listar "$c2" >/dev/null 2>&1; then
  echo "FALHA: não deveria ler senha de um pipe" >&2
  exit 1
fi

echo "== criptografia: senha errada falha com erro claro =="
saida=$(MFS_SENHA="errada" MFS_ITERACOES=1 "$mfs" extrair "$c2" "/segredo.txt" "$tmp/errado.txt" 2>&1 || true)
if ! printf '%s' "$saida" | grep -q "senha incorreta"; then
  echo "FALHA: senha errada deveria reportar erro claro" >&2
  exit 1
fi
if [ -f "$tmp/errado.txt" ]; then
  echo "FALHA: saída criada com senha errada" >&2
  exit 1
fi

echo "integração: OK"
