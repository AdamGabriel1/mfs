package operacoes

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mfs/internal/cifra"
	"mfs/internal/contenedor"
	"mfs/internal/indice"
)

// ---------- Tarefa A: versão 3 cifrada é só leitura ----------

// montarV3Cifrado cria à mão um contêiner v3 cifrado e legível: cabeçalho
// v3 com salt, índice em claro (formato da época) e um arquivo com o bloco
// de dados selado com nonce determinístico salt[:4]+número do bloco.
func montarV3Cifrado(t *testing.T, dir, senha string) (caminho string, conteudo []byte) {
	t.Helper()
	salt := make([]byte, 16)
	rand.Read(salt)
	chave, err := cifra.DeriveKey(senha, salt)
	if err != nil {
		t.Fatal(err)
	}
	conteudo = []byte("dado secreto da versão 3")

	// selagem v3 à mão do bloco 2 (nonce determinístico)
	block, err := aes.NewCipher(chave)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	copy(nonce, salt[:4])
	binary.LittleEndian.PutUint64(nonce[4:], 2)
	buf := make([]byte, 4096-cifra.TagSize)
	copy(buf, conteudo)
	blocoDados := gcm.Seal(nil, nonce, buf, nil)

	// índice em claro, formato pré-v4: payload de 4088 + ponteiro no fim
	h := sha256.New()
	h.Write(conteudo)
	ix := &indice.Index{
		Entries: []indice.Entry{{
			Path:   "/a.txt",
			Size:   int64(len(conteudo)),
			Blocks: []uint64{2},
			SHA256: hex.EncodeToString(h.Sum(nil)),
		}},
		Free: []uint64{3, 4, 5, 6, 7},
	}
	blob, err := indice.Marshal(ix)
	if err != nil {
		t.Fatal(err)
	}
	blocoIndice := make([]byte, 4096)
	copy(blocoIndice, blob)

	hdr := contenedor.Header{Version: 3, BlockSize: 4096, IndexBlock: 1, TotalBlocks: 8}
	copy(hdr.Salt[:], salt)
	hb, err := hdr.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	caminho = filepath.Join(dir, "v3.mfs")
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, w := range []struct {
		off int64
		b   []byte
	}{{0, hb}, {4096, blocoIndice}, {2 * 4096, blocoDados}} {
		if _, err := f.WriteAt(w.b, w.off); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Truncate(8 * 4096); err != nil {
		t.Fatal(err)
	}
	return caminho, conteudo
}

// Tarefa A: contêiner v3 cifrado abre para leitura (extrair funciona) e
// recusa escrita com a mensagem exata.
func TestV3CifradoLeituraOkEscritaRecusada(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho, conteudo := montarV3Cifrado(t, dir, "senha v3")
	contenedor.Senha = "senha v3"
	defer func() { contenedor.Senha = "" }()

	// leitura: listar e extrair funcionam
	var sb strings.Builder
	if err := List(caminho, &sb); err != nil {
		t.Fatalf("listar v3: %v", err)
	}
	if !strings.Contains(sb.String(), "/a.txt") {
		t.Fatalf("listagem v3 sem a entrada: %s", sb.String())
	}
	saida := filepath.Join(dir, "saida.txt")
	if err := Extract(caminho, "/a.txt", saida); err != nil {
		t.Fatalf("extrair v3: %v", err)
	}
	if string(lerBytes(t, saida)) != string(conteudo) {
		t.Fatal("conteúdo extraído de v3 divergiu")
	}

	// escrita: Add, Remove e Repair recusam com o erro exato
	local := arquivoLocal(t, dir, "novo.txt", []byte("novo"))
	err := Add(caminho, local, "/novo.txt", false)
	if !errors.Is(err, contenedor.ErrEscritaV3Cifrado) {
		t.Fatalf("Add esperava ErrEscritaV3Cifrado, obtive %v", err)
	}
	if err := Remove(caminho, "/a.txt"); !errors.Is(err, contenedor.ErrEscritaV3Cifrado) {
		t.Fatalf("Remove esperava ErrEscritaV3Cifrado, obtive %v", err)
	}
	if _, err := Repair(caminho); !errors.Is(err, contenedor.ErrEscritaV3Cifrado) {
		t.Fatalf("Repair esperava ErrEscritaV3Cifrado, obtive %v", err)
	}
	// senha errada na leitura v3: o dado cifrado não decifra
	contenedor.Senha = "errada"
	saidaErrada := filepath.Join(dir, "errada.txt")
	if err := Extract(caminho, "/a.txt", saidaErrada); !errors.Is(err, cifra.ErrSenhaOuCorrupcao) {
		t.Fatalf("extrair v3 com senha errada esperava ErrSenhaOuCorrupcao, obtive %v", err)
	}
	if _, err := os.Stat(saidaErrada); !os.IsNotExist(err) {
		t.Fatal("saída criada com senha errada")
	}
	semTemporarios(t, dir)
}

// ---------- Tarefa B: índice cifrado ----------

// Tarefa B: caminho de arquivo não aparece nos bytes de contêiner v4
// cifrado — o índice também é selado.
func TestIndiceCifradoCaminhoNaoAparece(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha"
	defer func() { contenedor.Senha = "" }()
	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo confidencial marcante"))
	if err := Add(caminho, local, "/docs/secreto/x.txt", false); err != nil {
		t.Fatal(err)
	}
	bruto, err := os.ReadFile(caminho)
	if err != nil {
		t.Fatal(err)
	}
	for _, segredo := range []string{"/docs/secreto/x.txt", "docs", "secreto", "confidencial"} {
		if bytes.Contains(bruto, []byte(segredo)) {
			t.Fatalf("string %q aparece em claro no contêiner cifrado", segredo)
		}
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar: %v", problemas)
	}
}

// Tarefa B: sem senha, listar falha com erro claro; senha errada também.
func TestIndiceCifradoSemSenhaListarFalha(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha"
	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
	local := arquivoLocal(t, dir, "a.txt", []byte("x"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	contenedor.Senha = ""
	defer func() { contenedor.Senha = "" }()

	var sb strings.Builder
	err := List(caminho, &sb)
	if !errors.Is(err, contenedor.ErrInvalidContainer) || !strings.Contains(err.Error(), "MFS_SENHA") {
		t.Fatalf("listar sem senha deveria pedir MFS_SENHA, obtive %v", err)
	}

	// senha errada: o índice cifrado não decifra, erro claro
	contenedor.Senha = "errada"
	err = List(caminho, &sb)
	if !errors.Is(err, cifra.ErrSenhaOuCorrupcao) {
		t.Fatalf("listar com senha errada esperava ErrSenhaOuCorrupcao, obtive %v", err)
	}
	contenedor.Senha = ""
	semTemporarios(t, dir)
}

// Tarefa B + critério 3: índice cifrado grande (vários blocos na cadeia)
// continua correto após adicionar e remover; criar com 1000 blocos e senha.
func TestIndiceCifradoGrandeAposAdicionarRemover(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "grande.mfs")
	contenedor.Senha = "senha grande"
	defer func() { contenedor.Senha = "" }()
	if err := Create(caminho, 1000, false); err != nil {
		t.Fatal(err)
	}
	// a lista de livres com ~990 blocos não cabe em um bloco da cadeia
	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	_, indexBlocks, err := readIndex(c)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(indexBlocks) < 2 {
		t.Fatalf("cadeia do índice com %d bloco(s), esperava 2 ou mais", len(indexBlocks))
	}

	// três arquivos, incluindo um de vários blocos
	for _, nome := range []string{"a", "b"} {
		local := arquivoLocal(t, dir, nome+".txt", []byte(strings.Repeat(nome, 20)))
		if err := Add(caminho, local, "/"+nome+".txt", false); err != nil {
			t.Fatal(err)
		}
	}
	grande := make([]byte, 10000)
	local := arquivoLocal(t, dir, "g.bin", grande)
	if err := Add(caminho, local, "/g.bin", false); err != nil {
		t.Fatal(err)
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após adicionar: %v", problemas)
	}

	// remover e verificar de novo: o índice regravado segue cifrado e correto
	if err := Remove(caminho, "/b.txt"); err != nil {
		t.Fatal(err)
	}
	problemas, err = Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após remover: %v", problemas)
	}
	// caminhos continuam fora dos bytes em claro
	bruto, err := os.ReadFile(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bruto, []byte("/g.bin")) || bytes.Contains(bruto, []byte("/a.txt")) {
		t.Fatal("caminho em claro no contêiner com índice cifrado")
	}
	semTemporarios(t, dir)
}

// ---------- Tarefa C: reparar sem aviso falso ----------

// Tarefa C: dois arquivos pequenos empacotados no mesmo bloco (intervalos
// disjuntos) geram zero avisos no reparar.
func TestRepararSemAvisoFalsoEmpacotado(t *testing.T) {
	dir, caminho := novoContainer(t)
	a := arquivoLocal(t, dir, "a.txt", []byte("aaaaaaaaaaa"))
	b := arquivoLocal(t, dir, "b.txt", []byte("bbbbbbbbbbb"))
	if err := Add(caminho, a, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	if err := Add(caminho, b, "/b.txt", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	ea, _ := ix.Find("/a.txt")
	eb, _ := ix.Find("/b.txt")
	if ea.Blocks[0] != eb.Blocks[0] {
		t.Fatal("pré-condição: arquivos deveriam estar no mesmo bloco")
	}

	warnings, err := Repair(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("reparar gerou aviso falso para empacotamento válido: %v", warnings)
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após reparo: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Tarefa C: sobreposição real (mesmos bytes, duas entradas) continua gerando
// aviso no reparar.
func TestRepararAvisaSobreposicaoReal(t *testing.T) {
	dir, caminho := novoContainer(t)
	a := arquivoLocal(t, dir, "a.txt", []byte("aaaaaaaaaaa"))
	b := arquivoLocal(t, dir, "b.txt", []byte("bbbbbbbbbbb"))
	if err := Add(caminho, a, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	if err := Add(caminho, b, "/b.txt", false); err != nil {
		t.Fatal(err)
	}
	// aponta /b.txt para os mesmos bytes de /a.txt
	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	ix, blocos, err := readIndex(c)
	hdr := c.Header()
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	ea, _ := ix.Find("/a.txt")
	ix.Entries[1].Blocks = append([]uint64(nil), ea.Blocks...)
	ix.Entries[1].Deslocamento = ea.Deslocamento
	if err := applyUpdate(c, caminho, hdr, ix, blocos, nil); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()

	warnings, err := Repair(caminho)
	if err != nil {
		t.Fatal(err)
	}
	junto := strings.Join(warnings, " ")
	if !strings.Contains(junto, "se sobrepõem") {
		t.Fatalf("reparar não avisou sobre a sobreposição real: %v", warnings)
	}
	semTemporarios(t, dir)
}
