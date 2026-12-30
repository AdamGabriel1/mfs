package operacoes

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mfs/internal/cifra"
	"mfs/internal/contenedor"
)

// Fase 5: contêiner criptografado de ponta a ponta — criar com senha,
// adicionar, extrair com o mesmo conteúdo, verificar íntegro.
func TestConteinerCriptografadoPontaAPonta(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha do teste"
	defer func() { contenedor.Senha = "" }()

	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
	if !contenedor.PrecisaSenha(caminho) {
		t.Fatal("contêiner criado com senha deveria exigir senha")
	}

	conteudo := []byte("dados confidenciais com acentuação: ação, coração")
	local := arquivoLocal(t, dir, "a.txt", conteudo)
	if err := Add(caminho, local, "/docs/a.txt", false); err != nil {
		t.Fatal(err)
	}
	// o conteúdo no disco não pode estar em claro
	bruto, err := os.ReadFile(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bruto), "confidenciais") {
		t.Fatal("conteúdo em claro dentro do contêiner cifrado")
	}

	saida := filepath.Join(dir, "saida.txt")
	if err := Extract(caminho, "/docs/a.txt", saida); err != nil {
		t.Fatal(err)
	}
	if !bytesIguais(lerBytes(t, saida), conteudo) {
		t.Fatalf("conteúdo extraído difere: %q", lerBytes(t, saida))
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar contêiner cifrado: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Dois arquivos pequenos continuam empacotados num único bloco em contêiner
// cifrado (capacidade útil menor), e extrair confere.
func TestConteinerCriptografadoEmpacotado(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha"
	defer func() { contenedor.Senha = "" }()
	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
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
	if len(ea.Blocks) != 1 || len(eb.Blocks) != 1 || ea.Blocks[0] != eb.Blocks[0] {
		t.Fatalf("empacotamento não aconteceu: a=%+v b=%+v", ea, eb)
	}
	for _, p := range []string{"/a.txt", "/b.txt"} {
		saida := filepath.Join(dir, "s-"+strings.TrimPrefix(p, "/"))
		if err := Extract(caminho, p, saida); err != nil {
			t.Fatal(err)
		}
	}
	if string(lerBytes(t, filepath.Join(dir, "s-a.txt"))) != "aaaaaaaaaaa" ||
		string(lerBytes(t, filepath.Join(dir, "s-b.txt"))) != "bbbbbbbbbbb" {
		t.Fatal("conteúdo empacotado cifrado divergiu")
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar cifrado empacotado: %v", problemas)
	}
}

// Sem senha, abrir contêiner criptografado falha com erro claro.
func TestConteinerCriptografadoSemSenha(t *testing.T) {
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
	_, err := Verify(caminho)
	if !errors.Is(err, contenedor.ErrInvalidContainer) || !strings.Contains(err.Error(), "MFS_SENHA") {
		t.Fatalf("esperava erro claro pedindo MFS_SENHA, obtive %v", err)
	}
	if _, err := os.Stat(caminho + ".journal"); !os.IsNotExist(err) {
		t.Fatal("journal remanescente")
	}
}

// Senha errada falha com erro claro na leitura.
func TestConteinerCriptografadoSenhaErrada(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha certa"
	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
	local := arquivoLocal(t, dir, "a.txt", []byte("segredo"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	contenedor.Senha = "senha errada"
	defer func() { contenedor.Senha = "" }()

	saida := filepath.Join(dir, "saida.txt")
	err := Extract(caminho, "/a.txt", saida)
	if !errors.Is(err, cifra.ErrSenhaOuCorrupcao) {
		t.Fatalf("esperava ErrSenhaOuCorrupcao, obtive %v", err)
	}
	if _, err := os.Stat(saida); !os.IsNotExist(err) {
		t.Fatal("arquivo de saída criado apesar da senha errada")
	}
	// verificar reporta o problema em vez de falhar
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) == 0 || !strings.Contains(strings.Join(problemas, " "), "senha incorreta") {
		t.Fatalf("verificar não reportou senha/corrupção: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Byte corrompido em bloco de dados cifrado continua sendo detectado — a
// tag GCM falha antes mesmo do hash.
func TestConteinerCriptografadoCorrompidoDetectado(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir := t.TempDir()
	caminho := filepath.Join(dir, "segredo.mfs")
	contenedor.Senha = "senha"
	defer func() { contenedor.Senha = "" }()
	if err := Create(caminho, 32, false); err != nil {
		t.Fatal(err)
	}
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo secreto conhecido"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, _ := ix.Find("/a.txt")
	// corrompe um byte no meio do bloco de dados cifrado
	f, err := os.OpenFile(caminho, os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xFF}, int64(e.Blocks[0])*4096+2000); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	junto := strings.Join(problemas, " ")
	if !strings.Contains(junto, "senha incorreta") {
		t.Fatalf("verificar não detectou a corrupção do bloco cifrado: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Contêiner criado sem senha segue sem criptografia (salt zero) e é
// legível sem senha.
func TestConteinerSemSenhaNaoCifrado(t *testing.T) {
	t.Setenv("MFS_ITERACOES", "1")
	dir, caminho := novoContainer(t)
	if contenedor.PrecisaSenha(caminho) {
		t.Fatal("contêiner sem senha não deveria exigir senha")
	}
	local := arquivoLocal(t, dir, "a.txt", []byte("claro"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	saida := filepath.Join(dir, "saida.txt")
	if err := Extract(caminho, "/a.txt", saida); err != nil {
		t.Fatal(err)
	}
	if string(lerBytes(t, saida)) != "claro" {
		t.Fatal("conteúdo divergiu")
	}
}
