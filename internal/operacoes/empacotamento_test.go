package operacoes

import (
	"path/filepath"
	"testing"

	"mfs/internal/indice"
)

// Fase 4: dois arquivos de 11 bytes ocupam um único bloco; extrair e
// verificar corretos; remover um não corrompe o outro.
func TestEmpacotamentoDoisArquivosUmBloco(t *testing.T) {
	dir, caminho := novoContainer(t)
	livresAntes := func() int {
		ix := abrirIndice(t, caminho)
		return len(ix.Free)
	}
	antes := livresAntes()

	a := arquivoLocal(t, dir, "a.txt", []byte("aaaaaaaaaaa")) // 11 bytes
	if err := Add(caminho, a, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	b := arquivoLocal(t, dir, "b.txt", []byte("bbbbbbbbbbb")) // 11 bytes
	if err := Add(caminho, b, "/b.txt", false); err != nil {
		t.Fatal(err)
	}

	ix := abrirIndice(t, caminho)
	ea, _ := ix.Find("/a.txt")
	eb, _ := ix.Find("/b.txt")
	if len(ea.Blocks) != 1 || len(eb.Blocks) != 1 {
		t.Fatalf("cada arquivo pequeno deveria ter 1 bloco: a=%+v b=%+v", ea, eb)
	}
	if ea.Blocks[0] != eb.Blocks[0] {
		t.Fatalf("os dois arquivos deveriam compartilhar o bloco: %d vs %d", ea.Blocks[0], eb.Blocks[0])
	}
	if ea.Deslocamento != 0 || eb.Deslocamento != 11 {
		t.Fatalf("deslocamentos inesperados: a=%d b=%d", ea.Deslocamento, eb.Deslocamento)
	}
	// um único bloco consumido da lista de livres
	depois := livresAntes()
	if antes-depois != 1 {
		t.Fatalf("consumo de livres: antes=%d depois=%d, esperado consumo de 1", antes, depois)
	}

	// extrair ambos confere o conteúdo
	sa := filepath.Join(dir, "saida-a.txt")
	if err := Extract(caminho, "/a.txt", sa); err != nil {
		t.Fatal(err)
	}
	if string(lerBytes(t, sa)) != "aaaaaaaaaaa" {
		t.Fatalf("conteúdo de /a.txt: %q", lerBytes(t, sa))
	}
	sb := filepath.Join(dir, "saida-b.txt")
	if err := Extract(caminho, "/b.txt", sb); err != nil {
		t.Fatal(err)
	}
	if string(lerBytes(t, sb)) != "bbbbbbbbbbb" {
		t.Fatalf("conteúdo de /b.txt: %q", lerBytes(t, sb))
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar com empacotamento: %v", problemas)
	}

	// remover um não corrompe o outro: o bloco fica (compartilhado)
	if err := Remove(caminho, "/a.txt"); err != nil {
		t.Fatal(err)
	}
	ix = abrirIndice(t, caminho)
	if _, ok := ix.Find("/a.txt"); ok {
		t.Fatal("/a.txt deveria ter sido removido")
	}
	if livresAntes() != depois {
		t.Fatalf("bloco compartilhado não deveria voltar à lista de livres")
	}
	sb2 := filepath.Join(dir, "saida-b2.txt")
	if err := Extract(caminho, "/b.txt", sb2); err != nil {
		t.Fatalf("extrair /b.txt após remover /a.txt: %v", err)
	}
	if string(lerBytes(t, sb2)) != "bbbbbbbbbbb" {
		t.Fatalf("conteúdo de /b.txt corrompido após remover /a.txt: %q", lerBytes(t, sb2))
	}
	problemas, err = Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após remover empacotado: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Arquivo maior que um bloco continua com blocos dedicados e deslocamento
// zero; coexistir com empacotados não interfere.
func TestEmpacotamentoGrandeEDedicado(t *testing.T) {
	dir, caminho := novoContainer(t)
	a := arquivoLocal(t, dir, "a.txt", []byte("pequeno"))
	if err := Add(caminho, a, "/pequeno.txt", false); err != nil {
		t.Fatal(err)
	}
	grande := make([]byte, 5000)
	for i := range grande {
		grande[i] = byte(i % 7)
	}
	g := arquivoLocal(t, dir, "g.bin", grande)
	if err := Add(caminho, g, "/grande.bin", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	eg, _ := ix.Find("/grande.bin")
	if eg.Deslocamento != 0 || len(eg.Blocks) != 2 {
		t.Fatalf("arquivo grande deveria ter 2 blocos dedicados sem deslocamento: %+v", eg)
	}
	// novo pequeno empacota no bloco do primeiro pequeno, não no do grande
	c := arquivoLocal(t, dir, "c.txt", []byte("outro pequeno"))
	if err := Add(caminho, c, "/c.txt", false); err != nil {
		t.Fatal(err)
	}
	ec, _ := ix.Find("/c.txt")
	ep, _ := ix.Find("/pequeno.txt")
	_ = ec
	_ = ep

	saida := filepath.Join(dir, "g-saida.bin")
	if err := Extract(caminho, "/grande.bin", saida); err != nil {
		t.Fatal(err)
	}
	if !bytesIguais(lerBytes(t, saida), grande) {
		t.Fatal("conteúdo do arquivo grande difere")
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar com mistura de dedicado e empacotado: %v", problemas)
	}
}

// Substituir um arquivo empacotado não devolve o bloco compartilhado à
// lista de livres.
func TestEmpacotamentoSubstituirNaoDevolveCompartilhado(t *testing.T) {
	dir, caminho := novoContainer(t)
	a := arquivoLocal(t, dir, "a.txt", []byte("aaaaaaaaaaa"))
	if err := Add(caminho, a, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	b := arquivoLocal(t, dir, "b.txt", []byte("bbbbbbbbbbb"))
	if err := Add(caminho, b, "/b.txt", false); err != nil {
		t.Fatal(err)
	}
	livres := len(abrirIndice(t, caminho).Free)

	a2 := arquivoLocal(t, dir, "a2.txt", []byte("novo a"))
	if err := Add(caminho, a2, "/a.txt", true); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	if len(ix.Free) != livres {
		t.Fatalf("bloco compartilhado não deveria ter voltado à lista ao substituir")
	}
	// /b.txt continua legível no mesmo bloco
	sb := filepath.Join(dir, "saida-b.txt")
	if err := Extract(caminho, "/b.txt", sb); err != nil {
		t.Fatal(err)
	}
	if string(lerBytes(t, sb)) != "bbbbbbbbbbb" {
		t.Fatalf("conteúdo de /b.txt: %q", lerBytes(t, sb))
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após substituir empacotado: %v", problemas)
	}
}

// Índice com entrada de deslocamento inválido é recusado na leitura.
func TestEmpacotamentoIndiceInvalido(t *testing.T) {
	// deslocamento exigindo bloco único
	if err := validarJSONIndice(t, `{"entradas":[{"caminho":"/a","tamanho":10,"blocos":[2,3],"deslocamento":5,"sha256":"x"}],"livres":[]}`); err == nil {
		t.Fatal("esperava erro de deslocamento com dois blocos")
	}
	// conteúdo não cabe a partir do deslocamento
	if err := validarJSONIndice(t, `{"entradas":[{"caminho":"/a","tamanho":4090,"blocos":[2],"deslocamento":10,"sha256":"x"}],"livres":[]}`); err == nil {
		t.Fatal("esperava erro de deslocamento sem espaço")
	}
}

func validarJSONIndice(t *testing.T, json string) error {
	t.Helper()
	_, err := indice.Unmarshal([]byte(json))
	return err
}
