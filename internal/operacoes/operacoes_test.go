package operacoes

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mfs/internal/contenedor"
	"mfs/internal/gravacao"
	"mfs/internal/indice"
)

// ---------- helpers ----------

func novoContainer(t *testing.T) (dir, caminho string) {
	t.Helper()
	return novoContainerBlocos(t, 32)
}

func novoContainerBlocos(t *testing.T, blocos uint64) (dir, caminho string) {
	t.Helper()
	dir = t.TempDir()
	caminho = filepath.Join(dir, "dados.mfs")
	if err := Create(caminho, blocos, false); err != nil {
		t.Fatal(err)
	}
	return dir, caminho
}

func arquivoLocal(t *testing.T, dir, nome string, conteudo []byte) string {
	t.Helper()
	p := filepath.Join(dir, nome)
	if err := os.WriteFile(p, conteudo, 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func abrirIndice(t *testing.T, caminho string) *indice.Index {
	t.Helper()
	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ix, _, err := readIndex(c)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func lerBytes(t *testing.T, caminho string) []byte {
	t.Helper()
	b, err := os.ReadFile(caminho)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func semTemporarios(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mfs-tmp-") || strings.HasPrefix(e.Name(), ".mfs-extrair-") {
			t.Fatalf("temporário esquecido: %s", e.Name())
		}
	}
}

// ---------- criar ----------

func TestCriarELerCabecalhoDeVolta(t *testing.T) {
	dir, caminho := novoContainerBlocos(t, 16)
	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h := c.Header()
	if h.Version != contenedor.CurrentVersion || h.BlockSize != 4096 || h.IndexBlock != 1 || h.TotalBlocks != 16 {
		t.Fatalf("cabeçalho inesperado: %+v", h)
	}
	st, err := os.Stat(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 16*4096 {
		t.Fatalf("tamanho do contêiner %d, esperado %d", st.Size(), 16*4096)
	}
	// recusa sobrescrever sem --forcar
	if err := Create(caminho, 16, false); err == nil {
		t.Fatal("esperava recusa ao sobrescrever sem --forcar")
	}
	if err := Create(caminho, 16, true); err != nil {
		t.Fatalf("criar com --forcar: %v", err)
	}
	semTemporarios(t, dir)
}

func TestCriarRejeitaPoucosBlocos(t *testing.T) {
	dir := t.TempDir()
	if err := Create(filepath.Join(dir, "a.mfs"), 1, false); err == nil {
		t.Fatal("esperava erro com 1 bloco")
	}
}

// Fase 0a: contêiner grande precisa do índice em cadeia, não cortado num
// bloco só. Criar com 1000 blocos, listar e verificar devem funcionar.
func TestCriarComMuitosBlocosIndiceEmCadeia(t *testing.T) {
	dir, caminho := novoContainerBlocos(t, 1000)

	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	ix, indexBlocks, err := readIndex(c)
	hdr := c.Header()
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	// a lista de livres com 998 blocos não cabe em um bloco de índice
	if len(indexBlocks) < 2 {
		t.Fatalf("índice em %d bloco(s); esperava cadeia com 2 ou mais", len(indexBlocks))
	}
	livresEsperados := int(hdr.TotalBlocks-1) - len(indexBlocks)
	if len(ix.Free) != livresEsperados {
		t.Fatalf("lista de livres com %d blocos, esperado %d", len(ix.Free), livresEsperados)
	}

	var sb strings.Builder
	if err := List(caminho, &sb); err != nil {
		t.Fatalf("listar: %v", err)
	}
	if !strings.Contains(sb.String(), "0 arquivo(s)") {
		t.Fatalf("listagem inesperada: %s", sb.String())
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatalf("verificar: %v", err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar com contêiner recém-criado: %v", problemas)
	}

	// adicionar e extrair continuam corretos com a cadeia
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo com acentuação"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	saida := filepath.Join(dir, "saida.txt")
	if err := Extract(caminho, "/a.txt", saida); err != nil {
		t.Fatal(err)
	}
	if string(lerBytes(t, saida)) != "conteúdo com acentuação" {
		t.Fatal("conteúdo extraído difere do original")
	}
	if hdr.TotalBlocks != 1000 {
		t.Fatalf("total de blocos %d, esperado 1000", hdr.TotalBlocks)
	}
	problemas, err = Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após adicionar: %v", problemas)
	}
	semTemporarios(t, dir)
}

// Fase 0b: bloco tirado da lista de livres (dono nenhum) deve ser apontado
// por verificar.
func TestVerificarDetectaBlocoSemDono(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}

	// regrava o índice sem o último bloco da lista de livres
	c, err := contenedor.Open(caminho)
	if err != nil {
		t.Fatal(err)
	}
	ix, indexBlocks, err := readIndex(c)
	hdr := c.Header()
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	if len(ix.Free) == 0 {
		c.Close()
		t.Fatal("contêiner sem blocos livres")
	}
	perdido := ix.Free[len(ix.Free)-1]
	ix.Free = ix.Free[:len(ix.Free)-1]
	if err := applyUpdate(c, caminho, hdr, ix, indexBlocks, nil); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()

	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	junto := strings.Join(problemas, "\n")
	if !strings.Contains(junto, fmt.Sprintf("bloco %d sem dono", perdido)) {
		t.Fatalf("verificar não apontou o bloco %d sem dono; problemas: %v", perdido, problemas)
	}

	// Fase 2: o mesmo contêiner volta a ficar íntegro depois do reparo
	if _, err := Repair(caminho); err != nil {
		t.Fatalf("reparar: %v", err)
	}
	problemas, err = Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("contêiner com problemas após reparo: %v", problemas)
	}
	if _, ok := ix.Find("/a.txt"); !ok {
		t.Fatal("reparo perdeu a entrada de /a.txt")
	}
	semTemporarios(t, dir)
}

// ---------- adicionar e extrair ----------

func TestAdicionarExtrairArquivoPequeno(t *testing.T) {
	dir, caminho := novoContainer(t)
	conteudo := []byte("olá mundo")
	local := arquivoLocal(t, dir, "a.txt", conteudo)
	if err := Add(caminho, local, "/docs/a.txt", false); err != nil {
		t.Fatal(err)
	}
	saida := filepath.Join(dir, "saida.txt")
	if err := Extract(caminho, "/docs/a.txt", saida); err != nil {
		t.Fatal(err)
	}
	if !bytesIguais(lerBytes(t, saida), conteudo) {
		t.Fatal("conteúdo extraído difere do original")
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar: %v", problemas)
	}
	semTemporarios(t, dir)
}

func TestAdicionarExtrairVariosBlocos(t *testing.T) {
	dir, caminho := novoContainer(t)
	conteudo := make([]byte, 10000)
	for i := range conteudo {
		conteudo[i] = byte(i % 251)
	}
	local := arquivoLocal(t, dir, "grande.bin", conteudo)
	if err := Add(caminho, local, "/grande.bin", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, ok := ix.Find("/grande.bin")
	if !ok {
		t.Fatal("entrada não encontrada")
	}
	if len(e.Blocks) != 3 {
		t.Fatalf("esperava 3 blocos, entrada tem %d", len(e.Blocks))
	}
	saida := filepath.Join(dir, "grande-saida.bin")
	if err := Extract(caminho, "/grande.bin", saida); err != nil {
		t.Fatal(err)
	}
	if !bytesIguais(lerBytes(t, saida), conteudo) {
		t.Fatal("conteúdo extraído difere do original")
	}
}

func TestAdicionarArquivoVazio(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "vazio.txt", nil)
	if err := Add(caminho, local, "/vazio.txt", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, ok := ix.Find("/vazio.txt")
	if !ok || e.Size != 0 || len(e.Blocks) != 0 {
		t.Fatalf("entrada de arquivo vazio incorreta: %+v", e)
	}
	saida := filepath.Join(dir, "vazio-saida.txt")
	if err := Extract(caminho, "/vazio.txt", saida); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(saida)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 {
		t.Fatalf("saída com %d bytes, esperado 0", st.Size())
	}
}

func TestAdicionarRecusaDuplicado(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("um"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	antes := lerBytes(t, caminho)
	err := Add(caminho, local, "/a.txt", false)
	if !errors.Is(err, ErrPathExists) {
		t.Fatalf("esperava ErrPathExists, obtive %v", err)
	}
	if !bytesIguais(lerBytes(t, caminho), antes) {
		t.Fatal("contêiner foi alterado na tentativa duplicada")
	}
}

// ---------- substituir e remover ----------

func TestSubstituirDevolveBlocosAntigos(t *testing.T) {
	dir, caminho := novoContainer(t)
	grande := make([]byte, 5000) // 2 blocos
	local := arquivoLocal(t, dir, "grande.bin", grande)
	if err := Add(caminho, local, "/g.bin", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	antigos, _ := ix.Find("/g.bin")
	if len(antigos.Blocks) != 2 {
		t.Fatalf("esperava 2 blocos, obtive %d", len(antigos.Blocks))
	}

	pequeno := arquivoLocal(t, dir, "pequeno.bin", []byte("novo conteúdo")) // 1 bloco
	if err := Add(caminho, pequeno, "/g.bin", true); err != nil {
		t.Fatal(err)
	}
	ix = abrirIndice(t, caminho)
	e, ok := ix.Find("/g.bin")
	if !ok {
		t.Fatal("entrada substituída sumiu")
	}
	if e.Size != int64(len("novo conteúdo")) {
		t.Fatalf("tamanho %d inesperado", e.Size)
	}
	livres := map[uint64]bool{}
	for _, b := range ix.Free {
		livres[b] = true
	}
	for _, b := range antigos.Blocks {
		if !livres[b] {
			t.Fatalf("bloco antigo %d não voltou à lista de livres: %v", b, ix.Free)
		}
	}
	// bloco novo não pode coincidir com os antigos reutilizados pela mesma entrada
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("verificar após substituir: %v", problemas)
	}
	semTemporarios(t, dir)
}

func TestRemoverAtualizaLivres(t *testing.T) {
	dir, caminho := novoContainer(t)
	conteudo := make([]byte, 9000) // 3 blocos
	local := arquivoLocal(t, dir, "r.bin", conteudo)
	if err := Add(caminho, local, "/r.bin", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, _ := ix.Find("/r.bin")
	blocosRemovidos := append([]uint64(nil), e.Blocks...)

	if err := Remove(caminho, "/r.bin"); err != nil {
		t.Fatal(err)
	}
	ix = abrirIndice(t, caminho)
	if _, ok := ix.Find("/r.bin"); ok {
		t.Fatal("entrada continua no índice após remover")
	}
	livres := map[uint64]bool{}
	for _, b := range ix.Free {
		livres[b] = true
	}
	for _, b := range blocosRemovidos {
		if !livres[b] {
			t.Fatalf("bloco %d do arquivo removido não voltou à lista de livres", b)
		}
	}
	if err := Remove(caminho, "/r.bin"); !errors.Is(err, ErrPathNotFound) {
		t.Fatalf("esperava ErrPathNotFound na segunda remoção, obtive %v", err)
	}
}

// ---------- caminhos inválidos ----------

func TestCaminhosInvalidosRecusados(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("x"))
	invalidos := []string{
		"sem-barra",
		"/../a",
		"/a//b",
		"/a/",
		"/",
		"a/\x00b",
	}
	for _, p := range invalidos {
		if err := Add(caminho, local, p, false); err == nil {
			t.Errorf("caminho %q deveria ser recusado", p)
		}
		if err := Extract(caminho, p, filepath.Join(dir, "saida.txt")); err == nil {
			t.Errorf("extrair caminho %q deveria ser recusado", p)
		}
		if err := Remove(caminho, p); err == nil {
			t.Errorf("remover caminho %q deveria ser recusado", p)
		}
	}
	semTemporarios(t, dir)
}

// ---------- espaço e falhas ----------

func TestSemEspacoFalhaSemAlterarOriginal(t *testing.T) {
	dir, caminho := novoContainerBlocos(t, 3) // cabeçalho + índice + 1 livre
	conteudo := make([]byte, 8192)            // precisa de 2 blocos
	local := arquivoLocal(t, dir, "grande.bin", conteudo)
	antes := lerBytes(t, caminho)
	err := Add(caminho, local, "/grande.bin", false)
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("esperava ErrNoSpace, obtive %v", err)
	}
	if !bytesIguais(lerBytes(t, caminho), antes) {
		t.Fatal("contêiner foi alterado numa operação sem espaço")
	}
	semTemporarios(t, dir)
}

func TestFalhaNoMeioDaGravacaoDeixaOriginalIntacto(t *testing.T) {
	dir, caminho := novoContainer(t)
	localA := arquivoLocal(t, dir, "a.txt", []byte("primeiro"))
	if err := Add(caminho, localA, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	antes := lerBytes(t, caminho)

	// a queda simulada acontece antes do marcador de conclusão: o journal é
	// descartado e o contêiner permanece no estado anterior
	gravacao.TestHook = func(estagio string) error {
		if estagio == gravacao.EstagioMarcador {
			return errors.New("falha simulada no meio da gravação")
		}
		return nil
	}
	defer func() { gravacao.TestHook = nil }()

	localB := arquivoLocal(t, dir, "b.txt", []byte("segundo"))
	err := Add(caminho, localB, "/b.txt", false)
	if err == nil {
		t.Fatal("esperava falha com o hook de gravação ativo")
	}
	if !bytesIguais(lerBytes(t, caminho), antes) {
		t.Fatal("original foi alterado apesar da falha no meio da gravação")
	}
	semTemporarios(t, dir)
	ix := abrirIndice(t, caminho)
	if _, ok := ix.Find("/b.txt"); ok {
		t.Fatal("entrada de /b.txt apareceu apesar da falha")
	}
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) != 0 {
		t.Fatalf("contêiner com problemas após falha abortada: %v", problemas)
	}
	if _, err := os.Stat(caminho + ".journal"); !os.IsNotExist(err) {
		t.Fatalf("journal remanescente após Abort: %v", err)
	}
}

// Fase 3: Add interrompido em cada etapa do journal; a próxima abertura
// (Verify recupera primeiro) deve ver o estado de antes ou de depois da
// operação, consistente, nunca misto.
func TestJournalQuedaEmCadaEtapaEstadoConsistente(t *testing.T) {
	estagios := []string{
		gravacao.EstagioMarcador,
		gravacao.EstagioAplicar,
		gravacao.EstagioRemover,
	}
	for _, estagio := range estagios {
		t.Run(estagio, func(t *testing.T) {
			dir, caminho := novoContainer(t)
			localA := arquivoLocal(t, dir, "a.txt", []byte("conteúdo do a"))
			if err := Add(caminho, localA, "/a.txt", false); err != nil {
				t.Fatal(err)
			}

			gravacao.TestHook = func(e string) error {
				if e == estagio {
					return errors.New("queda simulada em " + e)
				}
				return nil
			}
			localB := arquivoLocal(t, dir, "b.txt", []byte("conteúdo do b"))
			err := Add(caminho, localB, "/b.txt", false)
			gravacao.TestHook = nil
			if err == nil {
				t.Fatal("esperava falha do Add com o hook ativo")
			}

			// reabertura: a recuperação roda antes de qualquer leitura
			problemas, err := Verify(caminho)
			if err != nil {
				t.Fatalf("verificar após queda: %v", err)
			}
			if len(problemas) != 0 {
				t.Fatalf("estado misto após queda em %s: %v", estagio, problemas)
			}
			if _, err := os.Stat(caminho + ".journal"); !os.IsNotExist(err) {
				t.Fatalf("journal remanescente após recovery: %v", err)
			}

			// estado antes (só /a.txt) ou depois (/a.txt e /b.txt); nos dois
			// casos, o conteúdo extraído confere
			ix := abrirIndice(t, caminho)
			_, temA := ix.Find("/a.txt")
			_, temB := ix.Find("/b.txt")
			if !temA || (temB && estagio == gravacao.EstagioMarcador) {
				t.Fatalf("queda antes do marcador deveria deixar só /a.txt (a=%v b=%v)", temA, temB)
			}
			if temB {
				saida := filepath.Join(dir, "b-saida.txt")
				if err := Extract(caminho, "/b.txt", saida); err != nil {
					t.Fatalf("extrair /b.txt pós-recuperação: %v", err)
				}
				if string(lerBytes(t, saida)) != "conteúdo do b" {
					t.Fatal("conteúdo de /b.txt corrompido após recuperação")
				}
			}
			semTemporarios(t, dir)
		})
	}
}

// ---------- corrupção ----------

func TestVerificarDetectaCorrupcaoDeDados(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo conhecido"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, _ := ix.Find("/a.txt")
	if len(e.Blocks) == 0 {
		t.Fatal("arquivo sem blocos")
	}
	f, err := os.OpenFile(caminho, os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	offset := int64(e.Blocks[0])*4096 + 5
	if _, err := f.WriteAt([]byte{0xFF}, offset); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) == 0 {
		t.Fatal("verificar não detectou a corrupção de dados")
	}
	if !strings.Contains(strings.Join(problemas, " "), "hash divergente") {
		t.Fatalf("problemas não citam hash divergente: %v", problemas)
	}
}

func TestExtrairNaoCriaArquivoQuandoHashDiverge(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo conhecido"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	ix := abrirIndice(t, caminho)
	e, _ := ix.Find("/a.txt")
	f, err := os.OpenFile(caminho, os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xFF}, int64(e.Blocks[0])*4096+0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	saida := filepath.Join(dir, "nunca-criado.txt")
	err = Extract(caminho, "/a.txt", saida)
	if !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("esperava ErrHashMismatch, obtive %v", err)
	}
	if _, err := os.Stat(saida); !os.IsNotExist(err) {
		t.Fatalf("arquivo de saída não deveria existir: %v", err)
	}
	semTemporarios(t, dir)
}

func TestCabecalhoCorrompidoAberturaFalha(t *testing.T) {
	_, caminho := novoContainer(t)
	f, err := os.OpenFile(caminho, os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{'X'}, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if _, err := contenedor.Open(caminho); !errors.Is(err, contenedor.ErrInvalidContainer) {
		t.Fatalf("esperava ErrInvalidContainer, obtive %v", err)
	}
	if _, err := Verify(caminho); !errors.Is(err, contenedor.ErrInvalidContainer) {
		t.Fatalf("verificar deveria reportar cabeçalho inválido, obtive %v", err)
	}
}

// Bytes sobrepostos no mesmo bloco continuam sendo problema; bloco
// compartilhado com intervalos disjuntos (empacotamento) não é.
func TestVerificarDetectaBlocoEmDoisLugares(t *testing.T) {
	dir, caminho := novoContainer(t)
	local := arquivoLocal(t, dir, "a.txt", []byte("conteúdo"))
	if err := Add(caminho, local, "/a.txt", false); err != nil {
		t.Fatal(err)
	}
	if err := Add(caminho, local, "/b.txt", false); err != nil {
		t.Fatal(err)
	}
	// aponta a segunda entrada para os mesmos bytes da primeira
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
	a, _ := ix.Find("/a.txt")
	if len(a.Blocks) != 1 {
		t.Fatalf("arquivo pequeno deveria estar empacotado em 1 bloco, tem %d", len(a.Blocks))
	}
	// /b.txt compartilha o bloco de /a.txt: intervalos disjuntos — válido
	b, _ := ix.Find("/b.txt")
	if len(b.Blocks) != 1 || b.Blocks[0] != a.Blocks[0] || b.Deslocamento != a.Deslocamento+len("conteúdo") {
		t.Fatalf("empacotamento inesperado: a=%+v b=%+v", a, b)
	}
	// força a segunda entrada para os mesmos bytes: sobreposição
	ix.Entries[1].Blocks = append([]uint64(nil), a.Blocks...)
	ix.Entries[1].Deslocamento = a.Deslocamento
	if err := applyUpdate(c, caminho, hdr, ix, blocos, nil); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	problemas, err := Verify(caminho)
	if err != nil {
		t.Fatal(err)
	}
	if len(problemas) == 0 {
		t.Fatal("verificar não detectou bytes sobrepostos no mesmo bloco")
	}
	semTemporarios(t, dir)
}

// ---------- listar ----------

func TestListarOrdemAlfabetica(t *testing.T) {
	dir, caminho := novoContainer(t)
	for _, nome := range []string{"b.txt", "a.txt", "c.txt"} {
		local := arquivoLocal(t, dir, nome, []byte(nome))
		if err := Add(caminho, local, "/"+nome, false); err != nil {
			t.Fatal(err)
		}
	}
	var sb strings.Builder
	if err := List(caminho, &sb); err != nil {
		t.Fatal(err)
	}
	saida := sb.String()
	posA, posB, posC := strings.Index(saida, "/a.txt"), strings.Index(saida, "/b.txt"), strings.Index(saida, "/c.txt")
	if posA < 0 || posB < 0 || posC < 0 || !(posA < posB && posB < posC) {
		t.Fatalf("listagem fora de ordem:\n%s", saida)
	}
	if !strings.Contains(saida, "3 arquivo(s)") {
		t.Fatalf("listagem sem resumo:\n%s", saida)
	}
}

func bytesIguais(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
