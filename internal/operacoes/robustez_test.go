package operacoes

import (
	"os"
	"path/filepath"
	"testing"
)

// Queda no meio da escrita do journal (sem marcador): o contêiner nunca foi
// tocado, então o journal é descartado e a abertura segue normal.
func TestJournalTruncadoEDescartado(t *testing.T) {
	cabecalho := []byte("MFSJ\x01\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00")
	casos := map[string][]byte{
		"vazio":                {},
		"cabecalho parcial":    cabecalho[:7],
		"registro parcial":     append(append([]byte{}, cabecalho...), make([]byte, 100)...),
		"zeros":                make([]byte, 4096),
		"marcador desalinhado": append(append([]byte{}, cabecalho...), []byte("abcMFSJCOMT")...),
	}
	for nome, journal := range casos {
		t.Run(nome, func(t *testing.T) {
			dir, c := novoContainer(t)
			arquivoLocal(t, dir, "dados.mfs.journal", journal)
			p, err := Verify(c)
			if err != nil || len(p) != 0 {
				t.Fatalf("verificar: %v %v", p, err)
			}
			if _, err := os.Stat(c + ".journal"); !os.IsNotExist(err) {
				t.Fatalf("journal não foi descartado: %v", err)
			}
		})
	}
}

// Um journal pendente do contêiner antigo não pode ser aplicado sobre o novo.
func TestCriarForcarDescartaJournalAntigo(t *testing.T) {
	_, c := novoContainer(t)
	j := []byte("MFSJ\x01\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00")
	rec := make([]byte, 8+4096)
	rec[0] = 1 // bloco 1 (índice) sobrescrito com zeros
	j = append(append(j, rec...), []byte("MFSJCOMT")...)
	if err := os.WriteFile(c+".journal", j, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Create(c, 32, true); err != nil {
		t.Fatal(err)
	}
	p, err := Verify(c)
	if err != nil || len(p) != 0 {
		t.Fatalf("contêiner novo corrompido por journal antigo: %v %v", p, err)
	}
}

// Extrair por cima do próprio contêiner destruiria todos os arquivos.
func TestExtrairNaoSobrescreveOContainer(t *testing.T) {
	dir, c := novoContainer(t)
	if err := Add(c, arquivoLocal(t, dir, "a.txt", []byte("x")), "/a", false); err != nil {
		t.Fatal(err)
	}
	if err := Extract(c, "/a", filepath.Join(dir, ".", "dados.mfs")); err == nil {
		t.Fatal("esperava recusa")
	}
	if p, err := Verify(c); err != nil || len(p) != 0 {
		t.Fatalf("contêiner danificado: %v %v", p, err)
	}
}
