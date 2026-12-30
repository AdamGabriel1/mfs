package gravacao

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Teste da exigência central: falha no meio da gravação (após gravar dados,
// antes do rename) deixa o original intacto e não deixa temporários para trás.
func TestFalhaNoMeioDeixaOriginalIntacto(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "origem.bin")
	conteudo := []byte("conteúdo original")
	if err := os.WriteFile(dest, conteudo, 0644); err != nil {
		t.Fatal(err)
	}

	tx, err := Begin(dest, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.WriteBlock(3, []byte("xxxx")); err != nil {
		tx.Abort()
		t.Fatal(err)
	}
	TestHook = func(estagio string) error {
		if estagio == EstagioMarcador {
			return errors.New("falha simulada no meio da gravação")
		}
		return nil
	}
	defer func() { TestHook = nil }()
	if err := tx.Commit(); err == nil {
		t.Fatal("esperava falha do Commit com o hook ativo")
	}
	tx.Abort()

	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(conteudo) {
		t.Fatalf("original foi alterado: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("esperava só o arquivo original no diretório, há %d entradas", len(entries))
	}
}

func TestCommitSubstituiOriginal(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "dados.mfs")
	if err := os.WriteFile(dest, []byte("antigo"), 0644); err != nil {
		t.Fatal(err)
	}
	tx, err := Begin(dest, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.WriteBlock(1, []byte("novo")); err != nil {
		tx.Abort()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		tx.Abort()
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8192 || string(got[4096:4100]) != "novo" {
		t.Fatalf("conteúdo inesperado após Commit: %q", got[:8])
	}
	if _, err := os.Stat(dest + ".journal"); !os.IsNotExist(err) {
		t.Fatalf("journal não foi removido após Commit: %v", err)
	}
}

// Fase 3: queda simulada em cada etapa do commit; a recuperação (Recover)
// precisa deixar o contêiner no estado de antes ou de depois da operação,
// nunca misto, e sem journal remanescente.
func TestJournalQuedaEmCadaEtapa(t *testing.T) {
	estagios := []string{EstagioMarcador, EstagioAplicar, EstagioRemover}
	// estado "antes": bloco 3 com "velho"; "depois": bloco 3 com "novo"
	for _, estagio := range estagios {
		t.Run(estagio, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "origem.bin")
			antes := make([]byte, 16384)
			copy(antes[3*4096:], "velho")
			if err := os.WriteFile(dest, antes, 0644); err != nil {
				t.Fatal(err)
			}

			tx, err := Begin(dest, 4096)
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.WriteBlock(3, []byte("novo")); err != nil {
				tx.Abort()
				t.Fatal(err)
			}
			TestHook = func(e string) error {
				if e == estagio {
					return errors.New("queda simulada em " + e)
				}
				return nil
			}
			err = tx.Commit()
			TestHook = nil
			if err == nil {
				t.Fatal("esperava falha do Commit com o hook ativo")
			}
			// o processo "caiu": o Abort do chamador roda (fecha/limpa o
			// que for seguro), e a próxima abertura recupera
			tx.Abort()

			if err := Recover(dest); err != nil {
				t.Fatalf("recovery: %v", err)
			}
			got, err := os.ReadFile(dest)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 16384 {
				t.Fatalf("tamanho do arquivo mudou: %d", len(got))
			}
			bloco3 := string(got[3*4096 : 3*4096+4])
			if estagio == EstagioMarcador {
				if bloco3 != "velh" {
					t.Fatalf("queda antes do marcador: esperava estado anterior, obtido %q", bloco3)
				}
			} else {
				if bloco3 != "novo" {
					t.Fatalf("queda após o marcador: esperava estado novo, obtido %q", bloco3)
				}
			}
			if _, err := os.Stat(dest + ".journal"); !os.IsNotExist(err) {
				t.Fatalf("journal remanescente após recovery: %v", err)
			}
			// segundo Recover é no-op
			if err := Recover(dest); err != nil {
				t.Fatalf("segundo recovery: %v", err)
			}
		})
	}
}

// Journal sem marcador (queda gravando os registros): descarta na
// recuperação, contêiner intacto.
func TestRecoverDescartaJournalSemMarcador(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "origem.bin")
	if err := os.WriteFile(dest, make([]byte, 8192), 0644); err != nil {
		t.Fatal(err)
	}
	// journal com cabeçalho e um registro, sem marcador
	rec := make([]byte, 16+8+4096)
	copy(rec, journalMagic)
	rec[7] = 0x10 // blockSize 4096 = 0x1000 em little-endian
	if err := os.WriteFile(dest+".journal", rec, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Recover(dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 8192 || got[0] != 0 {
		t.Fatal("contêiner foi alterado por um journal sem marcador")
	}
	if _, err := os.Stat(dest + ".journal"); !os.IsNotExist(err) {
		t.Fatal("journal sem marcador não foi descartado")
	}
}
