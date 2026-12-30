package operacoes

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// TestPropriedadeSequenciasAleatorias: contêiner de tamanho aleatório,
// sequência aleatória de adicionar/substituir/remover; Verify após cada passo
// deve devolver lista vazia de problemas — sempre.
func TestPropriedadeSequenciasAleatorias(t *testing.T) {
	for iter := 0; iter < 3; iter++ {
		iter := iter
		t.Run(fmt.Sprint("iter", iter), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(iter) + 1))
			dir := t.TempDir()
			blocos := uint64(8 + rng.Intn(40))
			caminho := filepath.Join(dir, "dados.mfs")
			if err := Create(caminho, blocos, false); err != nil {
				t.Fatal(err)
			}
			if problemas, err := Verify(caminho); err != nil || len(problemas) != 0 {
				t.Fatalf("após criar: %v %v", problemas, err)
			}

			conteudos := make(map[string][]byte)
			for passo := 0; passo < 12; passo++ {
				// gera conteúdo novo para adicionar/substituir
				novo := make([]byte, rng.Intn(9000))
				rng.Read(novo)
				local := filepath.Join(dir, "arquivo-local")
				if err := os.WriteFile(local, novo, 0644); err != nil {
					t.Fatal(err)
				}
				caminhoNoContainer := fmt.Sprintf("/arq-%d", rng.Intn(5))
				acao := rng.Intn(3) // 0=add, 1=substitui, 2=remove
				_, existe := conteudos[caminhoNoContainer]
				if acao == 1 && !existe {
					acao = 0
				}
				if acao == 2 && !existe {
					acao = 0
				}
				switch acao {
				case 0:
					if err := Add(caminho, local, caminhoNoContainer, existe); err != nil {
						if errors.Is(err, ErrNoSpace) {
							// sem espaço é resultado válido: a operação
							// falhou sem alterar o contêiner; segue
							continue
						}
						t.Fatalf("passo %d add %s: %v", passo, caminhoNoContainer, err)
					}
					conteudos[caminhoNoContainer] = novo
				case 1:
					if err := Add(caminho, local, caminhoNoContainer, true); err != nil {
						if errors.Is(err, ErrNoSpace) {
							continue
						}
						t.Fatalf("passo %d substitui %s: %v", passo, caminhoNoContainer, err)
					}
					conteudos[caminhoNoContainer] = novo
				case 2:
					if err := Remove(caminho, caminhoNoContainer); err != nil {
						t.Fatalf("passo %d remove %s: %v", passo, caminhoNoContainer, err)
					}
					delete(conteudos, caminhoNoContainer)
				}
				problemas, err := Verify(caminho)
				if err != nil {
					t.Fatalf("passo %d: Verify devolveu erro: %v", passo, err)
				}
				if len(problemas) != 0 {
					t.Fatalf("passo %d (ação %d em %s): Verify: %v", passo, acao, caminhoNoContainer, problemas)
				}
			}
			semTemporarios(t, dir)
		})
	}
}
