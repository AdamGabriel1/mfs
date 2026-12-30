package operacoes

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"mfs/internal/contenedor"
	"mfs/internal/indice"
)

// Extract copia path do contêiner para localPath. O hash é conferido a
// partir de um temporário no diretório de destino: se não conferir, a saída
// não é criada.
func Extract(containerPath, path, localPath string) error {
	if err := indice.ValidatePath(path); err != nil {
		return fmt.Errorf("caminho inválido: %w", err)
	}
	if err := recuperar(containerPath); err != nil {
		return err
	}
	c, err := contenedor.Open(containerPath)
	if err != nil {
		return err
	}
	defer c.Close()
	ix, _, err := readIndex(c)
	if err != nil {
		return err
	}
	e, ok := ix.Find(path)
	if !ok {
		return fmt.Errorf("%w: %s", ErrPathNotFound, path)
	}

	if saida, err := os.Stat(localPath); err == nil {
		if cont, err := os.Stat(containerPath); err == nil && os.SameFile(saida, cont) {
			return fmt.Errorf("destino %s é o próprio contêiner", localPath)
		}
	}

	tmp, err := os.CreateTemp(filepath.Dir(localPath), ".mfs-extrair-*")
	if err != nil {
		return fmt.Errorf("falha ao criar arquivo temporário: %w", err)
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	if err := c.StreamBlocks(e.Blocks, e.Size, e.Deslocamento, io.MultiWriter(tmp, h)); err != nil {
		return fmt.Errorf("falha ao ler conteúdo de %s: %w", path, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != e.SHA256 {
		return fmt.Errorf("%w: %s (esperado %s, obtido %s)", ErrHashMismatch, path, e.SHA256, got)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("falha ao sincronizar saída: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("falha ao fechar saída: %w", err)
	}
	if err := os.Rename(tmpPath, localPath); err != nil {
		return fmt.Errorf("falha ao gravar %s: %w", localPath, err)
	}
	done = true
	return nil
}
