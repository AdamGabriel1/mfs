package operacoes

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"mfs/internal/contenedor"
	"mfs/internal/indice"
)

// Add lê localPath e guarda o conteúdo como path dentro do contêiner. Com
// replace, substitui a entrada existente e devolve à lista de livres apenas
// os blocos que ficaram exclusivos. O arquivo é lido em duas passadas por
// blocos, sem carregar tudo na memória: a primeira calcula tamanho e hash, a
// segunda grava.
//
// Arquivos que cabem em um bloco são empacotados: a cauda vai para o mesmo
// bloco de outros arquivos pequenos, com deslocamento na entrada. Arquivos
// maiores usam blocos dedicados (a cauda desperdiça o resto do último bloco).
func Add(containerPath, localPath, path string, replace bool) error {
	if err := indice.ValidatePath(path); err != nil {
		return fmt.Errorf("caminho inválido: %w", err)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("falha ao abrir %s: %w", localPath, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("falha ao examinar %s: %w", localPath, err)
	}
	if st.IsDir() {
		return fmt.Errorf("%s é um diretório", localPath)
	}

	if err := recuperar(containerPath); err != nil {
		return err
	}
	c, err := contenedor.Open(containerPath)
	if err != nil {
		return err
	}
	defer c.Close()
	ix, oldIndexBlocks, err := readIndex(c)
	if err != nil {
		return err
	}

	if old, exists := ix.Find(path); exists {
		if !replace {
			return fmt.Errorf("%w: %s (use --substituir)", ErrPathExists, path)
		}
		// devolve à lista de livres apenas o que não é compartilhado
		ix.Remove(path)
		devolverBlocos(ix, old)
	}

	// primeira passada: tamanho e hash em blocos
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("falha ao ler %s: %w", localPath, err)
	}

	// alocação: empacotado (1 bloco compartilhado + deslocamento) ou
	// dedicado (ceil(tamanho/capacidade) blocos exclusivos). A capacidade
	// útil de um bloco é menor em contêiner cifrado (a tag GCM ocupa o fim).
	cap := int64(c.DataCap())
	var entryBlocks []uint64
	desl := 0
	if size > 0 && size <= cap {
		b, d, err := alocarPequeno(ix, size, cap)
		if err != nil {
			return err
		}
		entryBlocks = []uint64{b}
		desl = d
	} else if size > cap {
		needed := int((size + cap - 1) / cap)
		if needed > len(ix.Free) {
			return fmt.Errorf("%w: o arquivo precisa de %d blocos e há %d livres",
				ErrNoSpace, needed, len(ix.Free))
		}
		entryBlocks = make([]uint64, needed)
		for i := 0; i < needed; i++ {
			entryBlocks[i] = ix.Free[i]
		}
	}

	entry := indice.Entry{
		Path:         path,
		Size:         size,
		Blocks:       entryBlocks,
		Deslocamento: desl,
		SHA256:       hex.EncodeToString(h.Sum(nil)),
		Modified:     time.Now(),
	}

	// segunda passada: conteúdo em blocos — cada bloco de dados é selado
	// (AES-GCM em contêiner cifrado; bloco bruto com zeros senão)
	var dataBlocks []blockData
	if size > 0 {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("falha ao reler %s: %w", localPath, err)
		}
		if len(entryBlocks) == 1 && desl > 0 {
			// bloco compartilhado: o payload atual é decifrado, o novo
			// conteúdo é aplicado por cima e o bloco é selado de novo —
			// os vizinhos do bloco permanecem intactos
			payload, err := c.OpenBlock(entryBlocks[0])
			if err != nil {
				return err
			}
			chunk := make([]byte, size)
			if _, err := io.ReadFull(f, chunk); err != nil {
				return fmt.Errorf("falha ao reler %s: %w", localPath, err)
			}
			copy(payload[desl:], chunk)
			bloco, err := c.SealBlock(payload)
			if err != nil {
				return err
			}
			dataBlocks = append(dataBlocks, blockData{num: entryBlocks[0], data: bloco})
		} else {
			for i := 0; i < len(entryBlocks); i++ {
				want := size - int64(i)*cap
				if want > cap {
					want = cap
				}
				read := make([]byte, want)
				if _, err := io.ReadFull(f, read); err != nil {
					return fmt.Errorf("falha ao reler %s: %w", localPath, err)
				}
				bloco, err := c.SealBlock(read)
				if err != nil {
					return err
				}
				dataBlocks = append(dataBlocks, blockData{num: entryBlocks[i], data: bloco})
			}
		}
	}

	ix.Entries = append(ix.Entries, entry)
	return applyUpdate(c, containerPath, c.Header(), ix, oldIndexBlocks, dataBlocks)
}

// errSemEspaco devolve a sentinela de espaço com contexto.
func errSemEspaco(size int64) error {
	return fmt.Errorf("%w: a cauda de %d bytes não cabe em nenhum bloco e não há bloco livre", ErrNoSpace, size)
}
