package operacoes

import (
	"crypto/rand"
	"fmt"
	"os"

	"mfs/internal/cifra"
	"mfs/internal/contenedor"
	"mfs/internal/gravacao"
	"mfs/internal/indice"
)

// selarClaro é o selador de contêiner sem cifra: payload completado com
// zeros até o tamanho físico do bloco.
func selarClaro(plaintext []byte) ([]byte, error) {
	if len(plaintext) > contenedor.BlockSize {
		return nil, fmt.Errorf("payload de %d bytes excede o bloco", len(plaintext))
	}
	buf := make([]byte, contenedor.BlockSize)
	copy(buf, plaintext)
	return buf, nil
}

// Create cria um contêiner vazio com blocks blocos no total (cabeçalho,
// índice e livres). Recusa sobrescrever arquivo existente sem force.
func Create(path string, blocks uint64, force bool) error {
	if blocks < 2 {
		return fmt.Errorf("contêiner precisa de ao menos 2 blocos (cabeçalho e índice), recebido %d", blocks)
	}
	if _, err := os.Stat(path); err == nil {
		if !force {
			return fmt.Errorf("arquivo %s já existe (use --forcar para sobrescrever)", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("falha ao verificar %s: %w", path, err)
	}

	ix := &indice.Index{Entries: []indice.Entry{}}
	for b := uint64(2); b < blocks; b++ {
		ix.Free = append(ix.Free, b)
	}
	hdr := contenedor.Header{
		Version:     contenedor.CurrentVersion,
		BlockSize:   contenedor.BlockSize,
		TotalBlocks: blocks,
	}
	// com senha definida (MFS_SENHA), o contêiner nasce criptografado: salt
	// aleatório no cabeçalho e blocos de dados em AES-GCM
	if contenedor.Senha != "" {
		if _, err := rand.Read(hdr.Salt[:]); err != nil {
			return fmt.Errorf("falha ao gerar salt: %w", err)
		}
	}
	// candidatos a hospedar o índice: o bloco 1 e depois a lista de livres
	avail := make([]uint64, 0, len(ix.Free)+1)
	avail = append(avail, 1)
	avail = append(avail, ix.Free...)
	// contêiner cifrado: payload do índice menor (nonce + tag) e selagem
	// dos blocos da cadeia com a chave derivada da senha
	payload := contenedor.BlockSize - 8
	var selar selador = selarClaro
	if contenedor.Senha != "" {
		chave, err := cifra.DeriveKey(contenedor.Senha, hdr.Salt[:])
		if err != nil {
			return fmt.Errorf("falha ao derivar chave: %w", err)
		}
		payload -= cifra.NonceSize + cifra.TagSize
		selar = func(plaintext []byte) ([]byte, error) { return cifra.SealBlock(chave, plaintext) }
	}
	// o índice inteiro em cadeia: sem isso, contêineres grandes teriam a
	// lista de livres cortada no primeiro bloco
	chosen, blob, err := layoutIndex(ix, avail, payload)
	if err != nil {
		return fmt.Errorf("falha ao montar o índice inicial: %w", err)
	}

	if err := gravacao.DiscardJournal(path); err != nil {
		return err
	}
	tx, err := gravacao.BeginNew(path, contenedor.BlockSize)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			tx.Abort()
		}
	}()
	if err := writeContainer(tx, hdr, nil, chosen, blob, payload, selar); err != nil {
		return err
	}
	// completa o tamanho declarado: os blocos livres começam como zeros
	if err := tx.Truncate(int64(blocks) * contenedor.BlockSize); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("falha ao criar contêiner: %w", err)
	}
	committed = true
	return nil
}
