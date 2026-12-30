// Package operacoes implementa os casos de uso do mfs: criar, adicionar,
// listar, extrair, remover e verificar. Toda alteração no contêiner passa
// pela gravação segura do pacote gravacao.
package operacoes

import (
	"encoding/binary"
	"errors"
	"fmt"

	"mfs/internal/contenedor"
	"mfs/internal/gravacao"
	"mfs/internal/indice"
)

// Sentinelas devolvidas pelas operações, para que o CLI e os testes possam
// distinguir as causas com errors.Is.
var (
	ErrPathNotFound = errors.New("caminho não encontrado")
	ErrPathExists   = errors.New("caminho já existe")
	ErrNoSpace      = errors.New("espaço insuficiente no contêiner")
	ErrHashMismatch = errors.New("hash divergente")
)

// indexPayload é o espaço de JSON de um bloco da cadeia do índice em
// contêiner não cifrado: os últimos 8 bytes do bloco guardam o ponteiro
// para o próximo (0 encerra a cadeia). Em contêiner cifrado, a capacidade
// é menor e obtida de Container.IndexPayload — por isso os cálculos
// recebem o payload como parâmetro.
const indexPayload = contenedor.BlockSize - 8

// blockData é uma gravação de bloco pendente em uma atualização.
type blockData struct {
	num  uint64
	data []byte
}

// selador transforma o payload de um bloco (JSON do índice + ponteiro, ou
// conteúdo de dados) no bloco físico completo: cifra.SealBlock em contêiner
// cifrado; preenchimento com zeros senão.
type selador func(plaintext []byte) ([]byte, error)

// recuperar aplica a recuperação do journal na abertura: toda operação
// começa por aqui, para que um contêiner com journal pendente nunca seja
// lido em estado misto.
func recuperar(path string) error {
	if err := gravacao.Recover(path); err != nil {
		return fmt.Errorf("falha ao recuperar journal pendente: %w", err)
	}
	return nil
}

// readIndex carrega o índice em JSON e informa quais blocos a cadeia ocupa.
// Em contêiner cifrado da versão 4, cada bloco da cadeia é decifrado com
// OpenBlock e o ponteiro para o próximo fica dentro do payload cifrado.
func readIndex(c *contenedor.Container) (*indice.Index, []uint64, error) {
	h := c.Header()
	cur := h.IndexBlock
	var blocks []uint64
	var buf []byte
	visited := make(map[uint64]bool)
	for {
		if visited[cur] {
			return nil, nil, fmt.Errorf("%w: ciclo na cadeia do índice no bloco %d",
				indice.ErrCorruptIndex, cur)
		}
		if cur == 0 || cur >= h.TotalBlocks {
			return nil, nil, fmt.Errorf("%w: ponteiro de índice para bloco %d inválido",
				indice.ErrCorruptIndex, cur)
		}
		visited[cur] = true
		// só a versão 4 cifra o índice; nas anteriores a cadeia é clara
		var b []byte
		var err error
		if c.Cifrado() && c.Header().Version >= 4 {
			b, err = c.OpenBlock(cur)
		} else {
			b, err = c.ReadBlock(cur)
		}
		if err != nil {
			return nil, nil, err
		}
		blocks = append(blocks, cur)
		payload := c.IndexPayload()
		buf = append(buf, b[:payload]...)
		next := binary.LittleEndian.Uint64(b[payload:])
		if next == 0 {
			break
		}
		cur = next
	}
	// o preenchimento final é de zeros; JSON nunca contém byte nulo, então é
	// seguro cortar os zeros do fim
	end := len(buf)
	for end > 0 && buf[end-1] == 0 {
		end--
	}
	ix, err := indice.Unmarshal(buf[:end])
	if err != nil {
		return nil, nil, err
	}
	return ix, blocks, nil
}

// applyUpdate grava a nova imagem do contêiner (blocos de dados, cadeia do
// índice e cabeçalho) por meio de uma transação segura: as escritas são
// registradas no journal, sincronizadas e aplicadas só no commit. Contêiner
// cifrado da versão 3 é recusado: seu nonce determinístico é reutilizado a
// cada reescrita.
func applyUpdate(c *contenedor.Container, path string, hdr contenedor.Header, ix *indice.Index, oldIndexBlocks []uint64, dataBlocks []blockData) error {
	if err := c.EscritaV3Cifrado(); err != nil {
		return err
	}
	// blocos ocupados pelas entradas de arquivo
	used := make(map[uint64]bool)
	for _, e := range ix.Entries {
		for _, b := range e.Blocks {
			used[b] = true
		}
	}
	// candidatos a índice: blocos da cadeia atual primeiro (reuso), depois a
	// lista de livres
	avail := make([]uint64, 0, len(oldIndexBlocks)+len(ix.Free))
	seen := make(map[uint64]bool)
	for _, b := range oldIndexBlocks {
		if !used[b] && !seen[b] {
			avail = append(avail, b)
			seen[b] = true
		}
	}
	for _, b := range ix.Free {
		if !used[b] && !seen[b] {
			avail = append(avail, b)
			seen[b] = true
		}
	}
	chosen, blob, err := layoutIndex(ix, avail, c.IndexPayload())
	if err != nil {
		return err
	}

	tx, err := gravacao.Begin(path, contenedor.BlockSize)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			tx.Abort()
		}
	}()
	if err := writeContainer(tx, hdr, dataBlocks, chosen, blob, c.IndexPayload(), c.SealBlock); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("falha ao confirmar gravação: %w", err)
	}
	committed = true
	return nil
}

// writeContainer grava na transação os blocos de dados pendentes, a cadeia
// do índice e o cabeçalho apontando para o primeiro bloco da cadeia. O
// payload de cada bloco do índice é JSON + ponteiro de 8 bytes; em
// contêiner cifrado, o bloco inteiro é selado (nonce aleatório + tag).
func writeContainer(tx *gravacao.Transaction, hdr contenedor.Header, dataBlocks []blockData, chosen []uint64, blob []byte, payload int, selar selador) error {
	for _, bd := range dataBlocks {
		if err := tx.WriteBlock(bd.num, bd.data); err != nil {
			return err
		}
	}
	for i := 0; i < len(blob); i += payload {
		n := chosen[i/payload]
		// payload do bloco: fatia do JSON, zeros, ponteiro no fim
		p := make([]byte, payload+8)
		end := i + payload
		if end > len(blob) {
			end = len(blob)
		}
		copy(p, blob[i:end])
		if i+payload < len(blob) {
			binary.LittleEndian.PutUint64(p[payload:], chosen[i/payload+1])
		}
		blk, err := selar(p)
		if err != nil {
			return err
		}
		if err := tx.WriteBlock(n, blk); err != nil {
			return err
		}
	}
	newHdr := hdr
	newHdr.IndexBlock = chosen[0]
	// toda escrita produz a versão corrente do formato: contêineres versão 1
	// e 2 são atualizados na primeira alteração (a estrutura é idêntica)
	newHdr.Version = contenedor.CurrentVersion
	hb, err := newHdr.Marshal()
	if err != nil {
		return err
	}
	return tx.WriteHeader(hb)
}

// layoutIndex escolhe os blocos da cadeia do índice e calcula a lista de
// livres final. A escolha é iterada porque a própria lista de livres é
// serializada dentro do índice: mudar o número de blocos do índice muda o
// tamanho do índice. payload é o espaço de JSON por bloco da cadeia.
func layoutIndex(ix *indice.Index, avail []uint64, payload int) ([]uint64, []byte, error) {
	probe := indice.Index{Entries: ix.Entries}
	b0, err := indice.Marshal(&probe)
	if err != nil {
		return nil, nil, err
	}
	k := (len(b0) + payload - 1) / payload
	if k < 1 {
		k = 1
	}
	var chosen []uint64
	var blob []byte
	for i := 0; i < 16; i++ {
		if k > len(avail) {
			return nil, nil, fmt.Errorf("%w: o índice precisa de %d blocos e há %d disponíveis",
				ErrNoSpace, k, len(avail))
		}
		chosen = avail[:k]
		chosenSet := make(map[uint64]bool, len(chosen))
		for _, b := range chosen {
			chosenSet[b] = true
		}
		free := make([]uint64, 0, len(avail)-k)
		for _, b := range avail {
			if !chosenSet[b] {
				free = append(free, b)
			}
		}
		ix.Free = free
		blob, err = indice.Marshal(ix)
		if err != nil {
			return nil, nil, err
		}
		need := (len(blob) + payload - 1) / payload
		if need == k {
			return chosen, blob, nil
		}
		k = need
	}
	return nil, nil, fmt.Errorf("%w: tamanho do índice não estabilizou", indice.ErrCorruptIndex)
}
