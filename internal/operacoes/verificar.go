package operacoes

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"mfs/internal/contenedor"
	"mfs/internal/indice"
)

// Verify confere o contêiner de ponta a ponta: cabeçalho (validado na
// abertura), índice, hash de cada arquivo, blocos dentro do intervalo e
// nenhum bloco em dois lugares ao mesmo tempo. Devolve a lista de problemas;
// lista vazia significa íntegro. Erros que impedem a verificação em si (por
// exemplo, cabeçalho corrompido) voltam como erro.
func Verify(containerPath string) ([]string, error) {
	if err := recuperar(containerPath); err != nil {
		return nil, err
	}
	c, err := contenedor.Open(containerPath)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	h := c.Header()

	var problems []string
	ix, indexBlocks, err := readIndex(c)
	if err != nil {
		return append(problems, fmt.Sprintf("índice: %v", err)), nil
	}

	freeSet := make(map[uint64]bool)
	for _, b := range ix.Free {
		if b == 0 || b >= h.TotalBlocks {
			problems = append(problems, fmt.Sprintf("lista de livres: bloco %d fora do intervalo", b))
			continue
		}
		if freeSet[b] {
			problems = append(problems, fmt.Sprintf("lista de livres: bloco %d repetido", b))
			continue
		}
		freeSet[b] = true
	}

	indexSet := make(map[uint64]bool)
	for _, b := range indexBlocks {
		indexSet[b] = true
		if freeSet[b] {
			problems = append(problems, fmt.Sprintf("bloco %d da cadeia do índice também está na lista de livres", b))
		}
	}

	// bloco -> intervalos ocupados pelas entradas (empacotamento pode
	// compartilhar bloco com intervalos disjuntos)
	donos := make(map[uint64][]intervalo)
	for _, e := range ix.Entries {
		entryProblemsInto(c, h, e, freeSet, indexSet, donos, &problems)
	}
	// invariante do formato (docs/FORMATO.md): cada bloco de 1 a total-1
	// pertence a exatamente um conjunto — blocos de alguma entrada, cadeia
	// do índice ou lista de livres
	for b := uint64(1); b < h.TotalBlocks; b++ {
		if !freeSet[b] && !indexSet[b] {
			if len(donos[b]) == 0 {
				problems = append(problems, fmt.Sprintf(
					"bloco %d sem dono: não pertence a nenhuma entrada, à cadeia do índice nem à lista de livres", b))
			}
		}
	}
	return problems, nil
}

// intervalo é a faixa de bytes que uma entrada ocupa num bloco.
type intervalo struct {
	inicio  int
	fim     int
	caminho string
}

// intervalosPorBloco devolve, para cada bloco da entrada, os intervalos de
// bytes que ela ocupa. Entrada de bloco único usa [deslocamento, +tamanho);
// entrada de múltiplos blocos ocupa blocos cheios, exceto a cauda do
// último. cap é a capacidade útil do bloco de dados.
func intervalosPorBloco(e indice.Entry, cap int) map[uint64][]intervalo {
	porBloco := make(map[uint64][]intervalo)
	if len(e.Blocks) == 1 {
		iv := intervalo{inicio: e.Deslocamento, fim: e.Deslocamento + int(e.Size), caminho: e.Path}
		porBloco[e.Blocks[0]] = append(porBloco[e.Blocks[0]], iv)
	} else if len(e.Blocks) > 1 {
		for i, b := range e.Blocks {
			inicio, fim := 0, cap
			if i == len(e.Blocks)-1 {
				fim = int(e.Size - int64(i)*int64(cap))
			}
			porBloco[b] = append(porBloco[b], intervalo{inicio: inicio, fim: fim, caminho: e.Path})
		}
	}
	return porBloco
}

// entryProblemsInto acrescenta a problems tudo o que há de errado com uma
// entrada: caminho, tamanho, blocos (fora do intervalo, em conflito com a
// lista de livres, com a cadeia do índice ou com outra entrada por bytes
// sobrepostos) e hash. É o núcleo compartilhado entre Verify e Repair.
func entryProblemsInto(c *contenedor.Container, h contenedor.Header, e indice.Entry, freeSet, indexSet map[uint64]bool, donos map[uint64][]intervalo, problems *[]string) {
	if err := indice.ValidatePath(e.Path); err != nil {
		*problems = append(*problems, fmt.Sprintf("%s: caminho inválido (%v)", e.Path, err))
	}
	if e.Size < 0 {
		*problems = append(*problems, fmt.Sprintf("%s: tamanho negativo (%d)", e.Path, e.Size))
	}
	if !sizeCompativel(e.Size, len(e.Blocks), e.Deslocamento, int64(c.DataCap())) {
		*problems = append(*problems, fmt.Sprintf("%s: tamanho %d incompatível com %d bloco(s) e deslocamento %d",
			e.Path, e.Size, len(e.Blocks), e.Deslocamento))
	}
	for _, b := range e.Blocks {
		if b == 0 || b >= h.TotalBlocks {
			*problems = append(*problems, fmt.Sprintf("%s: bloco %d fora do intervalo", e.Path, b))
			continue
		}
		if freeSet[b] {
			*problems = append(*problems, fmt.Sprintf("bloco %d usado por %s e também na lista de livres", b, e.Path))
		}
		if indexSet[b] {
			*problems = append(*problems, fmt.Sprintf("bloco %d usado por %s e pela cadeia do índice", b, e.Path))
		}
	}
	// intervalos ocupados por esta entrada, por bloco, com checagem de
	// sobreposição contra entradas anteriores no mesmo bloco
	porBloco := intervalosPorBloco(e, c.DataCap())
	for b, ivs := range porBloco {
		for _, iv := range ivs {
			for _, prev := range donos[b] {
				if iv.inicio < prev.fim && prev.inicio < iv.fim {
					*problems = append(*problems, fmt.Sprintf(
						"bytes %d..%d de %s e %d..%d de %s se sobrepõem no bloco %d",
						iv.inicio, iv.fim, iv.caminho, prev.inicio, prev.fim, prev.caminho, b))
				}
			}
		}
		donos[b] = append(donos[b], ivs...)
	}
	hh := sha256.New()
	if err := c.StreamBlocks(e.Blocks, e.Size, e.Deslocamento, hh); err != nil {
		*problems = append(*problems, fmt.Sprintf("%s: %v", e.Path, err))
	} else if got := hex.EncodeToString(hh.Sum(nil)); got != e.SHA256 {
		*problems = append(*problems, fmt.Sprintf("hash divergente: %s (esperado %s, obtido %s)",
			e.Path, e.SHA256, got))
	}
}

// sizeCompativel confere se o tamanho declarado bate com a quantidade de
// blocos, o deslocamento e a capacidade útil do bloco: arquivo vazio não tem
// bloco; com deslocamento, a entrada é de bloco único e o conteúdo cabe a
// partir dele; sem deslocamento, (n-1) blocos cheios não bastam e n blocos
// sobram.
func sizeCompativel(size int64, blocks int, deslocamento int, cap int64) bool {
	if size == 0 {
		return blocks == 0 && deslocamento == 0
	}
	if deslocamento > 0 {
		return blocks == 1 && int64(deslocamento)+size <= cap
	}
	if blocks <= 0 {
		return false
	}
	return int64(blocks-1)*cap < size && size <= int64(blocks)*cap
}
