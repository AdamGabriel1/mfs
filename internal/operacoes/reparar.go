package operacoes

import (
	"fmt"

	"mfs/internal/contenedor"
)

// Repair reconstrói a lista de livres a partir das entradas e da cadeia do
// índice, e regrava o contêiner com gravação segura. Não altera os dados das
// entradas: entradas com hash divergente são apenas reportadas em warnings
// (devolvidas), para o chamador decidir o que fazer.
func Repair(path string) (warnings []string, err error) {
	if err := recuperar(path); err != nil {
		return nil, err
	}
	c, err := contenedor.Open(path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	h := c.Header()
	ix, indexBlocks, err := readIndex(c)
	if err != nil {
		return nil, err
	}

	// blocos ocupados (não vão à lista de livres): cadeia do índice e blocos
	// das entradas — inclusive compartilhados por empacotamento
	occupied := make(map[uint64]bool)
	for _, b := range indexBlocks {
		occupied[b] = true
	}
	// conflito segue a mesma regra de entryProblemsInto: sobreposição de
	// bytes é o único conflito entre entradas; blocos compartilhados com
	// intervalos disjuntos são válidos
	donos := make(map[uint64][]intervalo)
	indexSet := make(map[uint64]bool, len(indexBlocks))
	for _, b := range indexBlocks {
		indexSet[b] = true
	}
	for _, e := range ix.Entries {
		for _, b := range e.Blocks {
			if b == 0 || b >= h.TotalBlocks {
				warnings = append(warnings, fmt.Sprintf("%s: bloco %d fora do intervalo (entrada preservada no índice)", e.Path, b))
				continue
			}
			occupied[b] = true
			if indexSet[b] {
				warnings = append(warnings, fmt.Sprintf("%s: bloco %d também usado pela cadeia do índice (entrada preservada)", e.Path, b))
			}
		}
		for b, ivs := range intervalosPorBloco(e, c.DataCap()) {
			for _, iv := range ivs {
				for _, prev := range donos[b] {
					if iv.inicio < prev.fim && prev.inicio < iv.fim {
						warnings = append(warnings, fmt.Sprintf(
							"bytes %d..%d de %s e %d..%d de %s se sobrepõem no bloco %d (entradas preservadas)",
							iv.inicio, iv.fim, iv.caminho, prev.inicio, prev.fim, prev.caminho, b))
					}
				}
			}
			donos[b] = append(donos[b], ivs...)
		}
		// hash divergente e outros problemas de entrada são reportados,
		// nunca corrigidos: reparar é sobre alocação, não sobre conteúdo
		entryProblemsInto(c, h, e, map[uint64]bool{}, map[uint64]bool{}, map[uint64][]intervalo{}, &warnings)
	}
	ix.Free = nil
	for b := uint64(1); b < h.TotalBlocks; b++ {
		if !occupied[b] {
			ix.Free = append(ix.Free, b)
		}
	}

	if err := applyUpdate(c, path, h, ix, indexBlocks, nil); err != nil {
		return warnings, fmt.Errorf("falha ao regravar contêiner reparado: %w", err)
	}
	return warnings, nil
}
