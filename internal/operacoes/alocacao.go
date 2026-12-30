package operacoes

import (
	"sort"

	"mfs/internal/indice"
)

// Helpers de alocação para o empacotamento de arquivos pequenos (versão 2
// do formato): a cauda de um arquivo que cabe em um bloco é empacotada no
// mesmo bloco de outros arquivos pequenos, com deslocamento por entrada.
//
// shortcut: empacotamento é append no fim do maior uso do bloco; buracos
// deixados por remoção no meio do bloco não são reaproveitados, melhorar com
// contabilidade de intervalos livres por bloco.

// usoDeBlocos devolve, para cada bloco referenciado por entradas de bloco
// único, o fim do intervalo ocupado (deslocamento + tamanho): o ponto a
// partir do qual uma nova cauda pode ser empacotada sem colidir. Entradas de
// múltiplos blocos não participam: seus blocos são dedicados.
func usoDeBlocos(ix *indice.Index) map[uint64]int {
	uso := make(map[uint64]int)
	for _, e := range ix.Entries {
		if len(e.Blocks) == 1 {
			fim := e.Deslocamento + int(e.Size)
			if fim > uso[e.Blocks[0]] {
				uso[e.Blocks[0]] = fim
			}
		}
	}
	return uso
}

// alocarPequeno escolhe bloco e deslocamento para o conteúdo de size bytes
// de um arquivo que cabe em um bloco (cap é a capacidade útil do bloco,
// menor em contêiner cifrado). Tenta empacotar no fim do uso de um bloco já
// ocupado (determinístico: menor número de bloco); se não couber em nenhum,
// usa um bloco livre novo.
func alocarPequeno(ix *indice.Index, size int64, cap int64) (bloco uint64, deslocamento int, err error) {
	uso := usoDeBlocos(ix)
	candidatos := make([]uint64, 0, len(uso))
	for b, fim := range uso {
		if int64(fim)+size <= cap {
			candidatos = append(candidatos, b)
		}
	}
	sort.Slice(candidatos, func(i, j int) bool { return candidatos[i] < candidatos[j] })
	if len(candidatos) > 0 {
		b := candidatos[0]
		return b, uso[b], nil
	}
	if len(ix.Free) == 0 {
		return 0, 0, errSemEspaco(size)
	}
	return ix.Free[0], 0, nil
}

// devolverBlocos devolve à lista de livres apenas os blocos da entrada que
// não são usados por outra entrada: bloco compartilhado por empacotamento
// fica onde está (o espaço da entrada vira buraco no bloco).
func devolverBlocos(ix *indice.Index, e indice.Entry) {
	outros := make(map[uint64]bool)
	for _, o := range ix.Entries {
		if o.Path == e.Path {
			continue
		}
		for _, b := range o.Blocks {
			outros[b] = true
		}
	}
	for _, b := range e.Blocks {
		if !outros[b] {
			ix.Free = append(ix.Free, b)
		}
	}
}
