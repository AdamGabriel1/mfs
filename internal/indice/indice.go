// Package indice guarda o índice do contêiner: entradas de arquivos e lista
// de blocos livres. O índice é serializado em JSON — legível e fácil de
// depurar (ver docs/DECISOES.md).
package indice

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"mfs/internal/contenedor"
)

// ErrCorruptIndex é devolvido quando o índice não pode ser interpretado.
var ErrCorruptIndex = errors.New("índice corrompido")

// Entry descreve um arquivo guardado no contêiner. Modified existe apenas
// para alimentar a listagem; não faz parte da integridade.
//
// Deslocamento é o empacotamento de arquivos pequenos (versão 2 do formato):
// bytes dentro do primeiro (e único) bloco onde o conteúdo começa. Entradas
// com deslocamento 0 e ausente (omitempty) têm o comportamento clássico de
// blocos exclusivos.
type Entry struct {
	Path         string    `json:"caminho"`
	Size         int64     `json:"tamanho"`
	Blocks       []uint64  `json:"blocos"`
	Deslocamento int       `json:"deslocamento,omitempty"`
	SHA256       string    `json:"sha256"`
	Modified     time.Time `json:"modificado"`
}

// Index é o índice completo do contêiner.
type Index struct {
	Entries []Entry  `json:"entradas"`
	Free    []uint64 `json:"livres"`
}

// Find devolve a entrada de path, se existir.
func (ix *Index) Find(path string) (Entry, bool) {
	for _, e := range ix.Entries {
		if e.Path == path {
			return e, true
		}
	}
	return Entry{}, false
}

// Remove apaga a entrada de path e informa se existia.
func (ix *Index) Remove(path string) bool {
	for i, e := range ix.Entries {
		if e.Path == path {
			ix.Entries = append(ix.Entries[:i], ix.Entries[i+1:]...)
			return true
		}
	}
	return false
}

// SortEntries ordena as entradas por caminho (alfabético).
func (ix *Index) SortEntries() {
	sort.Slice(ix.Entries, func(i, j int) bool { return ix.Entries[i].Path < ix.Entries[j].Path })
}

// Marshal serializa o índice em JSON com indentação, para facilitar depuração.
func Marshal(ix *Index) ([]byte, error) {
	b, err := json.MarshalIndent(ix, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("falha ao serializar índice: %w", err)
	}
	return b, nil
}

// Unmarshal interpreta o JSON do índice e valida as entradas.
func Unmarshal(b []byte) (*Index, error) {
	var ix Index
	if err := json.Unmarshal(b, &ix); err != nil {
		return nil, fmt.Errorf("%w: JSON inválido: %w", ErrCorruptIndex, err)
	}
	for _, e := range ix.Entries {
		if err := ValidatePath(e.Path); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCorruptIndex, err)
		}
		if e.Size < 0 {
			return nil, fmt.Errorf("%w: tamanho negativo em %s", ErrCorruptIndex, e.Path)
		}
		if err := validarDeslocamento(e); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrCorruptIndex, e.Path, err)
		}
	}
	return &ix, nil
}

// validarDeslocamento confere o campo de empacotamento: deslocamento só
// existe em entrada de bloco único, cabe dentro do bloco e o conteúdo cabe
// a partir dele. Zero significa blocos exclusivos clássicos.
func validarDeslocamento(e Entry) error {
	if e.Deslocamento == 0 {
		return nil
	}
	if e.Deslocamento < 0 || e.Deslocamento >= contenedor.BlockSize {
		return fmt.Errorf("deslocamento %d fora do bloco", e.Deslocamento)
	}
	if len(e.Blocks) != 1 {
		return fmt.Errorf("deslocamento %d exige bloco único, entrada tem %d blocos", e.Deslocamento, len(e.Blocks))
	}
	if e.Size < 0 || e.Deslocamento+int(e.Size) > contenedor.BlockSize {
		return fmt.Errorf("conteúdo de %d bytes a partir do deslocamento %d não cabe no bloco", e.Size, e.Deslocamento)
	}
	return nil
}

// ValidatePath confere as regras de caminho do contêiner: UTF-8 válido, começa
// com '/', sem '..', sem barra duplicada ou final, sem byte nulo.
func ValidatePath(p string) error {
	if p == "" || p == "/" {
		return errors.New("caminho vazio")
	}
	if !utf8.ValidString(p) {
		return errors.New("caminho não é UTF-8 válido")
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("caminho %q não começa com '/'", p)
	}
	if strings.Contains(p, "\x00") {
		return errors.New("caminho contém byte nulo")
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" {
			return fmt.Errorf("caminho %q contém barra duplicada ou final", p)
		}
		if seg == "." || seg == ".." {
			return fmt.Errorf("caminho %q contém segmento proibido", p)
		}
	}
	return nil
}
