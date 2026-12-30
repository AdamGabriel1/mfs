package operacoes

import (
	"fmt"
	"io"

	"mfs/internal/contenedor"
)

// List escreve em w a listagem das entradas em ordem alfabética, com
// tamanho, data de inclusão e caminho.
func List(containerPath string, w io.Writer) error {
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
	ix.SortEntries()
	for _, e := range ix.Entries {
		fmt.Fprintf(w, "%10d  %s  %s\n", e.Size, e.Modified.Format("2006-01-02 15:04"), e.Path)
	}
	fmt.Fprintf(w, "%d arquivo(s), %d bloco(s) livre(s)\n", len(ix.Entries), len(ix.Free))
	return nil
}
