package operacoes

import (
	"fmt"

	"mfs/internal/contenedor"
	"mfs/internal/indice"
)

// Remove apaga a entrada de path do índice e devolve os blocos dela à lista
// de livres, regravando o contêiner com gravação segura.
func Remove(containerPath, path string) error {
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
	ix, oldIndexBlocks, err := readIndex(c)
	if err != nil {
		return err
	}
	e, ok := ix.Find(path)
	if !ok {
		return fmt.Errorf("%w: %s", ErrPathNotFound, path)
	}
	ix.Remove(path)
	// devolve à lista de livres apenas os blocos exclusivos: bloco
	// compartilhado com outra entrada fica (o espaço vira buraco no bloco)
	devolverBlocos(ix, e)
	return applyUpdate(c, containerPath, c.Header(), ix, oldIndexBlocks, nil)
}
