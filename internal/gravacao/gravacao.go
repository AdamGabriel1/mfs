// Package gravacao implementa a escrita segura do contêiner.
//
// Alterações em contêiner existente usam um journal (write-ahead log): as
// escritas pretendidas são registradas no arquivo-irmão <contêiner>.journal;
// só depois que o journal está durável, com marcador de conclusão, as
// escritas são aplicadas no contêiner. Se o processo cair no meio, a
// recuperação (Recover) termina a operação (journal com marcador) ou a
// descarta (journal sem marcador) — o contêiner nunca fica em estado misto.
//
// A criação de contêiner novo mantém o caminho arquivo temporário + rename
// atômico: o arquivo não existe antes do rename.
package gravacao

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Formato do journal: cabeçalho de 16 bytes (magic "MFSJ", versão uint16,
// tamanho de bloco uint32, 6 bytes reservados), seguido de registros de
// 8 + tamanho-de-bloco bytes (número do bloco uint64 + conteúdo completo),
// terminado pelo marcador de conclusão de 8 bytes "MFSJCOMT". A
// especificação completa está em docs/FORMATO.md.
const (
	journalMagic      = "MFSJ"
	journalVersion    = uint16(1)
	journalHeaderSize = 16
	commitMarker      = "MFSJCOMT"
	journalBlockSize  = 4096
	markerSize        = len(commitMarker)
	EstagioMarcador   = "antes-do-marcador"        // journal gravado, sem marcador
	EstagioAplicar    = "antes-de-aplicar"         // marcador durável, contêiner intacto
	EstagioRemover    = "antes-de-remover-journal" // contêiner já atualizado
	EstagioRename     = "antes-do-rename"          // criação: temporário pronto
)

// TestHook, quando definido, é chamado em cada estágio do commit para os
// testes simularem queda em cada etapa. Os estágios estão nas constantes
// Estagio*.
var TestHook func(estagio string) error

// Transaction é uma gravação pendente: journal para contêiner existente,
// temporário para contêiner novo.
type Transaction struct {
	destPath    string
	blockSize   int64
	journalPath string
	journal     *os.File
	main        *os.File
	marcador    bool // journal com marcador: a recuperação vai refazer
	novoArquivo bool // criação: temporário + rename
	tmpPath     string
	tmp         *os.File
	fechado     bool
}

// Begin abre uma transação de alteração sobre um contêiner existente: as
// escritas vão para o journal; o contêiner só é tocado no commit, depois do
// marcador durável.
func Begin(destPath string, blockSize int) (*Transaction, error) {
	main, err := os.OpenFile(destPath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("falha ao abrir contêiner para alteração: %w", err)
	}
	jp := journalPath(destPath)
	j, err := os.OpenFile(jp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		main.Close()
		return nil, fmt.Errorf("falha ao criar journal: %w", err)
	}
	hdr := make([]byte, journalHeaderSize)
	copy(hdr, journalMagic)
	binary.LittleEndian.PutUint16(hdr[4:], journalVersion)
	binary.LittleEndian.PutUint32(hdr[6:], uint32(blockSize))
	if _, err := j.Write(hdr); err != nil {
		main.Close()
		j.Close()
		os.Remove(jp)
		return nil, fmt.Errorf("falha ao gravar cabeçalho do journal: %w", err)
	}
	return &Transaction{
		destPath:    destPath,
		blockSize:   int64(blockSize),
		journalPath: jp,
		journal:     j,
		main:        main,
	}, nil
}

// BeginNew abre uma transação para um contêiner que ainda não existe.
func BeginNew(destPath string, blockSize int) (*Transaction, error) {
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".mfs-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("falha ao criar arquivo temporário: %w", err)
	}
	return &Transaction{
		destPath:    destPath,
		blockSize:   int64(blockSize),
		novoArquivo: true,
		tmpPath:     tmp.Name(),
		tmp:         tmp,
	}, nil
}

// WriteBlock grava data no bloco n: registra no journal (contêiner
// existente) ou escreve no temporário (criação), completando com zeros até o
// tamanho do bloco.
func (t *Transaction) WriteBlock(n uint64, data []byte) error {
	if int64(len(data)) > t.blockSize {
		return fmt.Errorf("dados de %d bytes excedem o bloco de %d bytes", len(data), t.blockSize)
	}
	buf := make([]byte, t.blockSize)
	copy(buf, data)
	if t.novoArquivo {
		if _, err := t.tmp.WriteAt(buf, int64(n)*t.blockSize); err != nil {
			return fmt.Errorf("falha ao gravar bloco %d: %w", n, err)
		}
		return nil
	}
	rec := make([]byte, 8+t.blockSize)
	binary.LittleEndian.PutUint64(rec, n)
	copy(rec[8:], buf)
	if _, err := t.journal.Write(rec); err != nil {
		return fmt.Errorf("falha ao registrar bloco %d no journal: %w", n, err)
	}
	return nil
}

// WriteHeader grava os 64 bytes do cabeçalho no início do bloco 0.
func (t *Transaction) WriteHeader(b []byte) error {
	if t.novoArquivo {
		if _, err := t.tmp.WriteAt(b, 0); err != nil {
			return fmt.Errorf("falha ao gravar cabeçalho: %w", err)
		}
		return nil
	}
	// o registro do journal guarda o bloco 0 completo: lê o estado atual e
	// sobrepõe o cabeçalho
	atual := make([]byte, t.blockSize)
	if _, err := t.main.ReadAt(atual, 0); err != nil &&
		!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("falha ao ler bloco 0 atual: %w", err)
	}
	copy(atual, b)
	return t.WriteBlock(0, atual)
}

// Truncate ajusta o tamanho total do contêiner (só na criação).
func (t *Transaction) Truncate(size int64) error {
	if !t.novoArquivo {
		return fmt.Errorf("ajuste de tamanho não suportado em journal")
	}
	if err := t.tmp.Truncate(size); err != nil {
		return fmt.Errorf("falha ao ajustar tamanho do contêiner: %w", err)
	}
	return nil
}

// Commit torna a alteração permanente. Contêiner existente: sincroniza o
// journal, grava o marcador de conclusão, aplica os blocos no contêiner e
// remove o journal. Criação: sincroniza o temporário e renomeia sobre o
// destino. Se falhar no meio, o estado fica para a recuperação (Recover):
// antes ou depois da operação, nunca misto.
func (t *Transaction) Commit() error {
	if t.novoArquivo {
		if err := t.tmp.Sync(); err != nil {
			return fmt.Errorf("falha ao sincronizar temporário: %w", err)
		}
		if TestHook != nil {
			if err := TestHook(EstagioRename); err != nil {
				return fmt.Errorf("falha simulada antes do rename: %w", err)
			}
		}
		if err := t.tmp.Close(); err != nil {
			return fmt.Errorf("falha ao fechar temporário: %w", err)
		}
		if err := os.Rename(t.tmpPath, t.destPath); err != nil {
			return fmt.Errorf("falha ao substituir contêiner: %w", err)
		}
		syncDir(filepath.Dir(t.destPath))
		return nil
	}

	if err := t.journal.Sync(); err != nil {
		t.fecha()
		return fmt.Errorf("falha ao sincronizar journal: %w", err)
	}
	if TestHook != nil {
		if err := TestHook(EstagioMarcador); err != nil {
			t.fecha()
			return fmt.Errorf("falha simulada antes do marcador: %w", err)
		}
	}
	if _, err := t.journal.WriteString(commitMarker); err != nil {
		t.fecha()
		return fmt.Errorf("falha ao gravar marcador: %w", err)
	}
	if err := t.journal.Sync(); err != nil {
		t.fecha()
		return fmt.Errorf("falha ao sincronizar marcador: %w", err)
	}
	t.marcador = true
	if TestHook != nil {
		if err := TestHook(EstagioAplicar); err != nil {
			t.fecha()
			return fmt.Errorf("falha simulada antes de aplicar: %w", err)
		}
	}
	if err := t.aplicarJournal(); err != nil {
		t.fecha()
		return fmt.Errorf("falha ao aplicar journal: %w", err)
	}
	if err := t.main.Sync(); err != nil {
		t.fecha()
		return fmt.Errorf("falha ao sincronizar contêiner: %w", err)
	}
	if TestHook != nil {
		if err := TestHook(EstagioRemover); err != nil {
			t.fecha()
			return fmt.Errorf("falha simulada antes de remover journal: %w", err)
		}
	}
	// journal aplicado e sincronizado: nada resta a recuperar, pode ser
	// removido (uma queda aqui deixa o journal para o Recover refazer, o que
	// é idempotente)
	t.marcador = false
	t.fecha()
	return nil
}

// Abort descarta a transação. Sem marcador, o contêiner nunca foi tocado e
// o journal é removido; com marcador, o journal fica para a recuperação
// refazer na próxima abertura.
func (t *Transaction) Abort() {
	t.fecha()
}

// aplicarJournal lê os registros do journal e os escreve no contêiner, na
// ordem em que foram registrados (última escrita de um bloco vence).
func (t *Transaction) aplicarJournal() error {
	data, err := os.ReadFile(t.journalPath)
	if err != nil {
		return fmt.Errorf("falha ao reler journal: %w", err)
	}
	body, ok := parseJournal(data)
	if !ok {
		return errors.New("journal incompleto")
	}
	for len(body) > 0 {
		blk := binary.LittleEndian.Uint64(body)
		content := body[8 : 8+t.blockSize]
		if _, err := t.main.WriteAt(content, int64(blk)*t.blockSize); err != nil {
			return fmt.Errorf("falha ao gravar bloco %d: %w", blk, err)
		}
		body = body[8+t.blockSize:]
	}
	return nil
}

// fecha encerra os identificadores e, se não há marcador, remove o journal:
// o contêiner nunca foi tocado. Com marcador, o journal fica para o Recover.
func (t *Transaction) fecha() {
	if t.fechado {
		return
	}
	t.fechado = true
	if t.novoArquivo {
		t.tmp.Close()
		return
	}
	t.journal.Close()
	t.main.Close()
	if !t.marcador {
		os.Remove(t.journalPath)
		syncDir(filepath.Dir(t.destPath))
	}
}

// journalPath devolve o caminho do journal-irmão do contêiner.
func journalPath(destPath string) string { return destPath + ".journal" }

// Recover aplica a recuperação na abertura: se existe journal do contêiner,
// termina a operação (journal com marcador de conclusão: refaz as escritas,
// de forma idempotente) ou a descarta (sem marcador: o contêiner nunca foi
// tocado). Sem journal, não faz nada.
func Recover(path string) error {
	jp := journalPath(path)
	if _, err := os.Stat(jp); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("falha ao examinar journal de %s: %w", path, err)
	}
	data, err := os.ReadFile(jp)
	if err != nil {
		return fmt.Errorf("falha ao ler journal de %s: %w", path, err)
	}
	body, comMarcador := parseJournal(data)
	if !comMarcador {
		// só descarta o que pode ser journal nosso interrompido (curto, com o
		// magic ou zerado por queda); outro arquivo com esse nome não é apagado
		if len(data) >= journalHeaderSize && !bytes.HasPrefix(data, []byte(journalMagic)) &&
			len(bytes.Trim(data, "\x00")) != 0 {
			return fmt.Errorf("%s não é um journal do mfs: mova-o para abrir o contêiner", jp)
		}
		// journal sem marcador: operação não confirmada, o contêiner nunca
		// foi tocado — descarta
		if err := os.Remove(jp); err != nil {
			return fmt.Errorf("falha ao descartar journal: %w", err)
		}
		syncDir(filepath.Dir(path))
		return nil
	}

	main, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("falha ao abrir contêiner para recuperação: %w", err)
	}
	defer main.Close()
	bs := int64(journalBlockSize)
	for len(body) > 0 {
		blk := binary.LittleEndian.Uint64(body)
		if _, err := main.WriteAt(body[8:8+bs], int64(blk)*bs); err != nil {
			return fmt.Errorf("falha ao refazer bloco %d: %w", blk, err)
		}
		body = body[8+bs:]
	}
	if err := main.Sync(); err != nil {
		return fmt.Errorf("falha ao sincronizar contêiner recuperado: %w", err)
	}
	if err := os.Remove(jp); err != nil {
		return fmt.Errorf("falha ao remover journal aplicado: %w", err)
	}
	syncDir(filepath.Dir(path))
	return nil
}

// parseJournal devolve os registros de um journal confirmado. Qualquer outra
// coisa (truncado, sem marcador) devolve falso: o contêiner não foi tocado. O
// marcador só vale alinhado ao fim de um registro, para que conteúdo de
// arquivo cortado no meio não se passe por confirmação.
func parseJournal(data []byte) (body []byte, comMarcador bool) {
	const registro = 8 + journalBlockSize
	n := len(data) - journalHeaderSize - markerSize
	if n < 0 || n%registro != 0 || !bytes.HasPrefix(data, []byte(journalMagic)) ||
		binary.LittleEndian.Uint32(data[6:10]) != journalBlockSize ||
		!bytes.HasSuffix(data, []byte(commitMarker)) {
		return nil, false
	}
	return data[journalHeaderSize : len(data)-markerSize], true
}

// DiscardJournal encerra um journal pendente antes de um contêiner ser
// recriado no mesmo caminho: sem isso ele seria aplicado sobre o novo.
func DiscardJournal(path string) error {
	_ = Recover(path) // melhor esforço: deixa o antigo consistente até o rename
	if err := os.Remove(journalPath(path)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("falha ao remover journal antigo: %w", err)
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir é melhor esforço: nem todo sistema dá suporte a sincronizar
// diretórios, e a essa altura a gravação já foi concluída.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}
