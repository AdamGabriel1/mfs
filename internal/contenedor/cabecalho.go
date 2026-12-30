// Package contenedor lê e valida o cabeçalho e os blocos do contêiner MFS.
//
// O bloco 0 é o cabeçalho de 64 bytes; os demais blocos são conteúdo bruto,
// sem cabeçalho próprio. A especificação completa está em docs/FORMATO.md.
package contenedor

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"mfs/internal/cifra"
)

// Constantes do formato (ver docs/FORMATO.md).
const (
	Magic          = "MFS1"
	HeaderSize     = 64
	BlockSize      = 4096
	MinVersion     = 1
	CurrentVersion = 4

	offsetVersion     = 4
	offsetBlockSize   = 6
	offsetIndexBlock  = 10
	offsetTotalBlocks = 18
	offsetChecksum    = 40
	offsetSalt        = 48
)

// ErrEscritaV3Cifrado: contêiner cifrado versão 3 usa nonce determinístico
// por bloco, que é reutilizado a cada reescrita — inseguro. A escrita é
// recusada; a leitura continua para extração e recriação do contêiner.
var ErrEscritaV3Cifrado = errors.New("contêiner cifrado da versão 3 tem nonce reutilizado: extraia os arquivos e recrie o contêiner")

// ErrInvalidContainer é devolvido quando o arquivo não é um contêiner MFS
// válido (magic errado, checksum divergente, versão não suportada etc.).
var ErrInvalidContainer = errors.New("contêiner inválido")

// Header é o cabeçalho do contêiner, guardado no bloco 0. Salt diferente de
// zero significa contêiner criptografado (versão 3): blocos de dados em
// AES-256-GCM, chave derivada da senha por PBKDF2.
type Header struct {
	Version     uint16
	BlockSize   uint32
	IndexBlock  uint64 // primeiro bloco da cadeia do índice
	TotalBlocks uint64 // inclui o bloco 0 (cabeçalho)
	Salt        [cifra.SaltSize]byte
}

// SaltZerado informa se o contêiner não é criptografado.
func (h Header) SaltZerado() bool {
	return bytes.Equal(h.Salt[:], make([]byte, cifra.SaltSize))
}

// Marshal serializa o cabeçalho nos 64 bytes do bloco 0. O checksum cobre os
// primeiros 40 bytes e guarda apenas os 8 primeiros bytes do SHA-256 — o
// resto é reservado (zeros) ou salt de criptografia (versão 3).
func (h Header) Marshal() ([]byte, error) {
	if h.BlockSize != BlockSize {
		return nil, fmt.Errorf("tamanho de bloco %d não suportado (esperado %d)", h.BlockSize, BlockSize)
	}
	buf := make([]byte, HeaderSize)
	copy(buf, Magic)
	binary.LittleEndian.PutUint16(buf[offsetVersion:], h.Version)
	binary.LittleEndian.PutUint32(buf[offsetBlockSize:], h.BlockSize)
	binary.LittleEndian.PutUint64(buf[offsetIndexBlock:], h.IndexBlock)
	binary.LittleEndian.PutUint64(buf[offsetTotalBlocks:], h.TotalBlocks)
	sum := sha256.Sum256(buf[:offsetChecksum])
	copy(buf[offsetChecksum:offsetChecksum+8], sum[:8])
	copy(buf[offsetSalt:], h.Salt[:])
	return buf, nil
}

// ParseHeader valida os 64 bytes do bloco 0 e devolve o cabeçalho.
func ParseHeader(b []byte) (Header, error) {
	if len(b) != HeaderSize {
		return Header{}, fmt.Errorf("%w: cabeçalho com %d bytes (esperado %d)", ErrInvalidContainer, len(b), HeaderSize)
	}
	if !bytes.Equal(b[:4], []byte(Magic)) {
		return Header{}, fmt.Errorf("%w: magic %q não reconhecido", ErrInvalidContainer, b[:4])
	}
	// o checksum é conferido antes de confiar nos demais campos
	sum := sha256.Sum256(b[:offsetChecksum])
	if !bytes.Equal(sum[:8], b[offsetChecksum:offsetChecksum+8]) {
		return Header{}, fmt.Errorf("%w: checksum do cabeçalho divergente", ErrInvalidContainer)
	}
	// os bytes reservados 26..39 são zeros por especificação; lixo ali é
	// corrupção e deixaria o round trip instável
	if !bytes.Equal(b[26:offsetChecksum], make([]byte, offsetChecksum-26)) {
		return Header{}, fmt.Errorf("%w: bytes reservados do cabeçalho não estão zerados", ErrInvalidContainer)
	}
	h := Header{
		Version:     binary.LittleEndian.Uint16(b[offsetVersion:]),
		BlockSize:   binary.LittleEndian.Uint32(b[offsetBlockSize:]),
		IndexBlock:  binary.LittleEndian.Uint64(b[offsetIndexBlock:]),
		TotalBlocks: binary.LittleEndian.Uint64(b[offsetTotalBlocks:]),
	}
	// versões aceitas: 1 a 4. A 2 difere da 1 pelo journal; a 3, pela
	// criptografia por bloco com nonce determinístico (salt nos bytes
	// 48..63); a 4, pelo nonce aleatório por bloco e índice cifrado
	if h.Version < MinVersion || h.Version > CurrentVersion {
		return Header{}, fmt.Errorf("%w: versão %d não suportada (suportadas: %d a %d)",
			ErrInvalidContainer, h.Version, MinVersion, CurrentVersion)
	}
	// antes da versão 3, os bytes 48..63 são reservados e devem ser zeros;
	// da 3 em diante, são o salt de criptografia (zero = sem criptografia)
	if h.Version < 3 {
		if !bytes.Equal(b[offsetSalt:], make([]byte, HeaderSize-offsetSalt)) {
			return Header{}, fmt.Errorf("%w: bytes reservados do cabeçalho não estão zerados", ErrInvalidContainer)
		}
	} else {
		copy(h.Salt[:], b[offsetSalt:])
	}
	if h.BlockSize != BlockSize {
		return Header{}, fmt.Errorf("%w: tamanho de bloco %d não suportado", ErrInvalidContainer, h.BlockSize)
	}
	if h.TotalBlocks < 2 {
		return Header{}, fmt.Errorf("%w: contêiner com apenas %d blocos", ErrInvalidContainer, h.TotalBlocks)
	}
	if h.IndexBlock == 0 || h.IndexBlock >= h.TotalBlocks {
		return Header{}, fmt.Errorf("%w: índice no bloco %d é inválido", ErrInvalidContainer, h.IndexBlock)
	}
	return h, nil
}

// Senha é a senha do contêiner criptografado, definida pelo chamador antes
// de abrir (CLI: variável de ambiente MFS_SENHA ou prompt). Nunca vem de
// argumento de linha de comando.
var Senha string

// Container é um contêiner aberto para leitura. Se o contêiner é
// criptografado (salt não zero), a chave é derivada na abertura.
type Container struct {
	file   *os.File
	header Header
	chave  []byte // nil quando o contêiner não é criptografado
}

// Open abre o contêiner, valida o cabeçalho e, se criptografado, deriva a
// chave da senha (campo/pacote Senha).
func Open(path string) (*Container, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("falha ao abrir %s: %w", path, err)
	}
	buf := make([]byte, HeaderSize)
	if _, err := io.ReadFull(f, buf); err != nil {
		f.Close()
		return nil, fmt.Errorf("%w: falha ao ler cabeçalho: %w", ErrInvalidContainer, err)
	}
	h, err := ParseHeader(buf)
	if err != nil {
		f.Close()
		return nil, err
	}
	var chave []byte
	if !h.SaltZerado() {
		if Senha == "" {
			f.Close()
			return nil, fmt.Errorf("%w: contêiner criptografado: forneça a senha (MFS_SENHA)",
				ErrInvalidContainer)
		}
		chave, err = cifra.DeriveKey(Senha, h.Salt[:])
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("falha ao derivar chave: %w", err)
		}
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("falha ao examinar %s: %w", path, err)
	}
	if st.Size() < int64(h.TotalBlocks)*BlockSize {
		f.Close()
		return nil, fmt.Errorf("%w: arquivo tem %d bytes, esperado ao menos %d",
			ErrInvalidContainer, st.Size(), int64(h.TotalBlocks)*BlockSize)
	}
	return &Container{file: f, header: h, chave: chave}, nil
}

// PrecisaSenha informa se o contêiner em path é criptografado (salt não
// zero). Tolerante a falhas: contêiner inexistente ou ilegível devolve falso
// — o erro próprio da operação aparece em seguida.
func PrecisaSenha(path string) bool {
	buf := make([]byte, HeaderSize)
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if _, err := io.ReadFull(f, buf); err != nil {
		return false
	}
	h, err := ParseHeader(buf)
	if err != nil {
		return false
	}
	return !h.SaltZerado()
}

// Close fecha o contêiner.
func (c *Container) Close() error { return c.file.Close() }

// Header devolve o cabeçalho lido na abertura.
func (c *Container) Header() Header { return c.header }

// Cifrado informa se o contêiner é criptografado.
func (c *Container) Cifrado() bool { return !c.header.SaltZerado() }

// DataCap devolve a capacidade útil de um bloco de dados: em contêiner
// cifrado, o nonce (12) e a tag GCM (16) ocupam espaço do bloco. Versão 4:
// 4096−12−16 = 4068. Versão 3 (apenas leitura): 4096−16 = 4080.
func (c *Container) DataCap() int {
	if !c.Cifrado() {
		return BlockSize
	}
	if c.header.Version <= 3 {
		return BlockSize - cifra.TagSize
	}
	return BlockSize - cifra.NonceSize - cifra.TagSize
}

// IndexPayload devolve os bytes de JSON de índice por bloco da cadeia: a
// capacidade útil menos os 8 bytes do ponteiro para o próximo bloco, que em
// contêiner cifrado da versão 4 fica dentro do payload cifrado.
func (c *Container) IndexPayload() int {
	return c.DataCap() - 8
}

// EscritaV3Cifrado devolve o erro de escrita proibida quando o contêiner é
// cifrado da versão 3: o nonce determinístico é reutilizado a cada reescrita.
func (c *Container) EscritaV3Cifrado() error {
	if c.header.Version == 3 && c.Cifrado() {
		return ErrEscritaV3Cifrado
	}
	return nil
}

// SealBlock cifra plaintext como um bloco físico completo (contêiner
// cifrado; sem cifra, devolve o plaintext completado com zeros). Em versão
// 3 cifrada devolve erro — esse formato não é escrito.
func (c *Container) SealBlock(plaintext []byte) ([]byte, error) {
	if !c.Cifrado() {
		if len(plaintext) > BlockSize {
			return nil, fmt.Errorf("plaintext de %d bytes excede o bloco", len(plaintext))
		}
		buf := make([]byte, BlockSize)
		copy(buf, plaintext)
		return buf, nil
	}
	if c.header.Version == 3 {
		return nil, ErrEscritaV3Cifrado
	}
	return cifra.SealBlock(c.chave, plaintext)
}

// OpenBlock decifra e autentica o bloco de dados número numBloco (contêiner
// cifrado; sem cifra, devolve o bloco lido). Versão 4: nonce no início do
// bloco. Versão 3: nonce determinístico. A tag que não confere devolve
// ErrSenhaOuCorrupcao — a detecção de corrupção continua funcionando, antes
// mesmo do hash.
func (c *Container) OpenBlock(numBloco uint64) ([]byte, error) {
	b, err := c.ReadBlock(numBloco)
	if err != nil {
		return nil, err
	}
	if !c.Cifrado() {
		return b, nil
	}
	if c.header.Version == 3 {
		return cifra.OpenBlockV3(c.chave, numBloco, c.header.Salt[:], b)
	}
	return cifra.OpenBlock(c.chave, b)
}

// ReadBlock lê o bloco n inteiro (4096 bytes), bruto. n=0 devolve o
// cabeçalho; blocos de dados cifrados precisam de OpenBlock.
func (c *Container) ReadBlock(n uint64) ([]byte, error) {
	if n >= c.header.TotalBlocks {
		return nil, fmt.Errorf("%w: bloco %d fora do intervalo (total %d)",
			ErrInvalidContainer, n, c.header.TotalBlocks)
	}
	buf := make([]byte, BlockSize)
	if _, err := c.file.ReadAt(buf, int64(n)*BlockSize); err != nil {
		return nil, fmt.Errorf("falha ao ler bloco %d: %w", n, err)
	}
	return buf, nil
}

// StreamBlocks grava em w exatamente size bytes da concatenação dos blocos
// de dados indicados, começando em offset bytes dentro do primeiro bloco
// (empacotamento de arquivos pequenos; 0 é o comportamento clássico). Em
// contêiner cifrado, cada bloco é decifrado e autenticado antes. O último
// bloco contribui só o que falta para completar o tamanho declarado.
func (c *Container) StreamBlocks(nums []uint64, size int64, offset int, w io.Writer) error {
	remaining := size
	for i, n := range nums {
		if remaining <= 0 {
			break
		}
		b, err := c.OpenBlock(n)
		if err != nil {
			return err
		}
		start := 0
		if i == 0 {
			start = offset
		}
		if start >= len(b) {
			return fmt.Errorf("deslocamento %d além do bloco %d", offset, n)
		}
		b = b[start:]
		if int64(len(b)) > remaining {
			b = b[:remaining]
		}
		if _, err := w.Write(b); err != nil {
			return fmt.Errorf("falha ao gravar saída: %w", err)
		}
		remaining -= int64(len(b))
	}
	if remaining != 0 {
		return fmt.Errorf("tamanho declarado %d excede os %d bytes disponíveis nos blocos",
			size, size-remaining)
	}
	return nil
}
