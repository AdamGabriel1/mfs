// Package cifra implementa a criptografia por bloco do contêiner: AES-256-GCM
// por bloco, com chave derivada de senha por PBKDF2-HMAC-SHA256. O salt de
// 16 bytes fica nos bytes 48..63 do cabeçalho.
//
// Layout do bloco cifrado (versão 4): nonce aleatório de 12 bytes +
// ciphertext do payload útil + tag GCM de 16 bytes, totalizando 4096. O
// nonce é gerado com crypto/rand a cada selagem — reutilizar nonce sob a
// mesma chave expõe o XOR dos claros e compromete a chave de
// autenticação, e é por isso que a versão 3 (nonce determinístico) não é
// mais escrita.
package cifra

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

// ErrSenhaOuCorrupcao: a decifragem falhou — senha incorreta ou bloco
// corrompido (a tag AEAD não confere).
var ErrSenhaOuCorrupcao = errors.New("senha incorreta ou contêiner corrompido")

// NonceSize é o tamanho do nonce GCM guardado no início de cada bloco
// cifrado.
const NonceSize = 12

// TagSize é o tamanho da tag GCM no fim de cada bloco cifrado.
const TagSize = 16

// SaltSize é o tamanho do salt guardado no cabeçalho.
const SaltSize = 16

// blocoFisico é o tamanho de bloco do contêiner (duplicado aqui para não
// criar ciclo de import com internal/contenedor, que importa este pacote).
const blocoFisico = 4096

// iteracoesPadrao é o custo de derivação da PBKDF2 (OWASP para
// PBKDF2-HMAC-SHA256). MFS_ITERACOES permite reduzir em testes.
const iteracoesPadrao = 210000

// DeriveKey deriva a chave AES-256 da senha com o salt do contêiner.
func DeriveKey(senha string, salt []byte) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt com %d bytes, esperado %d", len(salt), SaltSize)
	}
	iter := iteracoesPadrao
	if v := os.Getenv("MFS_ITERACOES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("MFS_ITERACOES=%q inválido (inteiro >= 1)", v)
		}
		iter = n
	}
	return pbkdf2.Key(sha256.New, senha, salt, iter, 32)
}

// SealBlock cifra plaintext (no máximo blocoFisico-NonceSize-TagSize bytes)
// e devolve o bloco físico completo: nonce aleatório + ciphertext + tag.
// Um novo nonce é gerado a cada chamada, então selar o mesmo conteúdo duas
// vezes produz blocos distintos.
func SealBlock(chave, plaintext []byte) ([]byte, error) {
	capacidade := blocoFisico - NonceSize - TagSize
	if len(plaintext) > capacidade {
		return nil, fmt.Errorf("plaintext de %d bytes excede o bloco útil de %d", len(plaintext), capacidade)
	}
	gcm, err := newGCM(chave)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("falha ao gerar nonce: %w", err)
	}
	// padding até a capacidade: a cauda é zeros e a tag protege o conjunto
	buf := make([]byte, capacidade)
	copy(buf, plaintext)
	bloco := make([]byte, 0, blocoFisico)
	bloco = append(bloco, nonce...)
	return gcm.Seal(bloco, nonce, buf, nil), nil
}

// OpenBlock decifra e autentica um bloco no formato da versão 4: os 12
// primeiros bytes são o nonce, o resto é ciphertext + tag. A tag que não
// confere devolve ErrSenhaOuCorrupcao.
func OpenBlock(chave, bloco []byte) ([]byte, error) {
	if len(bloco) != blocoFisico {
		return nil, fmt.Errorf("bloco com %d bytes, esperado %d", len(bloco), blocoFisico)
	}
	gcm, err := newGCM(chave)
	if err != nil {
		return nil, err
	}
	payload, err := gcm.Open(nil, bloco[:NonceSize], bloco[NonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSenhaOuCorrupcao, err)
	}
	return payload, nil
}

// OpenBlockV3 decifra um bloco no formato da versão 3 (nonce determinístico
// salt[:4] + número do bloco). Existe apenas para leitura de contêineres
// antigos — a escrita desse formato é recusada porque reutiliza nonce.
func OpenBlockV3(chave []byte, numBloco uint64, salt, bloco []byte) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt com %d bytes, esperado %d", len(salt), SaltSize)
	}
	if len(bloco) != blocoFisico {
		return nil, fmt.Errorf("bloco com %d bytes, esperado %d", len(bloco), blocoFisico)
	}
	gcm, err := newGCM(chave)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce, salt[:4])
	putUint64LE(nonce[4:], numBloco)
	payload, err := gcm.Open(nil, nonce, bloco, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: bloco %d: %w", ErrSenhaOuCorrupcao, numBloco, err)
	}
	return payload, nil
}

// newGCM monta a cifra AES-256-GCM com a chave derivada.
func newGCM(chave []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(chave)
	if err != nil {
		return nil, fmt.Errorf("falha ao montar cifra: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("falha ao montar GCM: %w", err)
	}
	return gcm, nil
}

func putUint64LE(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}
