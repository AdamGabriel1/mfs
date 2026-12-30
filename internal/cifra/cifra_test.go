package cifra

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"testing"
)

func deriva(t *testing.T, senha string) []byte {
	t.Helper()
	chave, err := DeriveKey(senha, []byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if len(chave) != 32 {
		t.Fatalf("chave com %d bytes, esperado 32", len(chave))
	}
	return chave
}

func TestSealOpenRoundTrip(t *testing.T) {
	chave := deriva(t, "senha correta")
	plaintext := []byte("conteúdo qualquer")
	bloco, err := SealBlock(chave, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if len(bloco) != 4096 {
		t.Fatalf("bloco selado com %d bytes, esperado 4096", len(bloco))
	}
	got, err := OpenBlock(chave, bloco)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4068 {
		t.Fatalf("payload com %d bytes, esperado 4068", len(got))
	}
	if !bytes.HasPrefix(got, plaintext) {
		t.Fatalf("payload decifrado %q não começa com o plaintext", got[:20])
	}
	// payload tem a capacidade útil inteira; a cauda é zeros
	for i, b := range got[len(plaintext):] {
		if b != 0 {
			t.Fatalf("cauda do payload com byte %d não zero (offset %d)", b, i)
		}
	}
}

func TestSenhaErradaFalha(t *testing.T) {
	bloco, err := SealBlock(deriva(t, "senha A"), []byte("secreto"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenBlock(deriva(t, "senha B"), bloco)
	if !errors.Is(err, ErrSenhaOuCorrupcao) {
		t.Fatalf("esperava ErrSenhaOuCorrupcao, obtive %v", err)
	}
}

func TestBlocoCorrompidoFalha(t *testing.T) {
	chave := deriva(t, "senha")
	bloco, err := SealBlock(chave, []byte("secreto"))
	if err != nil {
		t.Fatal(err)
	}
	// corrompe um byte do ciphertext, não do nonce
	bloco[3000] ^= 0xFF
	_, err = OpenBlock(chave, bloco)
	if !errors.Is(err, ErrSenhaOuCorrupcao) {
		t.Fatalf("esperava ErrSenhaOuCorrupcao, obtive %v", err)
	}
}

func TestPlaintextExcedeCapacidade(t *testing.T) {
	if _, err := SealBlock(deriva(t, "senha"), make([]byte, 4069)); err == nil {
		t.Fatal("esperava erro com plaintext acima da capacidade")
	}
}

func TestSaltTamanhoInvalido(t *testing.T) {
	if _, err := DeriveKey("senha", []byte("curto")); err == nil {
		t.Fatal("esperava erro com salt curto")
	}
}

// Tarefa A: o XOR de dois cifrados do mesmo bloco não pode bater com o XOR
// dos claros — no formato v3 (nonce determinístico reutilizado) batia, e é
// assim que a diferença entre conteúdos vazava.
func TestXorDeCifradosNaoRevelaXorDosClaros(t *testing.T) {
	chave := deriva(t, "senha")
	p1 := bytes.Repeat([]byte{0xAA}, 64)
	p2 := bytes.Repeat([]byte{0x55}, 64) // p1 XOR p2 = 0xFF repetido
	c1, err := SealBlock(chave, p1)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := SealBlock(chave, p2)
	if err != nil {
		t.Fatal(err)
	}
	xorCt := xorBytes(c1, c2)
	xorPt := xorBytes(pad(p1), pad(p2))
	if bytes.Equal(xorCt, xorPt) {
		t.Fatal("XOR dos cifrados bate com o XOR dos claros: nonce reutilizado")
	}
}

// Tarefa A: reescrita do mesmo bloco produz nonces (e blocos) diferentes.
func TestReescritaProduzNoncesDiferentes(t *testing.T) {
	chave := deriva(t, "senha")
	p := []byte("mesmo conteúdo")
	c1, err := SealBlock(chave, p)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := SealBlock(chave, p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c1[:NonceSize], c2[:NonceSize]) {
		t.Fatal("nonces iguais em duas selagens do mesmo conteúdo")
	}
	if bytes.Equal(c1, c2) {
		t.Fatal("blocos selados idênticos: nonce não variou")
	}
	// ambos decifram para o mesmo payload
	for i, c := range [][]byte{c1, c2} {
		got, err := OpenBlock(chave, c)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(got, p) {
			t.Fatalf("selagem %d não decifra o conteúdo original", i)
		}
	}
}

// Tarefa A: leitura do formato v3 (nonce determinístico) continua
// funcionando — selagem v3 feita à mão, só o teste sabe fazer.
func TestLeituraFormatoV3(t *testing.T) {
	chave := deriva(t, "senha")
	salt := []byte("0123456789abcdef")
	numBloco := uint64(5)
	plaintext := []byte("conteúdo da versão 3")

	// selagem v3 à mão: nonce determinístico salt[:4]+número do bloco
	block, err := aes.NewCipher(chave)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	copy(nonce, salt[:4])
	for i := 0; i < 8; i++ {
		nonce[4+i] = byte(numBloco >> (8 * i))
	}
	buf := make([]byte, 4096-TagSize)
	copy(buf, plaintext)
	blocoV3 := gcm.Seal(nil, nonce, buf, nil)

	got, err := OpenBlockV3(chave, numBloco, salt, blocoV3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, plaintext) {
		t.Fatalf("leitura v3 devolveu %q", got[:20])
	}
	// bloco de outra numeração não decifra: nonce depende do número
	if _, err := OpenBlockV3(chave, numBloco+1, salt, blocoV3); !errors.Is(err, ErrSenhaOuCorrupcao) {
		t.Fatalf("esperava ErrSenhaOuCorrupcao com número errado, obtive %v", err)
	}
}

func pad(p []byte) []byte {
	buf := make([]byte, 4068)
	copy(buf, p)
	return buf
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}
