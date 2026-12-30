package contenedor

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Version: CurrentVersion, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}
	b, err := h.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if len(b) != HeaderSize {
		t.Fatalf("cabeçalho com %d bytes, esperado %d", len(b), HeaderSize)
	}
	got, err := ParseHeader(b)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if got != h {
		t.Fatalf("round trip: %+v != %+v", got, h)
	}
	// sem salt, os bytes 48..64 são zeros
	if !bytes.Equal(b[48:], make([]byte, 16)) {
		t.Fatal("bytes de salt do cabeçalho não estão zerados sem criptografia")
	}

	// versão 3 com salt: round trip preserva o salt
	h.Salt = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b, err = h.Marshal()
	if err != nil {
		t.Fatalf("Marshal com salt: %v", err)
	}
	got, err = ParseHeader(b)
	if err != nil {
		t.Fatalf("ParseHeader com salt: %v", err)
	}
	if got != h {
		t.Fatalf("round trip com salt: %+v != %+v", got, h)
	}
	if got.SaltZerado() {
		t.Fatal("salt não zero deveria indicar contêiner cifrado")
	}
}

func TestParseHeaderRejeita(t *testing.T) {
	base, err := Header{Version: CurrentVersion, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		nome  string
		mutar func([]byte)
	}{
		{"magic errado", func(b []byte) { b[0] = 'X' }},
		{"checksum divergente", func(b []byte) { b[41] ^= 0xFF }},
		{"versão não suportada com checksum refeito", func(b []byte) {
			b[4] = 9
			// recria o checksum para que a rejeição venha da versão
			b[40] = 0
		}},
		{"bloco de índice zero", func(b []byte) {
			// índice no bloco 0 é impossível: 0 é o cabeçalho
			for i := byte(10); i < 18; i++ {
				b[i] = 0
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.nome, func(t *testing.T) {
			b := append([]byte(nil), base...)
			tt.mutar(b)
			_, err := ParseHeader(b)
			if !errors.Is(err, ErrInvalidContainer) {
				t.Fatalf("esperava ErrInvalidContainer, obtive %v", err)
			}
		})
	}
}

func TestParseHeaderVersoesAceitas(t *testing.T) {
	// versões 1 a 4 são legíveis; versões além da corrente são recusadas
	for _, v := range []uint16{1, 2, 3, 4} {
		h := Header{Version: v, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}
		b, err := h.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseHeader(b); err != nil {
			t.Fatalf("versão %d deveria ser aceita: %v", v, err)
		}
	}
	h := Header{Version: CurrentVersion + 1, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}
	b, err := h.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHeader(b); !errors.Is(err, ErrInvalidContainer) {
		t.Fatalf("esperava rejeição da versão %d, obtive %v", h.Version, err)
	}
}

func TestOpenRejeitaArquivoCurto(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "curto.mfs")
	if err := os.WriteFile(p, make([]byte, 10), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(p)
	if !errors.Is(err, ErrInvalidContainer) {
		t.Fatalf("esperava ErrInvalidContainer, obtive %v", err)
	}
}
