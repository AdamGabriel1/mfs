package indice

import (
	"errors"
	"testing"
	"time"
)

func TestMarshalUnmarshalRoundTrip(t *testing.T) {
	ix := &Index{
		Entries: []Entry{{
			Path:     "/docs/a.txt",
			Size:     5000,
			Blocks:   []uint64{2, 3},
			SHA256:   "abc123",
			Modified: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		}},
		Free: []uint64{4, 5},
	}
	b, err := Marshal(ix)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Path != "/docs/a.txt" ||
		got.Entries[0].Size != 5000 || len(got.Entries[0].Blocks) != 2 ||
		got.Entries[0].Blocks[1] != 3 || got.Entries[0].SHA256 != "abc123" {
		t.Fatalf("round trip incorreto: %+v", got.Entries)
	}
	if len(got.Free) != 2 || got.Free[0] != 4 || got.Free[1] != 5 {
		t.Fatalf("lista de livres incorreta: %v", got.Free)
	}
}

func TestUnmarshalRejeitaJSONInvalido(t *testing.T) {
	bad := []byte(`{"entradas": [{}]`)
	_, err := Unmarshal(bad)
	if !errors.Is(err, ErrCorruptIndex) {
		t.Fatalf("esperava ErrCorruptIndex, obtive %v", err)
	}
}

func TestUnmarshalRejeitaCaminhoInvalido(t *testing.T) {
	bad := []byte(`{"entradas":[{"caminho":"sem-barra","tamanho":1,"blocos":[2],"sha256":"x"}],"livres":[]}`)
	_, err := Unmarshal(bad)
	if !errors.Is(err, ErrCorruptIndex) {
		t.Fatalf("esperava ErrCorruptIndex, obtive %v", err)
	}
}

func TestValidatePath(t *testing.T) {
	tests := []struct {
		caminho string
		valido  bool
	}{
		{"/a", true},
		{"/a.txt", true},
		{"/docs/a.txt", true},
		{"", false},
		{"/", false},
		{"a", false},
		{"a/b", false},
		{"/a/", false},
		{"/a//b", false},
		{"/..", false},
		{"/a/../b", false},
		{"/a/./b", false},
		{"/a\x00b", false},
		{"\xff\xfe", false},
	}
	for _, tt := range tests {
		err := ValidatePath(tt.caminho)
		if tt.valido && err != nil {
			t.Errorf("ValidatePath(%q) = %v, esperava nil", tt.caminho, err)
		}
		if !tt.valido && err == nil {
			t.Errorf("ValidatePath(%q) = nil, esperava erro", tt.caminho)
		}
	}
}
