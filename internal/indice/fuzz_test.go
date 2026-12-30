package indice

import "testing"

// FuzzUnmarshal: nenhum byte arbitrário causa panic; no máximo índice
// corrompido. Roda rápido no CI via go test (seeds apenas).
func FuzzUnmarshal(f *testing.F) {
	seeds := []string{
		"",
		`{`,
		`{"entradas":[]}`,
		`{"entradas":[{"caminho":"/a","tamanho":1,"blocos":[2],"sha256":"x"}],"livres":[3]}`,
		`{"entradas":[{"caminho":"/../a","tamanho":-1,"blocos":null}],"livres":null}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ix, err := Unmarshal(b)
		if err == nil && ix == nil {
			t.Fatal("Unmarshal devolveu índice nil sem erro")
		}
	})
}
