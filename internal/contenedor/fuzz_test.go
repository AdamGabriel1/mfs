package contenedor

import "testing"

// FuzzParseHeader: nenhum byte arbitrário pode causar panic; no máximo erro
// de contêiner inválido. Roda rápido no CI via go test (seeds apenas).
func FuzzParseHeader(f *testing.F) {
	seeds := [][]byte{
		make([]byte, 0),
		make([]byte, HeaderSize),
	}
	h, _ := Header{Version: CurrentVersion, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}.Marshal()
	seeds = append(seeds, h)
	h2, _ := Header{Version: 1, BlockSize: BlockSize, IndexBlock: 1, TotalBlocks: 16}.Marshal()
	seeds = append(seeds, h2)
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		hdr, err := ParseHeader(b)
		if err == nil {
			// aceito só se é um cabeçalho plausível
			if len(b) != HeaderSize || hdr.Version < MinVersion || hdr.Version > CurrentVersion {
				t.Fatalf("aceitou cabeçalho implausível: len=%d hdr=%+v", len(b), hdr)
			}
			// round trip é estável
			mb, err := hdr.Marshal()
			if err != nil || string(mb) != string(b) {
				t.Fatalf("round trip instável: %v", err)
			}
		}
	})
}
