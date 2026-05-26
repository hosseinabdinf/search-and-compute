package rubato

import (
	"fmt"
	"testing"
)

func BenchmarkRubato(b *testing.B) {
	for _, tc := range TestsVector {
		benchmarkRubato(&tc, b)
	}
}

func benchmarkRubato(tc *TestContext, b *testing.B) {
	if testing.Short() {
		b.Skip("skipping benchmark in short mode.")
	}
	fmt.Printf("Rubato [BlockSize=%d | Modulus=%d | Rounds=%d | Sigma=%f]",
		tc.Params.BlockSize, tc.Params.Modulus, tc.Params.Rounds, tc.Params.Sigma)

	var rubato *Rubato
	var key []byte
	var ciphertext []byte

	b.Run("Rubato/NewRubato", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			rubato, _ = NewRubato(tc.Params)
		}
	})

	b.Run("Rubato/Gen", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			key, _ = rubato.Gen()
		}
	})

	b.Run("Rubato/Encrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			ciphertext, _ = rubato.Enc(key, tc.Plaintext.ToBytes())
		}
	})

	b.Run("Rubato/Decrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = rubato.Dec(key, ciphertext)
		}
	})

}
