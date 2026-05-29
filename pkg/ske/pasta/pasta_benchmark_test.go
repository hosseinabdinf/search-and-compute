package pasta

import (
	"crypto/rand"
	"fmt"
	"testing"

	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"
)

func BenchmarkPasta3(b *testing.B) {
	for _, tc := range pasta3TestVector {
		benchmarkPasta(&tc, b)
	}
}

func BenchmarkPasta4(b *testing.B) {
	for _, tc := range pasta4TestVector {
		benchmarkPasta(&tc, b)
	}
}

func benchmarkPasta(tc *TestContext, b *testing.B) {
	if testing.Short() {
		b.Skip("skipping benchmark in short mode.")
	}

	fmt.Printf("PASTA [BlockSize=%d | Modulus=%d | Rounds=%d]",
		tc.Params.GetBlockSize(), tc.Params.GetModulus(), tc.Params.GetRounds())

	var pasta *Pasta
	var key []byte
	var ciphertext []byte

	b.Run("PASTA/NewPasta", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			pasta, _ = NewPasta(tc.Params)
		}
	})

	b.Run("PASTA/Gen", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			key, _ = pasta.Gen()
		}
	})

	plaintext := make(ske.Plaintext, tc.Params.GetBlockSize())
	for i := 0; i < tc.Params.GetBlockSize(); i++ {
		plaintext[i] = utils.SampleZq(rand.Reader, tc.Params.GetModulus())
	}

	b.Run("PASTA/Encrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			ciphertext, _ = pasta.Enc(key, plaintext.ToBytes())
		}
	})

	b.Run("PASTA/Decrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = pasta.Dec(key, ciphertext)
		}
	})
}
