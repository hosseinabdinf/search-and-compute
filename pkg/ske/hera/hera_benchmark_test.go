package hera

import (
	"crypto/rand"
	"fmt"
	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"
	"testing"
)

func BenchmarkHera(b *testing.B) {
	for _, tc := range TestVector {
		benchmarkHera(&tc, b)
	}
}

func benchmarkHera(tc *TestContext, b *testing.B) {
	if testing.Short() {
		b.Skip("skipping benchmark in short mode.")
	}

	fmt.Printf("Hera [BlockSize=%d | Modulus=%d | Rounds=%d]",
		tc.Params.GetBlockSize(), tc.Params.GetModulus(), tc.Params.GetRounds())

	var hera *Hera
	var key []byte
	var ciphertext []byte

	b.Run("HERA/NewHera", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			hera, _ = NewHera(tc.Params)
		}
	})

	b.Run("HERA/Gen", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			key, _ = hera.Gen()
		}
	})

	// generate random plaintext
	plaintext := make(ske.Plaintext, tc.Params.GetBlockSize())
	for i := 0; i < tc.Params.GetBlockSize(); i++ {
		plaintext[i] = utils.SampleZq(rand.Reader, tc.Params.GetModulus())
	}

	b.Run("HERA/Encrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			ciphertext, _ = hera.Enc(key, plaintext.ToBytes())
		}
	})

	b.Run("HERA/Decrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = hera.Dec(key, ciphertext)
		}
	})

}
