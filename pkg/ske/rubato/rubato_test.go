package rubato

import (
	"bytes"
	"crypto/rand"
	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"
	"testing"
)

func TestRubato(t *testing.T) {
	for _, tc := range TestsVector {

		rubato, err := NewRubato(tc.Params)
		utils.HandleError(err)

		var key []byte
		t.Run("RubatoSymKeyGen", func(t *testing.T) {
			key, err = rubato.Gen()
		})

		maxSlot := tc.Params.GetBlockSize()

		var plaintext ske.Plaintext
		var decrypted []byte
		var ciphertext []byte

		// generate random plaintext
		plaintext = make(ske.Plaintext, maxSlot)
		for i := 0; i < maxSlot; i++ {
			plaintext[i] = utils.SampleZq(rand.Reader, tc.Params.GetModulus())
		}

		t.Run("RubatoEncryptionTest", func(t *testing.T) {
			ciphertext, err = rubato.Enc(key, plaintext.ToBytes())
			utils.HandleError(err)
		})

		t.Run("RubatoDecryptionTest", func(t *testing.T) {
			decrypted, err = rubato.Dec(key, ciphertext)
			utils.HandleError(err)
		})

		precision, lost, err := rubato.GetPrecisionAndLoss(plaintext, ske.PlaintextFromBytes(decrypted))
		t.Logf("Precision= %f, Lost= %f", precision, lost)

		t.Run("RubatoTest", func(t *testing.T) {
			if precision < float64(95) {
				t.Log("Got precision < 95%, decryption failure!")
				t.Fail()
			}
		})

		logger := utils.NewLogger(utils.DEBUG)
		logger.PrintFormatted("Rubato [BlockSize=%d | Modulus=%d | Rounds=%d]",
			tc.Params.GetBlockSize(),
			tc.Params.GetModulus(),
			tc.Params.GetRounds())
		logger.PrintSummarizedVector("Plaintext", plaintext, 10)
		logger.PrintSummarizedVector("Decrypted", ske.PlaintextFromBytes(decrypted), 10)
	}
}

func TestRubatoRoundTripsArbitraryBytes(t *testing.T) {
	rubato, err := NewRubato(Rubato5Param2616)
	if err != nil {
		t.Fatalf("new rubato: %v", err)
	}
	key, err := rubato.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	plaintext := []byte{
		0, 0, 0, 1, 1, 0xff, 0xfe,
		0, 0, 0, 0x20, 0x80, 0x7f, 0x55,
		0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 8,
		0, 0, 0, 0, 0, 0, 0, 1,
		0, 0, 0, 2, 'f', '1',
	}
	ciphertext, err := rubato.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := rubato.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted bytes differ:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}
