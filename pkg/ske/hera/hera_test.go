package hera

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"
	"testing"
)

func TestHera(t *testing.T) {
	for _, tc := range TestVector {

		hera, err := NewHera(tc.Params)
		utils.HandleError(err)

		var key []byte
		t.Run("HeraSymKeyGen", func(t *testing.T) {
			key, err = hera.Gen()
			utils.HandleError(err)
		})

		maxSlot := tc.Params.GetBlockSize()

		var plaintext ske.Plaintext
		var ciphertext []byte
		var decrypted []byte

		// generate random plaintext
		plaintext = make(ske.Plaintext, maxSlot)
		for i := 0; i < maxSlot; i++ {
			plaintext[i] = utils.SampleZqx(rand.Reader, tc.Params.GetModulus())
		}

		t.Run("HeraEncryptionTest", func(t *testing.T) {
			ciphertext, err = hera.Enc(key, plaintext.ToBytes())
			utils.HandleError(err)
		})

		t.Run("HeraDecryptionTest", func(t *testing.T) {
			decrypted, err = hera.Dec(key, ciphertext)
			utils.HandleError(err)
		})

		t.Run("HeraTest", func(t *testing.T) {
			if !reflect.DeepEqual(plaintext, ske.PlaintextFromBytes(decrypted)) {
				t.Logf("The plaintext after DEC is different, decryption failure!")
				t.Fail()
			}
		})

		logger := utils.NewLogger(utils.DEBUG)
		logger.PrintFormatted("Hera [BlockSize=%d | Modulus=%d | Rounds=%d]",
			tc.Params.GetBlockSize(),
			tc.Params.GetModulus(),
			tc.Params.GetRounds())
		logger.PrintSummarizedVector("Plaintext", plaintext, 10)
		logger.PrintSummarizedVector("Decrypted", ske.PlaintextFromBytes(decrypted), 10)
	}
}

func TestHeraRoundTripsArbitraryBytes(t *testing.T) {
	hera, err := NewHera(Hera5Params2816)
	if err != nil {
		t.Fatalf("new hera: %v", err)
	}
	key, err := hera.Gen()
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
	ciphertext, err := hera.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := hera.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted bytes differ:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}
