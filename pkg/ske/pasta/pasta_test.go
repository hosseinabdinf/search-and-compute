package pasta

import (
	"bytes"
	"crypto/rand"
	"reflect"
	"testing"

	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"
)

func TestPasta3(t *testing.T) {
	for _, tc := range pasta3TestVector {
		testPastaRoundTrip(t, tc)
	}
}

func TestPasta4(t *testing.T) {
	for _, tc := range pasta4TestVector {
		testPastaRoundTrip(t, tc)
	}
}

func testPastaRoundTrip(t *testing.T, tc TestContext) {
	t.Helper()

	pasta, err := NewPasta(tc.Params)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}

	key, err := pasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	maxSlot := tc.Params.GetBlockSize()
	plaintext := make(ske.Plaintext, maxSlot)
	for i := 0; i < maxSlot; i++ {
		plaintext[i] = utils.SampleZqx(rand.Reader, tc.Params.GetModulus())
	}

	ciphertext, err := pasta.Enc(key, plaintext.ToBytes())
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := pasta.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}

	if !reflect.DeepEqual(plaintext, ske.PlaintextFromBytes(decrypted)) {
		t.Fatalf("round trip mismatch\nplaintext=%v\ndecrypted=%v", plaintext, ske.PlaintextFromBytes(decrypted))
	}
}

func TestPastaSchemeID(t *testing.T) {
	pasta, err := NewPasta(Pasta4Param3215)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}
	if got := pasta.SchemeID(); got != PastaSchemeID {
		t.Fatalf("SchemeID() = %q, want %q", got, PastaSchemeID)
	}
}

func TestPastaValidateKey(t *testing.T) {
	pasta, err := NewPasta(Pasta4Param3215)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}

	key, err := pasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}
	if err := pasta.ValidateKey(key); err != nil {
		t.Fatalf("ValidateKey(generated key): %v", err)
	}

	for _, keyLen := range []int{0, len(key) - 8, len(key) + 8} {
		if err := pasta.ValidateKey(make([]byte, keyLen)); err == nil {
			t.Fatalf("ValidateKey(%d bytes) succeeded, want error", keyLen)
		}
	}
}

func TestPastaRoundTripsArbitraryBytes(t *testing.T) {
	pasta, err := NewPasta(Pasta4Param3215)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}
	key, err := pasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	plaintext := []byte{
		0, 0, 0, 1, 1, 0xff, 0xfe,
		0, 0, 0, 0x20, 0x80, 0x7f, 0x55,
		0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 8,
		0, 0, 0, 0, 0, 0, 0, 1,
		0, 0, 0, 2, 'p', 'a', 's', 't', 'a',
	}
	ciphertext, err := pasta.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := pasta.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted bytes differ:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}

func TestPastaEncryptDecryptPartialBlock(t *testing.T) {
	pasta, err := NewPasta(Pasta4Param3215)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}
	key, err := pasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	plaintext := make([]byte, Pasta4Param3215.GetBlockSize()+3)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatalf("rand read: %v", err)
	}

	ciphertext, err := pasta.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := pasta.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("partial-block round trip mismatch\nplaintext=%v\ndecrypted=%v", plaintext, decrypted)
	}
}

func TestPastaRejectsEmptyInputs(t *testing.T) {
	pasta, err := NewPasta(Pasta4Param3215)
	if err != nil {
		t.Fatalf("new pasta: %v", err)
	}
	key, err := pasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	if _, err := pasta.Enc(key, nil); err == nil {
		t.Fatal("Enc(nil) succeeded, want error")
	}
	if _, err := pasta.Dec(key, nil); err == nil {
		t.Fatal("Dec(nil) succeeded, want error")
	}
}
