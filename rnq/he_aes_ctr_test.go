package rnq

import (
	"bytes"
	"testing"
)

func TestHEAESCTRDemo(t *testing.T) {
	// if os.Getenv("RUN_HE_AES_CTR") != "1" {
	// 	t.Skip("set RUN_HE_AES_CTR=1 to run the expensive HE AES-CTR integration test")
	// }

	result, err := RunHEAESCTRDemo()
	if err != nil {
		t.Fatalf("run HE AES-CTR demo: %v", err)
	}
	if !bytes.Equal(result.HEDecryptedPlain, result.Plaintext) {
		t.Fatalf("HE AES-CTR plaintext mismatch: got %d bytes, want %d bytes\ngot prefix  %x\nwant prefix %x",
			len(result.HEDecryptedPlain),
			len(result.Plaintext),
			result.HEDecryptedPlain[:min(64, len(result.HEDecryptedPlain))],
			result.Plaintext[:min(64, len(result.Plaintext))])
	}
}
