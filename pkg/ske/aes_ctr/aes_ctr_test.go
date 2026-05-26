package aes_ctr

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestAESCTRRoundTrip(t *testing.T) {
	aesCTR, err := NewAESCTR(nil)
	if err != nil {
		t.Fatalf("new aes ctr: %v", err)
	}

	key, err := aesCTR.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	plaintext := []byte{
		0, 0, 0, 1, 1, 0xff, 0xfe,
		0, 0, 0, 0x20, 0x80, 0x7f, 0x55,
		0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 8,
		0, 0, 0, 0, 0, 0, 0, 1,
		0, 0, 0, 2, 'a', 'e', 's',
	}

	ciphertext, err := aesCTR.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := aesCTR.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted bytes differ:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}

func TestAESCTRKnownVector(t *testing.T) {
	key := mustDecodeHex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	iv := mustDecodeHex(t, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
	plaintext := mustDecodeHex(t, "6bc1bee22e409f96e93d7e117393172a")
	wantCiphertext := mustDecodeHex(t, "874d6191b620e3261bef6864990db6ce")

	aesCTR, err := NewAESCTR(iv)
	if err != nil {
		t.Fatalf("new aes ctr: %v", err)
	}

	ciphertext, err := aesCTR.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	if !bytes.Equal(ciphertext, wantCiphertext) {
		t.Fatalf("ciphertext mismatch:\ngot  %x\nwant %x", ciphertext, wantCiphertext)
	}

	decrypted, err := aesCTR.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("plaintext mismatch:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}

func TestAESCTRValidateKey(t *testing.T) {
	aesCTR, err := NewAESCTR(nil)
	if err != nil {
		t.Fatalf("new aes ctr: %v", err)
	}

	for _, key := range [][]byte{
		nil,
		make([]byte, AESCTRKeySize-1),
		make([]byte, AESCTRKeySize+1),
	} {
		if err := aesCTR.ValidateKey(key); err == nil {
			t.Fatalf("ValidateKey(%d bytes) succeeded, want error", len(key))
		}
	}

	if err := aesCTR.ValidateKey(make([]byte, AESCTRKeySize)); err != nil {
		t.Fatalf("ValidateKey(%d bytes): %v", AESCTRKeySize, err)
	}
}

func TestAESCTRErrors(t *testing.T) {
	aesCTR, err := NewAESCTR(nil)
	if err != nil {
		t.Fatalf("new aes ctr: %v", err)
	}
	key := make([]byte, AESCTRKeySize)

	if _, err := aesCTR.Enc(key, nil); err == nil {
		t.Fatal("Enc(empty) succeeded, want error")
	}
	if _, err := aesCTR.Dec(key, nil); err == nil {
		t.Fatal("Dec(empty) succeeded, want error")
	}
	if _, err := NewAESCTR(make([]byte, AESCTRIVSize-1)); err == nil {
		t.Fatal("NewAESCTR(short IV) succeeded, want error")
	}
	if _, err := NewAESCTR(make([]byte, AESCTRIVSize+1)); err == nil {
		t.Fatal("NewAESCTR(long IV) succeeded, want error")
	}
}

func TestAESCTRRepeatedCallsUseSameInitialIV(t *testing.T) {
	aesCTR, err := NewAESCTR(nil)
	if err != nil {
		t.Fatalf("new aes ctr: %v", err)
	}
	key := mustDecodeHex(t, "000102030405060708090a0b0c0d0e0f")
	plaintext := []byte("same input should produce same output with deterministic IV")

	first, err := aesCTR.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("first enc: %v", err)
	}
	second, err := aesCTR.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("second enc: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("ciphertext changed across calls:\nfirst  %x\nsecond %x", first, second)
	}
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()

	out, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return out
}
