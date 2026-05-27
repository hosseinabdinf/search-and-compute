package rasta

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRastaRoundTripArbitraryBytes(t *testing.T) {
	rasta, err := NewRasta(Rasta6Param351, nil)
	if err != nil {
		t.Fatalf("new rasta: %v", err)
	}
	key, err := rasta.Gen()
	if err != nil {
		t.Fatalf("gen: %v", err)
	}

	plaintext := []byte{
		0, 0, 0, 1, 1, 0xff, 0xfe,
		0, 0, 0, 0x20, 0x80, 0x7f, 0x55,
		0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 8,
		0, 0, 0, 0, 0, 0, 0, 1,
		0, 0, 0, 2, 'r', 'a', 's', 't', 'a',
	}

	ciphertext, err := rasta.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("enc: %v", err)
	}
	decrypted, err := rasta.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("dec: %v", err)
	}

	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted bytes differ:\ngot  %x\nwant %x", decrypted, plaintext)
	}
}

func TestRastaValidateKey(t *testing.T) {
	rasta, err := NewRasta(Rasta6Param351, nil)
	if err != nil {
		t.Fatalf("new rasta: %v", err)
	}

	keySize := (Rasta6Param351.KeySize + 7) / 8
	for _, key := range [][]byte{
		nil,
		make([]byte, keySize-1),
		make([]byte, keySize+1),
	} {
		if err := rasta.ValidateKey(key); err == nil {
			t.Fatalf("ValidateKey(%d bytes) succeeded, want error", len(key))
		}
	}

	if err := rasta.ValidateKey(make([]byte, keySize)); err != nil {
		t.Fatalf("ValidateKey(%d bytes): %v", keySize, err)
	}
}

func TestRastaErrors(t *testing.T) {
	rasta, err := NewRasta(Rasta6Param351, nil)
	if err != nil {
		t.Fatalf("new rasta: %v", err)
	}
	key := make([]byte, (Rasta6Param351.KeySize+7)/8)

	if _, err := rasta.Enc(key, nil); err == nil {
		t.Fatal("Enc(empty) succeeded, want error")
	}
	if _, err := rasta.Dec(key, nil); err == nil {
		t.Fatal("Dec(empty) succeeded, want error")
	}
	if _, err := NewRasta(Rasta6Param351, make([]byte, RastaIVSize-1)); err == nil {
		t.Fatal("NewRasta(short IV) succeeded, want error")
	}
	if _, err := NewRasta(Rasta6Param351, make([]byte, RastaIVSize+1)); err == nil {
		t.Fatal("NewRasta(long IV) succeeded, want error")
	}
}

func TestRastaRepeatedCallsUseSameInitialIV(t *testing.T) {
	rasta, err := NewRasta(Rasta6Param351, nil)
	if err != nil {
		t.Fatalf("new rasta: %v", err)
	}
	key := mustDecodeHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b")
	plaintext := []byte("same input should produce same output with deterministic IV")

	first, err := rasta.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("first enc: %v", err)
	}
	second, err := rasta.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("second enc: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("ciphertext changed across calls:\nfirst  %x\nsecond %x", first, second)
	}
}

func TestRastaKeyStreamChangesWithCounter(t *testing.T) {
	rasta, err := NewRasta(Rasta6Param351, nil)
	if err != nil {
		t.Fatalf("new rasta: %v", err)
	}
	key := mustDecodeHex(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b")
	nonce := make([]byte, RastaIVSize)

	first, err := rasta.KeyStream(key, nonce, 1)
	if err != nil {
		t.Fatalf("first keystream: %v", err)
	}
	second, err := rasta.KeyStream(key, nonce, 2)
	if err != nil {
		t.Fatalf("second keystream: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("keystream did not change across counters")
	}
}

func TestRastaLazyReductionMatchesXOR(t *testing.T) {
	state := []uint8{0, 1, 3, 4, 7, 8}
	leastSignificantBit(state)

	want := []uint8{0, 1, 1, 0, 1, 0}
	if !bytes.Equal(state, want) {
		t.Fatalf("lazy reduction mismatch: got %v, want %v", state, want)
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
