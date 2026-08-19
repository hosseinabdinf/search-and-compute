package aes_ctr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"io"
)

const (
	AESCTRSchemeID = "AES-CTR"
	AESCTRKeySize  = 16
	AESCTRIVSize   = aes.BlockSize
)

type AESCTR struct {
	iv []byte
}

// NewAESCTR creates an AES-128 CTR cipher using iv as the initial counter block.
// Passing nil or an empty IV selects the deterministic project default.
func NewAESCTR(iv []byte) (*AESCTR, error) {
	if len(iv) == 0 {
		iv = defaultIV()
	} else if len(iv) != AESCTRIVSize {
		return nil, fmt.Errorf("aes_ctr: invalid IV length: got %d, want %d", len(iv), AESCTRIVSize)
	}

	return &AESCTR{
		iv: append([]byte(nil), iv...),
	}, nil
}

func (a AESCTR) SchemeID() string {
	return AESCTRSchemeID
}

func (a AESCTR) Gen() ([]byte, error) {
	key := make([]byte, AESCTRKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("aes_ctr: generate key: %w", err)
	}
	return key, nil
}

func (a AESCTR) ValidateKey(key []byte) error {
	if len(key) != AESCTRKeySize {
		return fmt.Errorf("aes_ctr: invalid key length: got %d, want %d", len(key), AESCTRKeySize)
	}
	return nil
}

func (a AESCTR) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := a.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("aes_ctr: empty plaintext")
	}

	return a.xorKeyStream(key, plaintext)
}

func (a AESCTR) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := a.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("aes_ctr: empty ciphertext")
	}

	return a.xorKeyStream(key, ciphertext)
}

func (a AESCTR) xorKeyStream(key []byte, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes_ctr: create AES block: %w", err)
	}

	out := make([]byte, len(in))
	stream := cipher.NewCTR(block, append([]byte(nil), a.iv...))
	stream.XORKeyStream(out, in)
	return out, nil
}

func defaultIV() []byte {
	iv := make([]byte, AESCTRIVSize)
	copy(iv, ske.DefaultNonce())
	return iv
}
