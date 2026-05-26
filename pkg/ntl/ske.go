package ntl

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const AESGCMSchemeID = "AES-GCM"

// AESGCM is the default SKE implementation. It follows the generic SKE
// interface exactly: Gen, Enc, Dec. Enc returns nonce || ciphertext || tag.
//
// KeySize may be 16, 24, or 32. If KeySize is 0, AES-256-GCM is used.
type AESGCM struct {
	KeySize int
}

func (s AESGCM) SchemeID() string { return AESGCMSchemeID }

func (s AESGCM) Gen() ([]byte, error) {
	keySize := s.KeySize
	if keySize == 0 {
		keySize = 32
	}
	if keySize != 16 && keySize != 24 && keySize != 32 {
		return nil, fmt.Errorf("invalid AES-GCM key length %d; want 16, 24, or 32 bytes", keySize)
	}
	return GenerateKey(keySize)
}

func (s AESGCM) ValidateKey(key []byte) error {
	switch len(key) {
	case 16, 24, 32:
		return nil
	default:
		return fmt.Errorf("invalid AES-GCM key length %d; want 16, 24, or 32 bytes", len(key))
	}
}

func (s AESGCM) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := s.ValidateKey(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES cipher creation failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM creation failed: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("nonce generation failed: %w", err)
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, nil)
	return out, nil
}

func (s AESGCM) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := s.ValidateKey(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES cipher creation failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM creation failed: %w", err)
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	ct := ciphertext[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}
	return pt, nil
}

// DefaultSKE returns the package's default SKE. The default is AES-256-GCM.
func DefaultSKE() SKE { return AESGCM{KeySize: 32} }

// BuiltinSKE returns a built-in SKE by name. It exists only for convenience;
// custom schemes do not need to register here. Pass custom schemes directly to
// SetupWithSKE or NewClientStateWithSKE.
func BuiltinSKE(schemeID string) (SKE, error) {
	switch schemeID {
	case "", AESGCMSchemeID:
		return DefaultSKE(), nil
	default:
		return nil, fmt.Errorf("unknown built-in SKE scheme %q", schemeID)
	}
}

func schemeIDOf(ske SKE) string {
	if named, ok := ske.(NamedSKE); ok {
		return named.SchemeID()
	}
	return ""
}

func validateSKE(ske SKE, key []byte) error {
	if ske == nil {
		return errors.New("nil SKE scheme")
	}
	if validator, ok := ske.(KeyValidator); ok {
		if err := validator.ValidateKey(key); err != nil {
			return err
		}
	}
	return nil
}
