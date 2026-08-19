package pasta

import (
	"encoding/binary"
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"runtime"
)

type Encryptor interface {
	Encrypt(plaintext ske.Plaintext) ske.Ciphertext
	Decrypt(ciphertext ske.Ciphertext) ske.Plaintext
	EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext
	DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext
}

type encryptor struct {
	pas *pasta
}

// Encrypt plaintext vector
func (enc *encryptor) Encrypt(plaintext ske.Plaintext) ske.Ciphertext {
	return enc.EncryptWithNonce(plaintext, nil)
}

// EncryptWithNonce encrypts plaintext with caller-provided nonce.
func (enc *encryptor) EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext {
	size := len(plaintext)
	if size == 0 {
		return ske.Ciphertext{}
	}

	modulus := enc.pas.params.GetModulus()
	blockSize := enc.pas.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)

	nonce = ske.NormalizeNonce(nonce)

	ciphertext := make(ske.Ciphertext, size)
	copy(ciphertext, plaintext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		counter := make([]byte, 8)
		binary.BigEndian.PutUint64(counter, uint64(b))
		pasClone := enc.pas.runtime()
		keyStream := pasClone.KeyStream(nonce, counter)
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			ciphertext[i] = (ciphertext[i] + keyStream[i-b*blockSize]) % modulus
		}
		return nil
	})

	return ciphertext
}

// Decrypt ciphertext vector
func (enc *encryptor) Decrypt(ciphertext ske.Ciphertext) ske.Plaintext {
	return enc.DecryptWithNonce(ciphertext, nil)
}

// DecryptWithNonce decrypts ciphertext with caller-provided nonce.
func (enc *encryptor) DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext {
	size := len(ciphertext)
	if size == 0 {
		return ske.Plaintext{}
	}

	modulus := enc.pas.params.GetModulus()
	blockSize := enc.pas.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)

	plaintext := make(ske.Plaintext, size)
	copy(plaintext, ciphertext)

	nonce = ske.NormalizeNonce(nonce)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		counter := make([]byte, 8)
		binary.BigEndian.PutUint64(counter, uint64(b))
		pasClone := enc.pas.runtime()
		keyStream := pasClone.KeyStream(nonce, counter)
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			val := plaintext[i]
			ks := keyStream[i-b*blockSize]
			if ks > val {
				val += modulus
			}
			plaintext[i] = val - ks
		}
		return nil
	})

	return plaintext
}
