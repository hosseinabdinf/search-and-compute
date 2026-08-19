package rasta

import (
	"fmt"
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"runtime"
)

type Encryptor interface {
	Encrypt(plaintext ske.Plaintext) ske.Ciphertext
	Decrypt(ciphertext ske.Ciphertext) ske.Plaintext
	KeyStream(size int) ske.Matrix
	EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext
	DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext
	KeyStreamWithNonce(size int, nonce []byte) ske.Matrix
}

type encryptor struct {
	rasta *rasta
}

func (enc *encryptor) Encrypt(plaintext ske.Plaintext) ske.Ciphertext {
	return enc.EncryptWithNonce(plaintext, nil)
}

func (enc *encryptor) EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext {
	if err := validateBits(plaintext, "plaintext"); err != nil {
		panic(err)
	}
	size := len(plaintext)
	if size == 0 {
		return ske.Ciphertext{}
	}

	blockSize := enc.rasta.params.GetBlockSize()
	numBlocks := ske.CeilDiv(size, blockSize)
	nonce = ske.NormalizeNonce(nonce)
	ciphertext := make(ske.Ciphertext, size)
	copy(ciphertext, plaintext)

	_ = pkg.ParallelDo(numBlocks, runtime.GOMAXPROCS(0), nil, func(b int) error {
		keyStream := enc.rasta.runtime().KeyStream(nonce, counterBytes(uint64(b+1)))
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			ciphertext[i] = (ciphertext[i] + keyStream[i-b*blockSize]) & 1
		}
		return nil
	})
	return ciphertext
}

func (enc *encryptor) Decrypt(ciphertext ske.Ciphertext) ske.Plaintext {
	return enc.DecryptWithNonce(ciphertext, nil)
}

func (enc *encryptor) DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext {
	if err := validateBits(ciphertext, "ciphertext"); err != nil {
		panic(err)
	}
	return ske.Plaintext(enc.EncryptWithNonce(ske.Plaintext(ciphertext), nonce))
}

func (enc *encryptor) KeyStream(size int) ske.Matrix {
	return enc.KeyStreamWithNonce(size, nil)
}

func (enc *encryptor) KeyStreamWithNonce(size int, nonce []byte) ske.Matrix {
	if size <= 0 {
		return ske.Matrix{}
	}
	blockSize := enc.rasta.params.GetBlockSize()
	numBlocks := ske.CeilDiv(size, blockSize)
	nonce = ske.NormalizeNonce(nonce)

	keyStream := make(ske.Matrix, numBlocks)
	_ = pkg.ParallelDo(numBlocks, runtime.GOMAXPROCS(0), nil, func(b int) error {
		keyStream[b] = enc.rasta.runtime().KeyStream(nonce, counterBytes(uint64(b+1)))
		return nil
	})
	return keyStream
}

func validateBits(words []uint64, label string) error {
	for i, v := range words {
		if v > 1 {
			return fmt.Errorf("rasta: invalid %s bit at index %d: got %d", label, i, v)
		}
	}
	return nil
}
