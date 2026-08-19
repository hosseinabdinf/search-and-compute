package pasta2

import (
	"encoding/binary"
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
	pas *pasta2
}

func (enc *encryptor) Encrypt(plaintext ske.Plaintext) ske.Ciphertext {
	return enc.EncryptWithNonce(plaintext, nil)
}

func (enc *encryptor) EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext {
	if err := enc.validateWords(plaintext, "plaintext"); err != nil {
		panic(err)
	}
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
		counter := make([]byte, ske.NonceSize)
		binary.BigEndian.PutUint64(counter, uint64(b))
		pasClone := enc.pas.runtime()
		keyStream := pasClone.KeyStream(nonce, counter)
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			j := i - b*blockSize
			ciphertext[i] = pasClone.add(ciphertext[i], keyStream[j])
			if ciphertext[i] >= modulus {
				panic("internal modular addition error")
			}
		}
		return nil
	})
	return ciphertext
}

func (enc *encryptor) Decrypt(ciphertext ske.Ciphertext) ske.Plaintext {
	return enc.DecryptWithNonce(ciphertext, nil)
}

func (enc *encryptor) DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext {
	if err := enc.validateWords(ciphertext, "ciphertext"); err != nil {
		panic(err)
	}
	size := len(ciphertext)
	if size == 0 {
		return ske.Plaintext{}
	}

	blockSize := enc.pas.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)
	nonce = ske.NormalizeNonce(nonce)

	plaintext := make(ske.Plaintext, size)
	copy(plaintext, ciphertext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		counter := make([]byte, ske.NonceSize)
		binary.BigEndian.PutUint64(counter, uint64(b))
		pasClone := enc.pas.runtime()
		keyStream := pasClone.KeyStream(nonce, counter)
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			j := i - b*blockSize
			plaintext[i] = pasClone.sub(plaintext[i], keyStream[j])
		}
		return nil
	})
	return plaintext
}

func (enc *encryptor) KeyStream(size int) ske.Matrix {
	return enc.KeyStreamWithNonce(size, nil)
}

func (enc *encryptor) KeyStreamWithNonce(size int, nonce []byte) ske.Matrix {
	if size <= 0 {
		return ske.Matrix{}
	}
	blockSize := enc.pas.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)
	nonce = ske.NormalizeNonce(nonce)

	keyStream := make(ske.Matrix, numBlock)
	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		counter := make([]byte, ske.NonceSize)
		binary.BigEndian.PutUint64(counter, uint64(b))
		pasClone := enc.pas.runtime()
		keyStream[b] = pasClone.KeyStream(nonce, counter)
		return nil
	})
	return keyStream
}

func (enc *encryptor) validateWords(words []uint64, label string) error {
	modulus := enc.pas.params.GetModulus()
	for i, v := range words {
		if v >= modulus {
			return fmt.Errorf("invalid %s word at index %d: got %d, want < %d", label, i, v, modulus)
		}
	}
	return nil
}
