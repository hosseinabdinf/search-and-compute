package hera

import (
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
	her *hera
}

// Encrypt plaintext
func (enc *encryptor) Encrypt(plaintext ske.Plaintext) ske.Ciphertext {
	return enc.EncryptWithNonce(plaintext, nil)
}

// EncryptWithNonce encrypts plaintext with a caller-provided nonce seed.
func (enc *encryptor) EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext {
	size := len(plaintext)
	if size == 0 {
		return ske.Ciphertext{}
	}

	modulus := enc.her.params.GetModulus()
	blockSize := enc.her.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	ciphertext := make(ske.Ciphertext, size)
	copy(ciphertext, plaintext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		herClone := enc.her.runtime()
		keyStream := herClone.KeyStream(nonceBuf)
		for i := b * blockSize; i < (b+1)*blockSize && i < size; i++ {
			ciphertext[i] = (ciphertext[i] + keyStream[i-b*blockSize]) % modulus
		}
		return nil
	})

	return ciphertext
}

// Decrypt ciphertext
func (enc *encryptor) Decrypt(ciphertext ske.Ciphertext) ske.Plaintext {
	return enc.DecryptWithNonce(ciphertext, nil)
}

// DecryptWithNonce decrypts ciphertext with a caller-provided nonce seed.
func (enc *encryptor) DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext {
	size := len(ciphertext)
	if size == 0 {
		return ske.Plaintext{}
	}

	modulus := enc.her.params.GetModulus()
	blockSize := enc.her.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	plaintext := make(ske.Plaintext, size)
	copy(plaintext, ciphertext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		herClone := enc.her.runtime()
		keyStream := herClone.KeyStream(nonceBuf)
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

// KeyStream takes len(plaintext) as input and generate a KeyStream
func (enc *encryptor) KeyStream(size int) (keyStream ske.Matrix) {
	return enc.KeyStreamWithNonce(size, nil)
}

// KeyStreamWithNonce takes len(plaintext) as input and generates a keyed stream matrix.
func (enc *encryptor) KeyStreamWithNonce(size int, nonce []byte) (keyStream ske.Matrix) {
	//logger := utils.NewLogger(utils.DEBUG)

	blockSize := enc.her.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	keyStream = make(ske.Matrix, numBlock)
	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		herClone := enc.her.runtime()
		keyStream[b] = herClone.KeyStream(nonceBuf)
		return nil
	})

	//logger.PrintSummarizedMatrix("keystream", ske.MatrixToInterfaceMat(keyStream), numBlock, blockSize)
	return
}
