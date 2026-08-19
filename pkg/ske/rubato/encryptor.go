package rubato

import (
	"encoding/binary"
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"github.com/hosseinabdinf/sac/utils"
	"math"
	"runtime"
)

type Encryptor interface {
	Encrypt(plaintext ske.Plaintext) ske.Ciphertext
	Decrypt(ciphertext ske.Ciphertext) ske.Plaintext
	KeyStream(size int) ske.Matrix
	EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext
	DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext
	KeyStreamWithNonce(size int, nonce []byte) ske.Matrix
	GetPrecisionAndLoss(plaintext, decrypted []uint64) (precision float64, lossPercentage float64)
}

type encryptor struct {
	rub *rubato
}

// Encrypt plaintext vector
func (enc *encryptor) Encrypt(plaintext ske.Plaintext) ske.Ciphertext {
	return enc.EncryptWithNonce(plaintext, nil)
}

// EncryptWithNonce encrypts plaintext with a caller-provided nonce seed.
func (enc *encryptor) EncryptWithNonce(plaintext ske.Plaintext, nonce []byte) ske.Ciphertext {
	size := len(plaintext)
	if size == 0 {
		return ske.Ciphertext{}
	}

	modulus := enc.rub.params.GetModulus()
	blockSize := enc.rub.params.GetBlockSize() - 4
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	ciphertext := make(ske.Ciphertext, size)
	copy(ciphertext, plaintext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		counter := make([]byte, 8)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		binary.BigEndian.PutUint64(counter, uint64(b+1))
		rubClone := enc.rub.runtime()
		keyStream := rubClone.KeyStream(nonceBuf, counter)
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

// DecryptWithNonce decrypts ciphertext with a caller-provided nonce seed.
func (enc *encryptor) DecryptWithNonce(ciphertext ske.Ciphertext, nonce []byte) ske.Plaintext {
	size := len(ciphertext)
	if size == 0 {
		return ske.Plaintext{}
	}

	modulus := enc.rub.params.GetModulus()
	blockSize := enc.rub.params.GetBlockSize() - 4
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	plaintext := make(ske.Plaintext, size)
	copy(plaintext, ciphertext)

	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		counter := make([]byte, 8)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		binary.BigEndian.PutUint64(counter, uint64(b+1))
		rubClone := enc.rub.runtime()
		keyStream := rubClone.KeyStream(nonceBuf, counter)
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

// GetPrecisionAndLoss return the average precision and lost percentage
// we have a small data loss in Rubato because of adding Gaussian Noise
// during the encryption
func (enc *encryptor) GetPrecisionAndLoss(plaintext, decrypted []uint64) (precision float64, lossPercentage float64) {
	if len(plaintext) != len(decrypted) {
		panic("plaintext and decrypted slices must have the same length")
	}

	var totalPrecision float64
	var totalLoss float64

	for i := range plaintext {
		if plaintext[i] == 0 {
			if decrypted[i] == 0 {
				totalPrecision += 100
				continue
			}
			totalLoss += 100
			continue
		}

		relativeLoss := math.Abs(float64(decrypted[i])-float64(plaintext[i])) / float64(plaintext[i]) * 100
		if relativeLoss > 100 {
			relativeLoss = 100
		}

		totalLoss += relativeLoss
		totalPrecision += 100 - relativeLoss
	}

	// Average precision and loss percentage over all elements
	precision = totalPrecision / float64(len(plaintext))
	lossPercentage = totalLoss / float64(len(plaintext))

	return precision, lossPercentage
}

// KeyStream takes size as input and generate a KeyStream
func (enc *encryptor) KeyStream(size int) (keyStream ske.Matrix) {
	return enc.KeyStreamWithNonce(size, nil)
}

// KeyStreamWithNonce takes size as input and generates a keyed stream matrix.
func (enc *encryptor) KeyStreamWithNonce(size int, nonce []byte) (keyStream ske.Matrix) {
	logger := utils.NewLogger(utils.DEBUG)

	blockSize := enc.rub.params.GetBlockSize() - 4
	numBlock := ske.CeilDiv(size, blockSize)

	nonceSeed := ske.NonceSeed(nonce)

	keyStream = make(ske.Matrix, numBlock)
	_ = pkg.ParallelDo(numBlock, runtime.GOMAXPROCS(0), nil, func(b int) error {
		nonceBuf := make([]byte, ske.NonceSize)
		counter := make([]byte, 8)
		ske.FillNonce(nonceBuf, nonceSeed, b)
		binary.BigEndian.PutUint64(counter, uint64(b+1))
		rubClone := enc.rub.runtime()
		keyStream[b] = rubClone.KeyStream(nonceBuf, counter)
		return nil
	})

	logger.PrintSummarizedMatrix("keystream", ske.MatrixToInterfaceMat(keyStream), numBlock, blockSize)
	return
}
