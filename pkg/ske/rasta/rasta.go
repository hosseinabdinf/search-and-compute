package rasta

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"reveal-no-query/pkg/ske"

	"golang.org/x/crypto/sha3"
)

type Rasta struct {
	params Parameter
	iv     []byte
}

func NewRasta(params Parameter, iv []byte) (*Rasta, error) {
	if params == (Parameter{}) {
		return nil, errors.New("rasta: parameters are empty")
	}
	if params.BlockSize <= 0 {
		return nil, errors.New("rasta: block size must be positive")
	}
	if params.KeySize != params.BlockSize {
		return nil, errors.New("rasta: key size must equal block size")
	}
	if params.Rounds <= 0 {
		return nil, errors.New("rasta: rounds must be positive")
	}

	if len(iv) == 0 {
		iv = defaultIV()
	} else if len(iv) != RastaIVSize {
		return nil, fmt.Errorf("rasta: invalid IV length: got %d, want %d", len(iv), RastaIVSize)
	}

	return &Rasta{
		params: params,
		iv:     append([]byte(nil), iv...),
	}, nil
}

func (r Rasta) SchemeID() string {
	return RastaSchemeID
}

func (r Rasta) Gen() ([]byte, error) {
	key := make([]byte, r.keyBytes())
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("rasta: generate key: %w", err)
	}
	clearUnusedHighBits(key, r.params.KeySize)
	return key, nil
}

func (r Rasta) ValidateKey(key []byte) error {
	if len(key) != r.keyBytes() {
		return fmt.Errorf("rasta: invalid key length: got %d, want %d", len(key), r.keyBytes())
	}
	return nil
}

func (r Rasta) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := r.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("rasta: empty plaintext")
	}
	return r.xorKeyStream(key, plaintext)
}

func (r Rasta) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := r.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("rasta: empty ciphertext")
	}
	return r.xorKeyStream(key, ciphertext)
}

func (r Rasta) KeyStream(key []byte, nonce []byte, counter uint64) ([]byte, error) {
	if err := r.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(nonce) != RastaIVSize {
		return nil, fmt.Errorf("rasta: invalid nonce length: got %d, want %d", len(nonce), RastaIVSize)
	}

	state := bytesToBits(key, r.params.BlockSize)
	shake := r.initShake(nonce, counter)
	r.applyPermutation(state, shake)

	keyBits := bytesToBits(key, r.params.BlockSize)
	for i := range state {
		state[i] = (state[i] + keyBits[i]) & 1
	}

	out := bitsToBytes(state)
	clearUnusedHighBits(out, r.params.BlockSize)
	return out, nil
}

func (r Rasta) xorKeyStream(key []byte, in []byte) ([]byte, error) {
	out := make([]byte, len(in))
	blockBytes := r.blockBytes()
	numBlocks := ske.CeilDiv(len(in), blockBytes)

	for block := 0; block < numBlocks; block++ {
		counter := uint64(block + 1)
		streamBlock, err := r.KeyStream(key, r.iv, counter)
		if err != nil {
			return nil, err
		}

		start := block * blockBytes
		end := min(start+blockBytes, len(in))
		for i := start; i < end; i++ {
			out[i] = in[i] ^ streamBlock[i-start]
		}
	}

	return out, nil
}

func (r Rasta) applyPermutation(state []uint8, shake sha3.ShakeHash) {
	r.firstMatrix(state, shake)
	for round := 1; round <= r.params.Rounds; round++ {
		r.roundFunction(state, shake)
	}
}

func (r Rasta) roundFunction(state []uint8, shake sha3.ShakeHash) {
	blockSize := r.params.BlockSize
	stateCopy := make([]uint8, blockSize)

	for i := 0; i < blockSize; i++ {
		xp1 := state[(i+1)%blockSize]
		xp2 := state[(i+2)%blockSize]
		stateCopy[i] = uint8(xp1*xp2) + xp2
	}
	for i := 0; i < blockSize; i++ {
		state[i] += stateCopy[i]
	}

	r.freeMixColumn(state, shake)
}

func (r Rasta) firstMatrix(state []uint8, shake sha3.ShakeHash) {
	r.freeMixColumn(state, shake)
}

func (r Rasta) freeMixColumn(state []uint8, shake sha3.ShakeHash) {
	roundConstants := readBitVector(shake, len(state))

	sum := uint64(0)
	for _, bit := range state {
		sum += uint64(bit)
	}
	for i := range state {
		state[i] += uint8(sum) + roundConstants[i]
	}
	leastSignificantBit(state)
}

func readBitVector(shake sha3.ShakeHash, bitLen int) []uint8 {
	buf := make([]byte, (bitLen+7)/8)
	if _, err := io.ReadFull(shake, buf); err != nil {
		panic(fmt.Errorf("rasta: read SHAKE output: %w", err))
	}
	return bytesToBits(buf, bitLen)
}

func leastSignificantBit(state []uint8) {
	for i := range state {
		state[i] &= 1
	}
}

func (r Rasta) initShake(nonce []byte, counter uint64) sha3.ShakeHash {
	shake := sha3.NewShake256()
	_, _ = shake.Write(nonce)

	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)
	_, _ = shake.Write(counterBuf[:])
	return shake
}

func (r Rasta) keyBytes() int {
	return (r.params.KeySize + 7) / 8
}

func (r Rasta) blockBytes() int {
	return (r.params.BlockSize + 7) / 8
}

func bytesToBits(data []byte, bitLen int) []uint8 {
	bits := make([]uint8, bitLen)
	for i := 0; i < bitLen; i++ {
		bits[i] = (data[i/8] >> uint(i%8)) & 1
	}
	return bits
}

func bitsToBytes(bits []uint8) []byte {
	out := make([]byte, (len(bits)+7)/8)
	for i, bit := range bits {
		out[i/8] |= (bit & 1) << uint(i%8)
	}
	return out
}

func clearUnusedHighBits(data []byte, bitLen int) {
	if len(data) == 0 || bitLen%8 == 0 {
		return
	}
	mask := byte((1 << uint(bitLen%8)) - 1)
	data[len(data)-1] &= mask
}

func defaultIV() []byte {
	iv := make([]byte, RastaIVSize)
	copy(iv, ske.DefaultNonce())
	return iv
}
