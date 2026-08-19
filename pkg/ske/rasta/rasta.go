package rasta

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"io"

	"golang.org/x/crypto/sha3"
)

type Rasta interface {
	NewEncryptor() Encryptor
	KeyStream(nonce []byte, counter []byte) ske.Block
}

type rasta struct {
	params    Parameter
	secretKey ske.Key
}

func newRasta(secretKey ske.Key, params Parameter) (*rasta, error) {
	if params == (Parameter{}) {
		return nil, errors.New("rasta: parameters are empty")
	}
	if params.GetBlockSize() <= 0 {
		return nil, errors.New("rasta: block size must be positive")
	}
	if params.GetKeySize() != params.GetBlockSize() {
		return nil, errors.New("rasta: key size must equal block size")
	}
	if params.GetRounds() <= 0 {
		return nil, errors.New("rasta: rounds must be positive")
	}
	if len(secretKey) != params.GetKeySize() {
		return nil, fmt.Errorf("rasta: invalid key length: got %d, want %d", len(secretKey), params.GetKeySize())
	}
	for i, v := range secretKey {
		if v > 1 {
			return nil, fmt.Errorf("rasta: invalid key bit at index %d: got %d", i, v)
		}
	}

	return &rasta{
		params:    params,
		secretKey: ske.CloneKey(secretKey),
	}, nil
}

func GenerateSymKey(params Parameter) (key ske.Key) {
	key = make(ske.Key, params.GetKeySize())
	buf := make([]byte, (params.GetKeySize()+7)/8)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		panic(fmt.Errorf("rasta: generate key: %w", err))
	}
	for i := range key {
		key[i] = uint64((buf[i/8] >> uint(i%8)) & 1)
	}
	return key
}

func NewRasta(secretKey ske.Key, params Parameter) Rasta {
	r, err := NewRastaChecked(secretKey, params)
	if err != nil {
		panic(err)
	}
	return r
}

func NewRastaChecked(secretKey ske.Key, params Parameter) (Rasta, error) {
	return newRasta(secretKey, params)
}

func (r *rasta) NewEncryptor() Encryptor {
	return &encryptor{rasta: r.runtime()}
}

func (r *rasta) runtime() *rasta {
	clone, err := newRasta(r.secretKey, r.params)
	if err != nil {
		panic(err)
	}
	return clone
}

func (r *rasta) KeyStream(nonce []byte, counter []byte) ske.Block {
	if len(counter) == 0 {
		counter = make([]byte, ske.NonceSize)
	}
	if len(counter) != ske.NonceSize {
		panic("rasta: invalid counter length")
	}
	state := make(ske.Block, len(r.secretKey))
	copy(state, r.secretKey)
	shake := r.initShake(ske.NormalizeNonce(nonce), counter)
	r.applyPermutation(state, shake)
	for i := range state {
		state[i] = (state[i] + r.secretKey[i]) & 1
	}
	return state
}

func (r *rasta) applyPermutation(state ske.Block, shake sha3.ShakeHash) {
	r.firstMatrix(state, shake)
	for round := 1; round <= r.params.GetRounds(); round++ {
		r.roundFunction(state, shake)
	}
}

func (r *rasta) roundFunction(state ske.Block, shake sha3.ShakeHash) {
	blockSize := r.params.GetBlockSize()
	stateCopy := make(ske.Block, blockSize)

	for i := 0; i < blockSize; i++ {
		xp1 := state[(i+1)%blockSize]
		xp2 := state[(i+2)%blockSize]
		stateCopy[i] = xp1*xp2 + xp2
	}
	for i := 0; i < blockSize; i++ {
		state[i] += stateCopy[i]
	}

	r.freeMixColumn(state, shake)
}

func (r *rasta) firstMatrix(state ske.Block, shake sha3.ShakeHash) {
	r.freeMixColumn(state, shake)
}

func (r *rasta) freeMixColumn(state ske.Block, shake sha3.ShakeHash) {
	roundConstants := readBitVector(shake, len(state))

	var sum uint64
	for _, bit := range state {
		sum += bit
	}
	for i := range state {
		state[i] += sum + roundConstants[i]
	}
	leastSignificantBit(state)
}

func readBitVector(shake sha3.ShakeHash, bitLen int) ske.Block {
	buf := make([]byte, (bitLen+7)/8)
	if _, err := io.ReadFull(shake, buf); err != nil {
		panic(fmt.Errorf("rasta: read SHAKE output: %w", err))
	}
	out := make(ske.Block, bitLen)
	for i := 0; i < bitLen; i++ {
		out[i] = uint64((buf[i/8] >> uint(i%8)) & 1)
	}
	return out
}

func leastSignificantBit(state ske.Block) {
	for i := range state {
		state[i] &= 1
	}
}

func (r *rasta) initShake(nonce []byte, counter []byte) sha3.ShakeHash {
	shake := sha3.NewShake256()
	_, _ = shake.Write(nonce)
	_, _ = shake.Write(counter)
	return shake
}

func counterBytes(counter uint64) []byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], counter)
	return out[:]
}
