package hera

import (
	"crypto/rand"
	"errors"
	"fmt"
	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"

	"golang.org/x/crypto/sha3"
)

const HERASchemeID = "HERA"

type Hera struct {
	params Parameter
}

// NewHera generates a new Hera instance with the given parameters.
func NewHera(params Parameter) (*Hera, error) {
	if params == (Parameter{}) {
		return nil, errors.New("hera: parameters are empty")
	}

	return &Hera{
		params: params,
	}, nil
}

func (h Hera) SchemeID() string {
	return HERASchemeID
}

func (h Hera) Gen() ([]byte, error) {
	params := h.params
	key := make(ske.Key, params.GetBlockSize())
	for i := 0; i < params.GetBlockSize(); i++ {
		key[i] = utils.SampleZq(rand.Reader, params.GetModulus())
	}
	return key.ToBytes(), nil
}

func (h Hera) ValidateKey(key []byte) error {
	params := h.params
	sk := ske.KeyFromBytes(key)
	if len(sk) != params.GetBlockSize() {
		return fmt.Errorf("hera: invalid key length: got %d, want %d", len(sk), params.GetBlockSize())
	}
	return nil
}

func (h Hera) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := h.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("hera: empty plaintext")
	}
	sk := ske.KeyFromBytes(key)
	pt := ske.PlaintextBytesToFieldElements(plaintext)

	size := len(pt)
	blockSize := h.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)
	modulus := h.params.GetModulus()

	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)

	ct := make(ske.Ciphertext, size)
	copy(ct, pt)

	for b := 0; b < numBlock; b++ {
		ske.FillNonce(nonceBuf, nonceSeed, b)

		keyStream := h.KeyStream(sk, nonceBuf)
		start := b * blockSize
		end := min(start+blockSize, size)

		for i := start; i < end; i++ {
			ct[i] = (ct[i] + keyStream[i-start]) % modulus
		}
	}

	return ske.EncodeCiphertextEnvelope(len(plaintext), ct), nil
}

func (h Hera) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := h.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("hera: empty ciphertext")
	}
	sk := ske.KeyFromBytes(key)
	plaintextLen, ct, err := ske.DecodeCiphertextEnvelope(ciphertext)
	if err != nil {
		return nil, err
	}

	size := len(ct)
	blockSize := h.params.GetBlockSize()
	numBlock := ske.CeilDiv(size, blockSize)
	modulus := h.params.GetModulus()

	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)

	pt := make(ske.Plaintext, size)
	copy(pt, ct)

	for b := 0; b < numBlock; b++ {
		ske.FillNonce(nonceBuf, nonceSeed, b)

		keyStream := h.KeyStream(sk, nonceBuf)
		start := b * blockSize
		end := min(start+blockSize, size)

		for i := start; i < end; i++ {
			pt[i] = (pt[i] + modulus - keyStream[i-start]) % modulus
		}
	}
	return ske.FieldElementsToPlaintextBytes(pt, plaintextLen)
}

func (h Hera) KeyStream(key ske.Key, nonce []byte) (ks ske.Block) {
	shake, err := h.initShake(nonce)
	if err != nil {
		panic(err)
	}
	state := h.initState()
	rcs := h.generateRCs(key, shake)

	// round = 0
	h.keySchedule(state, rcs, 0)
	// 1 < rounds < r
	for r := 1; r < h.params.GetRounds(); r++ {
		h.mixColumns(state)
		h.mixRows(state)
		h.sBoxCube(state)
		h.keySchedule(state, rcs, r)
	}
	// the last round
	h.mixColumns(state)
	h.mixRows(state)
	h.sBoxCube(state)
	h.mixColumns(state)
	h.mixRows(state)
	h.keySchedule(state, rcs, h.params.GetRounds())
	ks = ske.CloneBlock(state)
	return
}

func (h Hera) initState() ske.Block {
	state := make(ske.Block, h.params.GetBlockSize())
	for i := 0; i < h.params.GetBlockSize(); i++ {
		state[i] = uint64(i + 1)
	}
	return state
}

func (h Hera) initShake(nonce []byte) (sha3.ShakeHash, error) {
	shake := sha3.NewShake256()
	if _, err := shake.Write(nonce); err != nil {
		return nil, fmt.Errorf("hera: Failed to init SHAKE: %w", err)
	}
	return shake, nil
}

func (h Hera) generateRCs(key ske.Key, shake sha3.ShakeHash) ske.Matrix {
	p := h.params.GetModulus()
	rounds := h.params.GetRounds()
	blockSize := h.params.GetBlockSize()

	rcs := make([][]uint64, rounds+1)
	// K * rc_r, where r is round index
	for r := 0; r <= rounds; r++ {
		rcs[r] = make([]uint64, blockSize)
		for i := 0; i < blockSize; i++ {
			rcs[r][i] = utils.SampleZq(shake, p) * key[i] % p
		}
	}
	return rcs
}

func (h Hera) keySchedule(state ske.Block, rcs ske.Matrix, r int) {
	for i := 0; i < h.params.GetBlockSize(); i++ {
		state[i] = (state[i] + rcs[r][i]) % h.params.GetModulus()
	}
}

func (h Hera) mixColumns(state ske.Block) {
	p := h.params.GetModulus()
	for col := 0; col < 4; col++ {
		y0 := 2*state[col] + 3*state[col+4] + 1*state[col+8] + 1*state[col+12]
		y1 := 2*state[col+4] + 3*state[col+8] + 1*state[col+12] + 1*state[col]
		y2 := 2*state[col+8] + 3*state[col+12] + 1*state[col] + 1*state[col+4]
		y3 := 2*state[col+12] + 3*state[col] + 1*state[col+4] + 1*state[col+8]

		state[col] = y0 % p
		state[col+4] = y1 % p
		state[col+8] = y2 % p
		state[col+12] = y3 % p
	}
}

func (h Hera) mixRows(state ske.Block) {
	p := h.params.GetModulus()
	for row := 0; row < 4; row++ {
		y0 := 2*state[4*row] + 3*state[4*row+1] + 1*state[4*row+2] + 1*state[4*row+3]
		y1 := 2*state[4*row+1] + 3*state[4*row+2] + 1*state[4*row+3] + 1*state[4*row]
		y2 := 2*state[4*row+2] + 3*state[4*row+3] + 1*state[4*row] + 1*state[4*row+1]
		y3 := 2*state[4*row+3] + 3*state[4*row] + 1*state[4*row+1] + 1*state[4*row+2]

		state[4*row] = y0 % p
		state[4*row+1] = y1 % p
		state[4*row+2] = y2 % p
		state[4*row+3] = y3 % p
	}
}

func (h Hera) sBoxCube(state ske.Block) {
	p := h.params.GetModulus()
	for i := 0; i < h.params.GetBlockSize(); i++ {
		state[i] = (state[i] * state[i] % p) * state[i] % p
	}
}
