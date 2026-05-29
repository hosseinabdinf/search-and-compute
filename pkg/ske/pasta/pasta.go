package pasta

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"reveal-no-query/pkg/ske"
	"reveal-no-query/utils"

	"golang.org/x/crypto/sha3"
)

const PastaSchemeID = "PASTA"

type Pasta struct {
	params       Parameter
	maxPrimeSize uint64
}

type pastaRuntime struct {
	params       Parameter
	shake        sha3.ShakeHash
	state1       ske.Block
	state2       ske.Block
	p            uint64
	maxPrimeSize uint64
}

// NewPasta creates a new PASTA instance with the given parameters.
func NewPasta(params Parameter) (*Pasta, error) {
	if params == (Parameter{}) {
		return nil, errors.New("pasta: parameters are empty")
	}
	if params.GetKeySize() <= 0 {
		return nil, errors.New("pasta: key size must be positive")
	}
	if params.GetBlockSize() <= 0 {
		return nil, errors.New("pasta: block size must be positive")
	}
	if params.GetRounds() <= 0 {
		return nil, errors.New("pasta: rounds must be positive")
	}
	if params.GetModulus() == 0 {
		return nil, errors.New("pasta: modulus must be positive")
	}
	if params.GetKeySize() != 2*params.GetBlockSize() {
		return nil, fmt.Errorf("pasta: key size must be twice block size: got %d, want %d", params.GetKeySize(), 2*params.GetBlockSize())
	}

	return &Pasta{
		params:       params,
		maxPrimeSize: maxPrimeSize(params.GetModulus()),
	}, nil
}

func (p Pasta) SchemeID() string {
	return PastaSchemeID
}

func (p Pasta) Gen() ([]byte, error) {
	key := make(ske.Key, p.params.GetKeySize())
	for i := 0; i < p.params.GetKeySize(); i++ {
		key[i] = utils.SampleZq(rand.Reader, p.params.GetModulus())
	}
	return key.ToBytes(), nil
}

func (p Pasta) ValidateKey(key []byte) error {
	sk := ske.KeyFromBytes(key)
	if len(sk) != p.params.GetKeySize() {
		return fmt.Errorf("pasta: invalid key length: got %d, want %d", len(sk), p.params.GetKeySize())
	}
	return nil
}

func (p Pasta) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := p.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("pasta: empty plaintext")
	}

	sk := ske.KeyFromBytes(key)
	pt := ske.PlaintextBytesToFieldElements(plaintext)
	ct := make(ske.Ciphertext, len(pt))
	copy(ct, pt)

	blockSize := p.params.GetBlockSize()
	modulus := p.params.GetModulus()
	numBlocks := ske.CeilDiv(len(pt), blockSize)
	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)

	for block := 0; block < numBlocks; block++ {
		ske.FillNonce(nonceBuf, nonceSeed, block)
		keyStream := p.KeyStream(sk, nonceBuf)
		start := block * blockSize
		end := min(start+blockSize, len(pt))
		for i := start; i < end; i++ {
			ct[i] = (ct[i] + keyStream[i-start]) % modulus
		}
	}

	return ske.EncodeCiphertextEnvelope(len(plaintext), ct), nil
}

func (p Pasta) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := p.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("pasta: empty ciphertext")
	}

	sk := ske.KeyFromBytes(key)
	plaintextLen, ct, err := ske.DecodeCiphertextEnvelope(ciphertext)
	if err != nil {
		return nil, err
	}

	pt := make(ske.Plaintext, len(ct))
	copy(pt, ct)

	blockSize := p.params.GetBlockSize()
	modulus := p.params.GetModulus()
	numBlocks := ske.CeilDiv(len(ct), blockSize)
	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)

	for block := 0; block < numBlocks; block++ {
		ske.FillNonce(nonceBuf, nonceSeed, block)
		keyStream := p.KeyStream(sk, nonceBuf)
		start := block * blockSize
		end := min(start+blockSize, len(ct))
		for i := start; i < end; i++ {
			pt[i] = (pt[i] + modulus - keyStream[i-start]) % modulus
		}
	}

	return ske.FieldElementsToPlaintextBytes(pt, plaintextLen)
}

// KeyStream generates a PASTA keystream block for key and nonce.
func (p Pasta) KeyStream(key ske.Key, nonce []byte) ske.Block {
	if len(key) != p.params.GetKeySize() {
		panic(fmt.Errorf("pasta: invalid key length: got %d, want %d", len(key), p.params.GetKeySize()))
	}
	if len(nonce) != ske.NonceSize {
		panic(fmt.Errorf("pasta: invalid nonce length: got %d, want %d", len(nonce), ske.NonceSize))
	}

	rt := p.newRuntime(nonce)
	blockSize := p.params.GetBlockSize()
	copy(rt.state1, key[:blockSize])
	copy(rt.state2, key[blockSize:])

	for round := 0; round < p.params.GetRounds(); round++ {
		rt.round(round)
	}

	rt.linearLayer()
	return ske.CloneBlock(rt.state1)
}

func (p Pasta) newRuntime(nonce []byte) *pastaRuntime {
	shake := sha3.NewShake128()
	if _, err := shake.Write(nonce); err != nil {
		panic(fmt.Errorf("pasta: init SHAKE128: %w", err))
	}

	return &pastaRuntime{
		params:       p.params,
		shake:        shake,
		state1:       make(ske.Block, p.params.GetBlockSize()),
		state2:       make(ske.Block, p.params.GetBlockSize()),
		p:            p.params.GetModulus(),
		maxPrimeSize: p.maxPrimeSize,
	}
}

func (rt *pastaRuntime) round(round int) {
	rt.linearLayer()

	if round == rt.params.GetRounds()-1 {
		rt.sBoxCube(&rt.state1)
		rt.sBoxCube(&rt.state2)
		return
	}

	rt.sBoxFeistel(&rt.state1)
	rt.sBoxFeistel(&rt.state2)
}

func (rt *pastaRuntime) sBoxCube(state *ske.Block) {
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())
	for i := 0; i < rt.params.GetBlockSize(); i++ {
		curState := new(big.Int).SetUint64((*state)[i])
		square := new(big.Int).Mul(curState, curState)
		square.Mod(square, modulus)

		cube := square.Mul(square, curState)
		cube.Mod(cube, modulus)

		(*state)[i] = cube.Uint64()
	}
}

func (rt *pastaRuntime) sBoxFeistel(state *ske.Block) {
	blockSize := rt.params.GetBlockSize()
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())
	nState := make(ske.Block, blockSize)
	nState[0] = (*state)[0]

	for i := 1; i < blockSize; i++ {
		prevState := new(big.Int).SetUint64((*state)[i-1])
		square := new(big.Int).Mul(prevState, prevState)
		square.Mod(square, modulus)
		curState := new(big.Int).SetUint64((*state)[i])
		square.Add(square, curState)
		square.Mod(square, modulus)
		nState[i] = square.Uint64()
	}

	*state = nState
}

func (rt *pastaRuntime) linearLayer() {
	rt.matmul(&rt.state1)
	rt.matmul(&rt.state2)
	rt.addRC(&rt.state1)
	rt.addRC(&rt.state2)
	rt.mix()
}

func (rt *pastaRuntime) matmul(state *ske.Block) {
	blockSize := rt.params.GetBlockSize()
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())
	newState := make(ske.Block, blockSize)
	randVC := rt.getRandomVector(false)
	currentRow := randVC

	for i := 0; i < blockSize; i++ {
		for j := 0; j < blockSize; j++ {
			matMulVal := new(big.Int).Mul(new(big.Int).SetUint64(currentRow[j]), new(big.Int).SetUint64((*state)[j]))
			matMulVal.Mod(matMulVal, modulus)
			newState[i] = (newState[i] + matMulVal.Uint64()) % rt.params.GetModulus()
		}
		if i != blockSize-1 {
			currentRow = rt.calculateRow(currentRow, randVC)
		}
	}

	*state = newState
}

func (rt *pastaRuntime) addRC(state *ske.Block) {
	blockSize := rt.params.GetBlockSize()
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())

	for i := 0; i < blockSize; i++ {
		randElement := new(big.Int).SetUint64(rt.generateRandomFieldElement(true))
		curState := new(big.Int).SetUint64((*state)[i])
		curState.Add(curState, randElement)
		curState.Mod(curState, modulus)
		(*state)[i] = curState.Uint64()
	}
}

func (rt *pastaRuntime) mix() {
	blockSize := rt.params.GetBlockSize()
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())
	st1 := new(big.Int)
	st2 := new(big.Int)

	for i := 0; i < blockSize; i++ {
		st1.SetUint64(rt.state1[i])
		st2.SetUint64(rt.state2[i])

		sum := new(big.Int).Add(st1, st2)
		sum.Mod(sum, modulus)

		sSt1 := new(big.Int).Add(sum, st1)
		sSt1.Mod(sSt1, modulus)

		sSt2 := new(big.Int).Add(sum, st2)
		sSt2.Mod(sSt2, modulus)

		rt.state1[i] = sSt1.Uint64()
		rt.state2[i] = sSt2.Uint64()
	}
}

func (rt *pastaRuntime) generateRandomFieldElement(allowZero bool) uint64 {
	var randomByte [8]byte
	for {
		if _, err := rt.shake.Read(randomByte[:]); err != nil {
			panic(fmt.Errorf("pasta: SHAKE128 squeeze: %w", err))
		}

		fieldElement := binary.BigEndian.Uint64(randomByte[:]) & rt.maxPrimeSize
		if !allowZero && fieldElement == 0 {
			continue
		}
		if fieldElement < rt.p {
			return fieldElement
		}
	}
}

func (rt *pastaRuntime) getRandomVector(allowZero bool) ske.Block {
	blockSize := rt.params.GetBlockSize()
	rc := make(ske.Block, blockSize)
	for i := 0; i < blockSize; i++ {
		rc[i] = rt.generateRandomFieldElement(allowZero)
	}
	return rc
}

func (rt *pastaRuntime) calculateRow(previousRow, firstRow ske.Block) ske.Block {
	blockSize := rt.params.GetBlockSize()
	modulus := new(big.Int).SetUint64(rt.params.GetModulus())
	output := make(ske.Block, blockSize)
	pRow := new(big.Int).SetUint64(previousRow[blockSize-1])

	for j := 0; j < blockSize; j++ {
		fRow := new(big.Int).SetUint64(firstRow[j])
		temp := new(big.Int).Mul(fRow, pRow)
		temp.Mod(temp, modulus)
		if j > 0 {
			indexRow := new(big.Int).SetUint64(previousRow[j-1])
			temp.Add(temp, indexRow)
			temp.Mod(temp, modulus)
		}
		output[j] = temp.Uint64()
	}
	return output
}

func maxPrimeSize(modulus uint64) uint64 {
	mps := uint64(0)
	for modulus > 0 {
		mps++
		modulus >>= 1
	}
	return (1 << mps) - 1
}
