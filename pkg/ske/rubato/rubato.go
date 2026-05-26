package rubato

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reveal-no-query/pkg/ske"
	mUtils "reveal-no-query/utils"

	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/utils/sampling"
	"golang.org/x/crypto/sha3"
)

const RUBATOSchemeID = "Rubato"

type Rubato struct {
	params Parameter
}

func NewRubato(params Parameter) (*Rubato, error) {
	if params == (Parameter{}) {
		return nil, errors.New("rubato: parameters are empty")
	}

	return &Rubato{
		params: params,
	}, nil
}

func (r Rubato) SchemeID() string {
	return RUBATOSchemeID
}

func (r Rubato) Gen() ([]byte, error) {
	params := r.params
	key := make(ske.Key, params.GetBlockSize())
	for i := 0; i < params.GetBlockSize(); i++ {
		key[i] = mUtils.SampleZq(rand.Reader, params.GetModulus())
	}
	return key.ToBytes(), nil
}

func (r Rubato) ValidateKey(key []byte) error {
	params := r.params
	sk := ske.KeyFromBytes(key)
	if len(sk) != params.GetBlockSize() {
		return fmt.Errorf("rubato: invalid key length: got %d, want %d", len(sk), params.GetBlockSize())
	}
	return nil
}

func (r Rubato) Enc(key []byte, plaintext []byte) ([]byte, error) {
	if err := r.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("rubato: empty plaintext")
	}
	sk := ske.KeyFromBytes(key)
	pt := ske.PlaintextBytesToFieldElements(plaintext)

	size := len(pt)
	blockSize := r.params.GetBlockSize() - 4
	numBlock := ske.CeilDiv(size, blockSize)
	modulus := r.params.GetModulus()

	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)
	counter := make([]byte, 8)

	ct := make(ske.Ciphertext, size)
	copy(ct, pt)

	for b := 0; b < numBlock; b++ {
		ske.FillNonce(nonceBuf, nonceSeed, b)
		binary.BigEndian.PutUint64(counter, uint64(b+1))
		keyStream := r.keyStream(sk, nonceBuf, counter, false)
		start := b * blockSize
		end := min(start+blockSize, size)

		for i := start; i < end; i++ {
			ct[i] = (ct[i] + keyStream[i-start]) % modulus
		}
	}

	return ske.EncodeCiphertextEnvelope(len(plaintext), ct), nil
}

func (r Rubato) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if err := r.ValidateKey(key); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, errors.New("rubato: empty ciphertext")
	}

	sk := ske.KeyFromBytes(key)
	plaintextLen, ct, err := ske.DecodeCiphertextEnvelope(ciphertext)
	if err != nil {
		return nil, err
	}

	size := len(ct)
	blockSize := r.params.GetBlockSize() - 4
	numBlock := ske.CeilDiv(size, blockSize)
	modulus := r.params.GetModulus()

	nonceSeed := ske.NonceSeed(nil)
	nonceBuf := make([]byte, ske.NonceSize)
	counter := make([]byte, 8)

	pt := make(ske.Plaintext, size)
	copy(pt, ct)

	for b := 0; b < numBlock; b++ {
		ske.FillNonce(nonceBuf, nonceSeed, b)
		binary.BigEndian.PutUint64(counter, uint64(b+1))
		keyStream := r.keyStream(sk, nonceBuf, counter, false)
		start := b * blockSize
		end := min(start+blockSize, size)

		for i := start; i < end; i++ {
			pt[i] = (pt[i] + modulus - keyStream[i-start]) % modulus
		}
	}

	return ske.FieldElementsToPlaintextBytes(pt, plaintextLen)
}

// KeyStream returns a vector of [BlockSize - 4][uint64] elements as key stream
func (r Rubato) KeyStream(key ske.Key, nonce []byte, counter []byte) (ks ske.Block) {
	return r.keyStream(key, nonce, counter, true)
}

func (r Rubato) keyStream(key ske.Key, nonce []byte, counter []byte, addNoise bool) (ks ske.Block) {
	p := r.params.GetModulus()
	rounds := r.params.GetRounds()
	blockSize := r.params.GetBlockSize()

	shake, err := r.initShake(nonce, counter)
	if err != nil {
		panic(err)
	}

	state := r.initState()
	rcs := r.generateRCs(key, shake)

	// Initial AddRoundKey
	for i := 0; i < blockSize; i++ {
		state[i] = (state[i] + rcs[0][i]) % p
	}

	// Round Functions
	for j := 1; j < rounds; j++ {
		r.linearLayer(state)
		r.sBoxFeistel(state)
		for i := 0; i < blockSize; i++ {
			state[i] = (state[i] + rcs[j][i]) % p
		}
	}

	// Finalization
	r.linearLayer(state)
	r.sBoxFeistel(state)
	r.linearLayer(state)

	// adding this noise will change the key randomly !!
	// This will cause a very small lost of plaintext from LSB
	if addNoise && r.params.GetSigma() > 0 {
		sampler := r.initGaussianSampler()
		r.addGaussianNoise(state, sampler)
	}

	for i := 0; i < blockSize; i++ {
		state[i] = (state[i] + rcs[rounds][i]) % p
	}
	ks = ske.CloneBlock(state[0 : blockSize-4])
	return
}

// GetPrecisionAndLoss return the average precision and lost percentage
// we have a small data loss in Rubato because of adding Gaussian Noise
// during the encryption
func (r Rubato) GetPrecisionAndLoss(plaintext, decrypted []uint64) (precision float64, lossPercentage float64, err error) {
	if len(plaintext) != len(decrypted) {
		return 0, 0, errors.New("rubato: plaintext and decrypted slices must have the same length")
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

	return precision, lossPercentage, nil
}

func (r Rubato) initState() ske.Block {
	state := make(ske.Block, r.params.GetBlockSize())
	for i := 0; i < r.params.GetBlockSize(); i++ {
		state[i] = uint64(i + 1)
	}
	return state
}

func (r Rubato) initShake(nonce []byte, counter []byte) (sha3.ShakeHash, error) {
	shake := sha3.NewShake256()
	if _, err := shake.Write(nonce); err != nil {
		return nil, fmt.Errorf("rubato: Failed to init SHAKE: %w", err)
	}
	if _, err := shake.Write(counter); err != nil {
		return nil, fmt.Errorf("rubato: Failed to init SHAKE: %w", err)
	}
	return shake, nil
}

func (r Rubato) initGaussianSampler() *mUtils.GaussianSampler {
	prng, err := sampling.NewPRNG()
	mUtils.HandleError(err)

	sampler := mUtils.NewGaussianSampler(prng, mUtils.DiscreteGaussian{
		Sigma: r.params.GetSigma(),
		Bound: 6 * r.params.GetSigma(),
	})
	mUtils.HandleError(err)

	// init the random buffer
	randomBuff := make([]byte, 1024)
	_, err = prng.Read(randomBuff)
	mUtils.HandleError(err)
	sampler.RandomBufferN = randomBuff

	return sampler
}

func (r Rubato) generateRCs(key ske.Key, shake sha3.ShakeHash) ske.Matrix {
	blockSize := r.params.GetBlockSize()
	p := r.params.GetModulus()
	rounds := r.params.GetRounds()
	// generate round constant and then calculate rc = rc * k % p for ARK function
	rcs := make(ske.Matrix, rounds+1)
	for r := 0; r <= rounds; r++ {
		rcs[r] = make([]uint64, blockSize)
		for i := 0; i < blockSize; i++ {
			rcs[r][i] = mUtils.RubSampleZqx(shake, p) * key[i] % p
		}
	}
	return rcs
}

func (r Rubato) linearLayer(state ske.Block) {
	blockSize := len(state)
	p := r.params.GetModulus()
	buf := make(ske.Block, blockSize)

	if blockSize == 16 {
		// MixColumns
		for row := 0; row < 4; row++ {
			for col := 0; col < 4; col++ {
				buf[row*4+col] = 2 * state[row*4+col]
				buf[row*4+col] += 3 * state[((row+1)%4)*4+col]
				buf[row*4+col] += state[((row+2)%4)*4+col]
				buf[row*4+col] += state[((row+3)%4)*4+col]
				buf[row*4+col] %= p
			}
		}
		// MixRows
		for row := 0; row < 4; row++ {
			for col := 0; col < 4; col++ {
				state[row*4+col] = 2 * buf[row*4+col]
				state[row*4+col] += 3 * buf[row*4+(col+1)%4]
				state[row*4+col] += buf[row*4+(col+2)%4]
				state[row*4+col] += buf[row*4+(col+3)%4]
				state[row*4+col] %= p
			}
		}
	} else if blockSize == 36 {
		// MixColumns
		for row := 0; row < 6; row++ {
			for col := 0; col < 6; col++ {
				buf[row*6+col] = 4 * state[row*6+col]
				buf[row*6+col] += 2 * state[((row+1)%6)*6+col]
				buf[row*6+col] += 4 * state[((row+2)%6)*6+col]
				buf[row*6+col] += 3 * state[((row+3)%6)*6+col]
				buf[row*6+col] += state[((row+4)%6)*6+col]
				buf[row*6+col] += state[((row+5)%6)*6+col]
				buf[row*6+col] %= p
			}
		}
		// MixRows
		for row := 0; row < 6; row++ {
			for col := 0; col < 6; col++ {
				state[row*6+col] = 4 * buf[row*6+col]
				state[row*6+col] += 2 * buf[row*6+(col+1)%6]
				state[row*6+col] += 4 * buf[row*6+(col+2)%6]
				state[row*6+col] += 3 * buf[row*6+(col+3)%6]
				state[row*6+col] += buf[row*6+(col+4)%6]
				state[row*6+col] += buf[row*6+(col+5)%6]
				state[row*6+col] %= p
			}
		}
	} else if blockSize == 64 {
		// MixColumns
		for row := 0; row < 8; row++ {
			for col := 0; col < 8; col++ {
				buf[row*8+col] = 5 * state[row*8+col]
				buf[row*8+col] += 3 * state[((row+1)%8)*8+col]
				buf[row*8+col] += 4 * state[((row+2)%8)*8+col]
				buf[row*8+col] += 3 * state[((row+3)%8)*8+col]
				buf[row*8+col] += 6 * state[((row+4)%8)*8+col]
				buf[row*8+col] += 2 * state[((row+5)%8)*8+col]
				buf[row*8+col] += state[((row+6)%8)*8+col]
				buf[row*8+col] += state[((row+7)%8)*8+col]
				buf[row*8+col] %= p
			}
		}
		// MixRows
		for row := 0; row < 8; row++ {
			for col := 0; col < 8; col++ {
				state[row*8+col] = 5 * buf[row*8+col]
				state[row*8+col] += 3 * buf[row*8+(col+1)%8]
				state[row*8+col] += 4 * buf[row*8+(col+2)%8]
				state[row*8+col] += 3 * buf[row*8+(col+3)%8]
				state[row*8+col] += 6 * buf[row*8+(col+4)%8]
				state[row*8+col] += 2 * buf[row*8+(col+5)%8]
				state[row*8+col] += buf[row*8+(col+6)%8]
				state[row*8+col] += buf[row*8+(col+7)%8]
				state[row*8+col] %= p
			}
		}
	} else {
		panic("Invalid block size!")
	}
}

func (r Rubato) sBoxFeistel(state ske.Block) {
	p := r.params.GetModulus()
	blockSize := r.params.GetBlockSize()
	buf := make(ske.Block, blockSize)

	for i := 0; i < blockSize; i++ {
		buf[i] = state[i]
	}

	for i := 1; i < blockSize; i++ {
		state[i] = (buf[i] + buf[i-1]*buf[i-1]) % p
	}
}

func (r Rubato) addGaussianNoise(state ske.Block, sampler *mUtils.GaussianSampler) {
	plainModulus := r.params.GetModulus()

	var coFloat float64
	var coInt, sign uint64

	outputSize := len(state) - 4
	for i := 0; i < outputSize; i++ {
		for {
			coFloat, sign = sampler.NormFloat64()

			if coInt = uint64(coFloat*sampler.X.Sigma + 0.5); coInt <= uint64(sampler.X.Bound) {
				break
			}
		}

		a := state[i] + ((coInt * sign) | (plainModulus-coInt)*(sign^1))
		state[i] = ring.CRed(a, plainModulus)
	}
}
