package rtb_ciphers

import (
	"math"
	"strconv"
	"time"

	"github.com/hosseinabdinf/sac/pkg/hhe/utils/bootstrapping"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

type RastaCTR struct {
	*RtBCipher
	iv         []byte
	blockSize  int
	keySize    int
	rounds     int
	RandMatrix [][][]float64
	RandVec    [][]float64
	allZeroIn  bool
}

func NewRastaCTR(key_ []uint8, params_ ckks.Parameters, btpParams_ bootstrapping.Parameters, btpKey_ *bootstrapping.EvaluationKeys, encoder_ *ckks.Encoder, encryptor_ *rlwe.Encryptor, decryptor_ *rlwe.Decryptor, iv_ []byte) (*RastaCTR, error) {
	rtb, err := NewRtBCipher(key_, params_, btpParams_, btpKey_, encoder_, encryptor_, decryptor_)
	round := rastaRounds
	if err != nil {
		return nil, err
	}
	rtb.SetDebug(false)
	Matrices := make([][][]float64, round+1)
	Vectors := make([][]float64, round+1)
	for i := 0; i < round+1; i++ {
		row := rastaBlockSize
		for {
			mat := generateRandomMatrix(row, row)
			if rankOfMatrix(mat) == uint(row) {
				Matrices[i] = ToFloatMat(mat)
				break
			}
		}

	}
	for i := 0; i < round+1; i++ {
		row := rastaBlockSize
		vec := generateRandomVector(row)
		Vectors[i] = ToFloatVec(vec)
	}

	rasta := &RastaCTR{
		RtBCipher:  rtb,
		blockSize:  rastaBlockSize,
		keySize:    rastaKeySize,
		rounds:     round,
		iv:         iv_,
		RandMatrix: Matrices,
		RandVec:    Vectors,
		allZeroIn:  true, //debug mode
	}
	return rasta, err
}

func (rasta *RastaCTR) DebugTest(ciphertexts []byte, bits int) ([]*rlwe.Ciphertext, error) {
	if rasta.allZeroIn {
		bits = rasta.params.MaxSlots() * rasta.blockSize
	}
	numBlocks := int(math.Ceil(float64(bits) / float64(rasta.blockSize)))

	iv := NewBitSet(rasta.blockSize)
	iv.Set(0) // set iv all zero
	rasta.EncryptInput(iv, numBlocks)
	state := rasta.inputEncrypted

	rasta.debugln("aes.totalLevel", rasta.totalLevel)
	rasta.debugln("aes.remain", rasta.remainingLevel)
	for i := 0; i < len(state); i++ {
		if state[i] == nil {
			strMsg := "state[" + strconv.Itoa(i) + "] is nil, exit!"
			panic(strMsg)
		}
		rasta.DropLevel(state[i], rasta.totalLevel-rasta.remainingLevel)
	}
	rasta.DebugPrint(state[0], "Level")

	return state, nil
}

func (rasta *RastaCTR) HEDecrypt(ciphertexts []uint8, bits int) []*rlwe.Ciphertext {
	if rasta.allZeroIn {
		bits = rasta.params.MaxSlots() * rasta.blockSize
	}
	numBlock := int(math.Ceil(float64(bits) / float64(rasta.blockSize)))
	iv := NewBitSet(rasta.blockSize)
	iv.Set(0) // set iv all zero
	rasta.EncryptInput(iv, numBlock)

	for i := 0; i < len(rasta.inputEncrypted); i++ {
		if rasta.inputEncrypted[i].Level() > rasta.remainingLevel {
			rasta.Evaluator.DropLevel(rasta.inputEncrypted[i], rasta.inputEncrypted[i].Level()-rasta.remainingLevel+1)
		}
	}

	startAES := time.Now()
	state := rasta.inputEncrypted
	rasta.FirstMatrix(state)
	for i := 1; i < 7; i++ {
		rasta.debugf("round iterator : %d\n", i)
		rasta.RoundFunction(state)
	}
	for i := 0; i < 8; i++ {
		str := "Sbox: " + strconv.Itoa(i)
		rasta.DebugPrint(state[i], str)
	}

	endAES := time.Now()
	durationAES := endAES.Sub(startAES)
	rasta.debugf("Running time %d s :: %d ms\n", int(durationAES.Seconds()), int(durationAES.Milliseconds())%1000)
	return state
}

func (rasta *RastaCTR) EncryptKey() {
	rasta.encryptKeyBits(rasta.keySize, "Rasta")
}

func (rasta *RastaCTR) EncryptInput(iv *BitSet, numBlock int) {
	rasta.encryptInputBits(iv, rasta.blockSize, rasta.allZeroIn, 0xffffffffffffff, "Rasta")
}

func (rasta *RastaCTR) EncodeCiphertext(ciphertexts []uint8, numBlock int) {
	rasta.encodeCiphertextBits(ciphertexts, numBlock, rasta.blockSize, rasta.allZeroIn, "Rasta")
}

func (cipher *RastaCTR) bootstrapState(state []*rlwe.Ciphertext) {
	iter := int(rastaBlockSize / 2)
	parallelFor(iter, func(i int) {
		evalCopy := cipher.Evaluator.ShallowCopy()
		var err error
		state[i], state[iter+i], err = evalCopy.BootstrapCmplxThenDivide(state[i], state[iter+i])
		panicOnError(err, "bootstrap Rasta state pair")
		if i == 0 {
			cipher.DebugPrint(state[i], "BTS precise: ")
		}
	})

	evalCopy := cipher.Evaluator.ShallowCopy()
	var err error
	state[rastaBlockSize-1], err = evalCopy.BootstrapReal(state[rastaBlockSize-1])
	panicOnError(err, "bootstrap Rasta final state")
}

func (cipher *RastaCTR) RoundFunction(state []*rlwe.Ciphertext) {
	// SubByte
	//cipher.debugf("Chain index before sbox: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	stateCopy := make([]*rlwe.Ciphertext, len(state))
	parallelFor(rastaBlockSize, func(i int) {
		evalCopy := cipher.Evaluator.ShallowCopy()
		stateCopy[i] = ANDNew(evalCopy, state[(i+1)%rastaBlockSize], state[(i+2)%rastaBlockSize])
		stateCopy[i] = FXORNew(evalCopy, stateCopy[i], state[(i+2)%rastaBlockSize])
	})
	parallelFor(rastaBlockSize, func(i int) {
		evalCopy := cipher.Evaluator.ShallowCopy()
		state[i] = FXORNew(evalCopy, stateCopy[i], state[i])
	})
	stateCopy = nil

	cipher.DebugPrint(state[0], "After SBox")
	// MixColumn
	cipher.FreeMixColumn(state)
	cipher.DebugPrint(state[0], "After mixcolumn")
	cipher.debugf("MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// Parallel processing for bootstrapping and cleaning tensor
	cipher.bootstrapState(state)

}

func (cipher *RastaCTR) FirstMatrix(state []*rlwe.Ciphertext) {
	// MixColumn
	cipher.FreeMixColumn(state)
	cipher.DebugPrint(state[0], "After mixcolumn")
	cipher.debugf("MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// Parallel processing for bootstrapping and cleaning tensor
	cipher.bootstrapState(state)

}

// Free XOR components**************************************
func (cipher *RastaCTR) FreeAddRoundKey(state, key []*rlwe.Ciphertext) {
	for i := 0; i < len(state); i++ {
		FXOR(cipher.Evaluator, state[i], key[i], state[i])
	}
}

func (cipher *RastaCTR) FreeMixColumn(x []*rlwe.Ciphertext) {
	plainVec := make([]float64, cipher.params.MaxSlots())
	for i := 0; i < len(plainVec); i++ {
		plainVec[i] = 1
	}
	stateCopy := make([]*rlwe.Ciphertext, len(x))
	for i := 0; i < rastaBlockSize; i++ {
		stateCopy[i] = x[i].CopyNew()
	}

	parallelFor(rastaBlockSize, func(i int) {
		evalCopy := cipher.Evaluator.ShallowCopy()
		for j := 0; j < rastaBlockSize; j++ {
			evalCopy.MulThenAdd(x[j], plainVec, stateCopy[i])
		}
		panicOnError(evalCopy.Rescale(stateCopy[i], stateCopy[i]), "rescale Rasta mix column")
	})
	copy(x, stateCopy)
}
