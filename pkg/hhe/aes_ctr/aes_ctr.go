package aes_ctr

import (
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/hhe/rtb_ciphers"
	"github.com/hosseinabdinf/sac/pkg/hhe/utils/bootstrapping"
	"math"
	"runtime"
	"strconv"
	"time"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

const (
	aesBlockSize = 128
	aesKeySize   = 128
	aesRounds    = 10
	bitsPerByte  = 8
)

type AESCtr struct {
	*rtb_ciphers.RtBCipher
	iv        []byte
	blockSize int
	keySize   int
	rounds    int
	// bitIndex   	[]*BitSet
	bitSbox           []*rtb_ciphers.BitSet
	sboxMonomialOrder []*rtb_ciphers.BitSet
	allZeroIn         bool
}

func NewAESCtr(key_ []uint8, params_ ckks.Parameters, btpParams_ bootstrapping.Parameters, btpKey_ *bootstrapping.EvaluationKeys, encoder_ *ckks.Encoder, encryptor_ *rlwe.Encryptor, decryptor_ *rlwe.Decryptor, iv_ []byte) (*AESCtr, error) {
	rtb, err := rtb_ciphers.NewRtBCipher(key_, params_, btpParams_, btpKey_, encoder_, encryptor_, decryptor_)
	if err != nil {
		return nil, err
	}
	rtb.SetDebug(false)
	aes := &AESCtr{
		RtBCipher: rtb,
		blockSize: aesBlockSize,
		keySize:   aesKeySize,
		rounds:    aesRounds,
		iv:        iv_,
		allZeroIn: false, //debug mode
	}
	monomialOrder := make([]*rtb_ciphers.BitSet, 0, bitsPerByte)
	for i := 0; i < bitsPerByte; i++ {
		x := rtb_ciphers.NewBitSet(8)
		x.Set(1 << i)
		monomialOrder = append(monomialOrder, x)
	}

	aes.sboxMonomialOrder, err = rtb_ciphers.LayeredCombineBin(monomialOrder)
	if err != nil {
		return nil, err
	}

	aes.bitSbox = make([]*rtb_ciphers.BitSet, 0, len(rtb_ciphers.AESSbox))
	for i := 0; i < len(rtb_ciphers.AESSbox); i++ {
		tmp := rtb_ciphers.NewBitSet(8)
		tmp.Set(int(rtb_ciphers.AESSbox[i]))
		aes.bitSbox = append(aes.bitSbox, tmp)
	}

	return aes, err
}

func (aes *AESCtr) DebugTest(ciphertexts []byte, bits int) ([]*rlwe.Ciphertext, error) {
	if aes.allZeroIn {
		bits = aes.Params().MaxSlots() * aes.blockSize
	}
	numBlocks := int(math.Ceil(float64(bits) / float64(aes.blockSize)))

	iv := rtb_ciphers.NewBitSet(aes.blockSize)
	iv.Set(0) // set iv all zero
	aes.EncryptKey()
	aes.EncryptInput(iv, numBlocks)
	state := aes.InputEncrypted()

	aes.Debugln("aes.totalLevel", aes.TotalLevel())
	aes.Debugln("aes.remain", aes.RemainingLevel())
	for i := 0; i < len(state); i++ {
		if state[i] == nil {
			strMsg := "state[" + strconv.Itoa(i) + "] is nil, exit!"
			panic(strMsg)
		}

		aes.DropLevel(state[i], aes.TotalLevel()-aes.RemainingLevel())
	}
	Start := time.Now()

	aes.bootstrapStatePairs(state, true)
	if aes.Debug() {
		rtb_ciphers.PrintPrecisionStatsBoolean(aes.Params(), state[0], aes.Encoder(), aes.Decryptor())
	}
	elasp := time.Since(Start)
	aes.Debugln("\n\n\n\nOne round time: ", elasp)
	return state, nil
}

func (aes *AESCtr) HEDecrypt(ciphertexts []uint8, bits int) []*rlwe.Ciphertext {
	if aes.allZeroIn {
		bits = aes.Params().MaxSlots() * aes.blockSize
	}
	numBlock := int(math.Ceil(float64(bits) / float64(aes.blockSize)))
	iv := rtb_ciphers.NewBitSet(aes.blockSize)
	iv.Set(0) // set iv all zero
	aes.EncryptKey()
	aes.EncryptInput(iv, numBlock)

	inputEnc := aes.InputEncrypted()
	for i := 0; i < len(inputEnc); i++ {
		if inputEnc[i].Level() > aes.RemainingLevel()+1 {
			aes.Evaluator.DropLevel(inputEnc[i], inputEnc[i].Level()-aes.RemainingLevel()-1)
		}
	}

	startAES := time.Now()
	state := aes.AddWhiteKey(inputEnc, aes.KeyEncrypted())
	for i := 1; i < 10; i++ {
		aes.Debugf("round iterator : %d\n", i)
		aes.RoundFunction(state, aes.KeyEncrypted())
	}
	aes.Debugln("round iterator : last round")
	aes.LastRound(state, aes.KeyEncrypted())
	for i := 0; i < 8; i++ {
		str := "Sbox: " + strconv.Itoa(i)
		aes.DebugPrint(state[i], str)
		if aes.Debug() {
			rtb_ciphers.PrintPrecisionStatsBoolean(aes.Params(), state[i], aes.Encoder(), aes.Decryptor())
		}
	}

	endAES := time.Now()
	durationAES := endAES.Sub(startAES)
	aes.Debugf("Running time %d s :: %d ms\n", int(durationAES.Seconds()), int(durationAES.Milliseconds())%1000)
	for i := 0; i < len(state); i++ {
		if (i%8 == 1) || (i%8 == 2) || (i%8 == 4) || (i%8 == 5) {
			rtb_ciphers.NOT(aes.Evaluator, state[i], state[i])
		}
	}
	return state
}

func (aes *AESCtr) HEDecryptParam15(ciphertexts []uint8, bits int) []*rlwe.Ciphertext {
	if aes.allZeroIn {
		bits = aes.Params().MaxSlots() * aes.blockSize
	}
	numBlock := int(math.Ceil(float64(bits) / float64(aes.blockSize)))
	iv := rtb_ciphers.NewBitSet(aes.blockSize)
	iv.Set(0) // set iv all zero
	aes.EncryptKey()
	aes.EncryptInput(iv, numBlock)

	inputEnc := aes.InputEncrypted()
	for i := 0; i < len(inputEnc); i++ {
		if inputEnc[i].Level() > aes.RemainingLevel()+1 {
			aes.Evaluator.DropLevel(inputEnc[i], inputEnc[i].Level()-aes.RemainingLevel()-1)
		}
	}

	startAES := time.Now()
	state := aes.AddWhiteKey(inputEnc, aes.KeyEncrypted())
	for i := 1; i < 5; i++ {
		aes.Debugf("round iterator : %d\n", i)
		aes.RoundFunctionParam15(state, aes.KeyEncrypted())
	}
	aes.Debugln("round iterator : last round")
	aes.LastRoundParam15(state, aes.KeyEncrypted())
	for i := 0; i < 8; i++ {
		str := "Sbox: " + strconv.Itoa(i)
		aes.DebugPrint(state[i], str)
	}

	endAES := time.Now()
	durationAES := endAES.Sub(startAES)
	aes.Debugf("Running time %d s :: %d ms\n", int(durationAES.Seconds()), int(durationAES.Milliseconds())%1000)
	return state
}

func (aes *AESCtr) EncryptKey() {
	aes.EncryptKeyBits(aes.keySize, "AES")
}

func (aes *AESCtr) EncryptInput(iv *rtb_ciphers.BitSet, numBlock int) {
	aes.EncryptInputBits(iv, aes.blockSize, aes.allZeroIn, 0, "AES")
}

func (aes *AESCtr) EncodeCiphertext(ciphertexts []uint8, numBlock int) {
	aes.EncodeCiphertextBits(ciphertexts, numBlock, aes.blockSize, aes.allZeroIn, "AES")
}

func (aes *AESCtr) subBytes(state []*rlwe.Ciphertext) {
	parallelFor(16, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		aes.aesSubbyteLUT(evalCopy, state[i*bitsPerByte:(i+1)*bitsPerByte])
	})
}

func (aes *AESCtr) bootstrapStatePairs(state []*rlwe.Ciphertext, debugFirst bool) {
	parallelFor(64, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		var err error
		state[i], state[64+i], err = evalCopy.BootstrapCmplxThenDivide(state[i], state[64+i])
		panicOnError(err, "bootstrap AES state pair")
		if debugFirst && i == 0 {
			aes.DebugPrint(state[i], "BTS precise: ")
		}
	})
}

func (aes *AESCtr) RoundFunction(state []*rlwe.Ciphertext, roundKey []*rlwe.Ciphertext) {
	// SubByte
	aes.Debugf("Chain index before sbox: %d, scale: %f\n", state[77].Level(), state[77].LogScale())
	aes.subBytes(state)
	// ShiftRow
	aes.ShiftRow(state)
	// MixColumn
	aes.FreeMixColumn(state)
	aes.Debugf("MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// AddRoundKey
	aes.FreeAddRoundKey(state, roundKey)
	aes.Debugf("AddRoundKey Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// Parallel processing for bootstrapping and cleaning tensor
	aes.bootstrapStatePairs(state, true)
}

func (aes *AESCtr) LastRound(state []*rlwe.Ciphertext, roundKey []*rlwe.Ciphertext) {
	aes.Debugf("Chain index before sbox: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	aes.subBytes(state)
	// ShiftRow
	aes.ShiftRow(state)
	// AddRoundKey
	aes.FreeAddRoundKey(state, roundKey)

	aes.bootstrapStatePairs(state, true)
}

func (aes *AESCtr) RoundFunctionParam15(state []*rlwe.Ciphertext, roundKey []*rlwe.Ciphertext) {
	// SubByte first round
	aes.subBytes(state)
	aes.DebugPrint(state[0], "After Sbox: ")
	// ShiftRow
	aes.ShiftRow(state)
	// MixColumn
	aes.MixColumn(state)
	aes.Debugf("First Round MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// AddRoundKey
	aes.AddRoundKey(state, roundKey)
	aes.Debugf("First Round AddRoundKey Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// SubByte free XOR round
	aes.subBytes(state)
	aes.DebugPrint(state[0], "Second After Sbox: ")
	// ShiftRow
	aes.ShiftRow(state)
	// MixColumn
	aes.FreeMixColumn(state)
	aes.Debugf("Free MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// AddRoundKey
	aes.FreeAddRoundKey(state, roundKey)
	aes.DebugPrint(state[0], "Third After FreeAddKey: ")
	aes.bootstrapStatePairs(state, false)
	aes.DebugPrint(state[0], "BTS precise: ")
}

func (aes *AESCtr) LastRoundParam15(state []*rlwe.Ciphertext, roundKey []*rlwe.Ciphertext) {
	// SubByte first round
	aes.subBytes(state)
	aes.DebugPrint(state[0], "After Sbox: ")
	// ShiftRow
	aes.ShiftRow(state)
	// MixColumn
	aes.MixColumn(state)
	aes.Debugf("First Round MixColumn Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// AddRoundKey
	aes.AddRoundKey(state, roundKey)
	aes.Debugf("First Round AddRoundKey Chain: %d, scale: %f\n", state[0].Level(), state[0].LogScale())
	// SubByte free XOR round
	aes.subBytes(state)
	// ShiftRow
	aes.ShiftRow(state)
	// AddRoundKey
	aes.FreeAddRoundKey(state, roundKey)
	aes.bootstrapStatePairs(state, false)
}

func (aes *AESCtr) coefficientMultMonomial(eval *bootstrapping.Evaluator, mon []*rlwe.Ciphertext, coeffArr []int, pos int) (ctOut *rlwe.Ciphertext) {
	if len(mon) != len(aes.sboxMonomialOrder) {
		panic("monomial size must equal to sbox_monomial_order!")
	}
	ctOut = mon[0].CopyNew()
	i := 0
	for i < len(mon) {
		ind := int(aes.sboxMonomialOrder[i].ToULong()) - 1
		coeff := coeffArr[ind]
		if coeff == 0 {
			i++
			continue
		}
		eval.Mul(mon[i], coeff, ctOut)
		i++
		break
	}

	for i < len(mon) {
		ind := int(aes.sboxMonomialOrder[i].ToULong()) - 1
		coeff := coeffArr[ind]
		if coeff == 0 {
			i++
			continue
		}
		tmp := ctOut.CopyNew()
		eval.Mul(mon[i], coeff, tmp)
		eval.Add(tmp, ctOut, ctOut)
		i++
	}
	eval.Add(ctOut, int(aes.bitSbox[0].GetBit(pos)), ctOut)
	return
}

func (aes *AESCtr) aesSubbyteLUT(eval *bootstrapping.Evaluator, SBoxIn []*rlwe.Ciphertext) {
	// construct 8-bit val of the sbox
	if len(SBoxIn) != 8 {
		panic("The input length of the Sbox is wrong (8bit)!!")
	}
	sboxMonomials, err := rtb_ciphers.LayeredCombine(eval, SBoxIn)
	panicOnError(err, "combine AES S-box monomials")

	SBoxIn[0] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox0[:], 0)
	SBoxIn[1] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox1[:], 1)
	SBoxIn[2] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox2[:], 2)
	SBoxIn[3] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox3[:], 3)
	SBoxIn[4] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox4[:], 4)
	SBoxIn[5] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox5[:], 5)
	SBoxIn[6] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox6[:], 6)
	SBoxIn[7] = aes.coefficientMultMonomial(eval, sboxMonomials, rtb_ciphers.Sbox7[:], 7)
}

func GF2FieldMul(eval *bootstrapping.Evaluator, x []*rlwe.Ciphertext) {
	y := make([]*rlwe.Ciphertext, len(x))
	for i := 0; i < 4; i++ {
		y[0+8*i] = x[1+8*i]
		y[1+8*i] = x[2+8*i]
		y[2+8*i] = x[3+8*i]
		y[3+8*i] = rtb_ciphers.XORNew(eval, x[4+8*i], x[0+8*i])
		y[4+8*i] = rtb_ciphers.XORNew(eval, x[5+8*i], x[0+8*i])
		y[5+8*i] = x[6+8*i]
		y[7+8*i] = x[0+8*i]
		y[6+8*i] = rtb_ciphers.XORNew(eval, x[7+8*i], x[0+8*i])
	}
	copy(x, y)
}

func (aes *AESCtr) MixColumn(x []*rlwe.Ciphertext) {
	x0 := make([]*rlwe.Ciphertext, 0, 32)
	x1 := make([]*rlwe.Ciphertext, 0, 32)
	x2 := make([]*rlwe.Ciphertext, 0, 32)
	x3 := make([]*rlwe.Ciphertext, 0, 32)

	for i := 0; i < aesBlockSize; i++ {
		mod := i % 32
		if mod < 8 {
			x0 = append(x0, x[i])
		} else if mod >= 8 && mod < 16 {
			x1 = append(x1, x[i])
		} else if mod >= 16 && mod < 24 {
			x2 = append(x2, x[i])
		} else {
			x3 = append(x3, x[i])
		}
	}

	y0, y1, y2, y3 := make([]*rlwe.Ciphertext, len(x0)), make([]*rlwe.Ciphertext, len(x1)), make([]*rlwe.Ciphertext, len(x2)), make([]*rlwe.Ciphertext, len(x3))
	z0, z1, z2, z3 := make([]*rlwe.Ciphertext, len(x0)), make([]*rlwe.Ciphertext, len(x1)), make([]*rlwe.Ciphertext, len(x2)), make([]*rlwe.Ciphertext, len(x3))

	parallelFor(32, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		y0[i] = rtb_ciphers.XORNew(evalCopy, x0[i], x1[i])
		y1[i] = rtb_ciphers.XORNew(evalCopy, x1[i], x2[i])
		y2[i] = rtb_ciphers.XORNew(evalCopy, x2[i], x3[i])
		y3[i] = rtb_ciphers.XORNew(evalCopy, x3[i], x0[i])
	})

	parallelFor(32, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		z0[i] = rtb_ciphers.XORNew(evalCopy, y1[i], x3[i])
		z1[i] = rtb_ciphers.XORNew(evalCopy, y2[i], x0[i])
		z2[i] = rtb_ciphers.XORNew(evalCopy, y3[i], x1[i])
		z3[i] = rtb_ciphers.XORNew(evalCopy, y0[i], x2[i])
	})

	GF2FieldMul(aes.Evaluator, y0)
	GF2FieldMul(aes.Evaluator, y1)
	GF2FieldMul(aes.Evaluator, y2)
	GF2FieldMul(aes.Evaluator, y3)

	parallelFor(32, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		z0[i] = rtb_ciphers.XORNew(evalCopy, z0[i], y0[i])
		z1[i] = rtb_ciphers.XORNew(evalCopy, z1[i], y1[i])
		z2[i] = rtb_ciphers.XORNew(evalCopy, z2[i], y2[i])
		z3[i] = rtb_ciphers.XORNew(evalCopy, z3[i], y3[i])
	})
	z0 = append(z0, z1...)
	z0 = append(z0, z2...)
	z0 = append(z0, z3...)
	copy(x, z0)
}

func (aes *AESCtr) ShiftRow(x []*rlwe.Ciphertext) {
	for i := 0; i < 8; i++ {
		x[1*8+i], x[5*8+i], x[9*8+i], x[13*8+i] = x[5*8+i], x[9*8+i], x[13*8+i], x[1*8+i]
		x[2*8+i], x[10*8+i], x[14*8+i], x[6*8+i] = x[10*8+i], x[14*8+i], x[6*8+i], x[2*8+i]
		x[3*8+i], x[15*8+i], x[11*8+i], x[7*8+i] = x[15*8+i], x[11*8+i], x[7*8+i], x[3*8+i]
	}
}

func (aes *AESCtr) AddWhiteKey(pt, key []*rlwe.Ciphertext) []*rlwe.Ciphertext {
	parallelFor(aesBlockSize, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		pt[i] = rtb_ciphers.XORNew(evalCopy, pt[i], key[i])
		evalCopy.ScaleUp(pt[i], rlwe.NewScale(2), pt[i])
	})
	return pt
}

func (aes *AESCtr) AddRoundKey(state, key []*rlwe.Ciphertext) {
	parallelFor(aesBlockSize, func(i int) {
		evalCopy := aes.Evaluator.ShallowCopy()
		rtb_ciphers.XOR(evalCopy, state[i], key[i], state[i])
	})
	return
}

func (aes *AESCtr) FreeAddRoundKey(state, key []*rlwe.Ciphertext) {
	for i := 0; i < len(state); i++ {
		rtb_ciphers.FXOR(aes.Evaluator, state[i], key[i], state[i])
	}
}

func FreeGF2FieldMul(eval *bootstrapping.Evaluator, x []*rlwe.Ciphertext) {
	y := make([]*rlwe.Ciphertext, len(x))
	for i := 0; i < 4; i++ {
		y[0+8*i] = x[1+8*i]
		y[1+8*i] = x[2+8*i]
		y[2+8*i] = x[3+8*i]
		y[3+8*i] = rtb_ciphers.FXORNew(eval, x[4+8*i], x[0+8*i])
		y[4+8*i] = rtb_ciphers.FXORNew(eval, x[5+8*i], x[0+8*i])
		y[5+8*i] = x[6+8*i]
		y[7+8*i] = x[0+8*i]
		y[6+8*i] = rtb_ciphers.FXORNew(eval, x[7+8*i], x[0+8*i])
	}
	copy(x, y)
}

func (aes *AESCtr) FreeMixColumn(x []*rlwe.Ciphertext) {
	x0 := make([]*rlwe.Ciphertext, 0, 32)
	x1 := make([]*rlwe.Ciphertext, 0, 32)
	x2 := make([]*rlwe.Ciphertext, 0, 32)
	x3 := make([]*rlwe.Ciphertext, 0, 32)

	for i := 0; i < aesBlockSize; i++ {
		mod := i % 32
		if mod < 8 {
			x0 = append(x0, x[i])
		} else if mod >= 8 && mod < 16 {
			x1 = append(x1, x[i])
		} else if mod >= 16 && mod < 24 {
			x2 = append(x2, x[i])
		} else {
			x3 = append(x3, x[i])
		}
	}

	y0, y1, y2, y3 := make([]*rlwe.Ciphertext, len(x0)), make([]*rlwe.Ciphertext, len(x1)), make([]*rlwe.Ciphertext, len(x2)), make([]*rlwe.Ciphertext, len(x3))
	z0, z1, z2, z3 := make([]*rlwe.Ciphertext, len(x0)), make([]*rlwe.Ciphertext, len(x1)), make([]*rlwe.Ciphertext, len(x2)), make([]*rlwe.Ciphertext, len(x3))

	for i := 0; i < 32; i++ {
		y0[i] = rtb_ciphers.FXORNew(aes.Evaluator, x0[i], x1[i])
		y1[i] = rtb_ciphers.FXORNew(aes.Evaluator, x1[i], x2[i])
		y2[i] = rtb_ciphers.FXORNew(aes.Evaluator, x2[i], x3[i])
		y3[i] = rtb_ciphers.FXORNew(aes.Evaluator, x3[i], x0[i])
	}

	for i := 0; i < 32; i++ {
		z0[i] = rtb_ciphers.FXORNew(aes.Evaluator, y1[i], x3[i])
		z1[i] = rtb_ciphers.FXORNew(aes.Evaluator, y2[i], x0[i])
		z2[i] = rtb_ciphers.FXORNew(aes.Evaluator, y3[i], x1[i])
		z3[i] = rtb_ciphers.FXORNew(aes.Evaluator, y0[i], x2[i])
	}

	FreeGF2FieldMul(aes.Evaluator, y0)
	FreeGF2FieldMul(aes.Evaluator, y1)
	FreeGF2FieldMul(aes.Evaluator, y2)
	FreeGF2FieldMul(aes.Evaluator, y3)

	for i := 0; i < 32; i++ {
		z0[i] = rtb_ciphers.FXORNew(aes.Evaluator, z0[i], y0[i])
		z1[i] = rtb_ciphers.FXORNew(aes.Evaluator, z1[i], y1[i])
		z2[i] = rtb_ciphers.FXORNew(aes.Evaluator, z2[i], y2[i])
		z3[i] = rtb_ciphers.FXORNew(aes.Evaluator, z3[i], y3[i])
	}

	z0 = append(z0, z1...)
	z0 = append(z0, z2...)
	z0 = append(z0, z3...)
	copy(x, z0)
}

func panicOnError(err error, context string) {
	if err != nil {
		panic(time.Now().Format("2006-01-02 15:04:05") + " " + context + ": " + err.Error())
	}
}

func parallelFor(n int, fn func(i int)) {
	_ = pkg.ParallelDo(n, runtime.GOMAXPROCS(0), nil, func(i int) error {
		fn(i)
		return nil
	})
}
