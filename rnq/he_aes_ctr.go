package rnq

import (
	"fmt"
	"math"
	"reveal-no-query/pkg/he/bootstrapping"
	"reveal-no-query/pkg/he/mod1"
	"reveal-no-query/pkg/he/rtb_ciphers"
	"reveal-no-query/pkg/ske/aes_ctr"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/dft"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

type HEAESCTRResult struct {
	Plaintext          []byte
	SymmetricKey       []byte
	IV                 []byte
	SKECiphertext      []byte
	HEDecryptedPlain   []byte
	PlaintextBitCipher []*rlwe.Ciphertext
}

type heAESCTRContext struct {
	params    ckks.Parameters
	btp       bootstrapping.Parameters
	sk        *rlwe.SecretKey
	evk       *bootstrapping.EvaluationKeys
	encoder   *ckks.Encoder
	encryptor *rlwe.Encryptor
	decryptor *rlwe.Decryptor
}

// RunHEAESCTRDemo encrypts a dummy file with the byte-native AES-CTR SKE,
// homomorphically evaluates the AES-CTR keystream on the server, applies that
// keystream to the SKE ciphertext bits, and decrypts the resulting HE
// ciphertexts back to bytes for verification.
func RunHEAESCTRDemo() (*HEAESCTRResult, error) {
	ctx, err := newHEAESCTRContext(0)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, aes_ctr.AESCTRIVSize)
	ske, err := aes_ctr.NewAESCTR(iv)
	if err != nil {
		return nil, err
	}

	key, err := ske.Gen()
	if err != nil {
		return nil, err
	}
	plaintext := dummyFile(ctx.params.MaxSlots() * aes_ctr.AESCTRIVSize)
	skeCiphertext, err := ske.Enc(key, plaintext)
	if err != nil {
		return nil, err
	}

	plainBits, err := serverHEAESCTRDecrypt(ctx, key, iv, skeCiphertext, len(plaintext))
	if err != nil {
		return nil, err
	}
	decoded, err := decodeHEBitCiphertexts(ctx.params, ctx.encoder, ctx.decryptor, plainBits, len(plaintext))
	if err != nil {
		return nil, err
	}

	return &HEAESCTRResult{
		Plaintext:          plaintext,
		SymmetricKey:       append([]byte(nil), key...),
		IV:                 append([]byte(nil), iv...),
		SKECiphertext:      append([]byte(nil), skeCiphertext...),
		HEDecryptedPlain:   decoded,
		PlaintextBitCipher: plainBits,
	}, nil
}

func serverHEAESCTRDecrypt(ctx *heAESCTRContext, symmetricKey, iv, skeCiphertext []byte, plaintextLen int) ([]*rlwe.Ciphertext, error) {
	aes, err := rtb_ciphers.NewAESCtr(symmetricKey, ctx.params, ctx.btp, ctx.evk, ctx.encoder, ctx.encryptor, ctx.decryptor, iv)
	if err != nil {
		return nil, err
	}
	aes.SetDebug(true)

	bits := plaintextLen * 8
	numBlocks := int(math.Ceil(float64(bits) / 128.0))
	paddedCiphertext := padToAESBlocks(skeCiphertext, numBlocks)
	keyStream := aes.HEDecrypt(paddedCiphertext, bits)

	plainBits := make([]*rlwe.Ciphertext, len(keyStream))
	for bit := range keyStream {
		plainBits[bit], err = applyPublicCiphertextMask(aes, keyStream[bit], paddedCiphertext, bit)
		if err != nil {
			return nil, err
		}
	}

	return plainBits, nil
}

func decodeHEBitCiphertexts(params ckks.Parameters, encoder *ckks.Encoder, decryptor *rlwe.Decryptor, bitCiphertexts []*rlwe.Ciphertext, plaintextLen int) ([]byte, error) {
	out := make([]byte, plaintextLen)
	slotsPerBlock := 16
	numBlocks := int(math.Ceil(float64(plaintextLen) / float64(slotsPerBlock)))

	values := make([]float64, params.MaxSlots())
	for bit := range bitCiphertexts {
		if err := encoder.Decode(decryptor.DecryptNew(bitCiphertexts[bit]), values); err != nil {
			return nil, fmt.Errorf("decode plaintext bit %d: %w", bit, err)
		}
		for block := 0; block < numBlocks; block++ {
			byteIndex := block*slotsPerBlock + bit/8
			if byteIndex >= plaintextLen {
				continue
			}
			if math.Abs(values[block]) > 0.5 {
				out[byteIndex] |= 1 << uint(bit%8)
			}
		}
	}

	return out, nil
}

func newHEAESCTRContext(flagMode int) (*heAESCTRContext, error) {
	params, btpParams, err := aesParam14Parameters(flagMode)
	if err != nil {
		return nil, err
	}

	kgen := rlwe.NewKeyGenerator(params)
	sk, pk := kgen.GenKeyPairNew()

	evk, _, err := btpParams.GenEvaluationKeys(sk)
	if err != nil {
		return nil, fmt.Errorf("generate bootstrapping evaluation keys: %w", err)
	}

	return &heAESCTRContext{
		params:    params,
		btp:       btpParams,
		sk:        sk,
		evk:       evk,
		encoder:   ckks.NewEncoder(params),
		encryptor: rlwe.NewEncryptor(params, pk),
		decryptor: rlwe.NewDecryptor(params, sk),
	}, nil
}

func aesParam14Parameters(flagMode int) (ckks.Parameters, bootstrapping.Parameters, error) {
	logN := 10
	if flagMode != 0 {
		logN = 15
	}

	logDefaultScale := 35
	q0 := []int{36}
	qiSlotsToCoeffs := []int{32, 32}
	qiCircuitSlots := []int{35, 35, 35}
	qiEvalMod := []int{36, 36, 36, 36, 36, 36, 36}
	qiCoeffsToSlots := []int{34, 34, 34, 34}

	logQ := append(q0, qiSlotsToCoeffs...)
	logQ = append(logQ, qiCircuitSlots...)
	logQ = append(logQ, qiEvalMod...)
	logQ = append(logQ, qiCoeffsToSlots...)

	params, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN:            logN,
		LogQ:            logQ,
		LogP:            []int{36, 36, 36, 36, 36},
		LogDefaultScale: logDefaultScale,
		Xs:              ring.Ternary{H: 256},
	})
	if err != nil {
		return ckks.Parameters{}, bootstrapping.Parameters{}, err
	}

	coeffsToSlotsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicEncode,
		Format:       dft.RepackImagAsReal,
		LogSlots:     params.LogMaxSlots(),
		LevelQ:       params.MaxLevelQ(),
		LevelP:       params.MaxLevelP(),
		LogBSGSRatio: 1,
		Levels:       []int{1, 1, 1, 1},
	}
	mod1ParametersLiteral := mod1.ParametersLiteral{
		LevelQ:          params.MaxLevel() - coeffsToSlotsParameters.Depth(true),
		LogScale:        36,
		Mod1Type:        mod1.CosDiscrete,
		Mod1Degree:      120,
		DoubleAngle:     0,
		K:               12,
		LogMessageRatio: 1,
		Mod1InvDegree:   0,
	}
	slotsToCoeffsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicDecode,
		LogSlots:     params.LogMaxSlots(),
		LogBSGSRatio: 2,
		LevelP:       params.MaxLevelP(),
		Levels:       []int{1, 1},
	}
	slotsToCoeffsParameters.LevelQ = len(slotsToCoeffsParameters.Levels)

	return params, bootstrapping.Parameters{
		ResidualParameters:      params,
		BootstrappingParameters: params,
		SlotsToCoeffsParameters: slotsToCoeffsParameters,
		Mod1ParametersLiteral:   mod1ParametersLiteral,
		CoeffsToSlotsParameters: coeffsToSlotsParameters,
		EphemeralSecretWeight:   32,
		CircuitOrder:            bootstrapping.DecodeThenModUp,
	}, nil
}

func dummyFile(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((17*i + 41) % 251)
	}
	return out
}

func byteAtBit(data []byte, bit int) byte {
	if bit/8 >= len(data) {
		return 0
	}
	return (data[bit/8] >> uint(bit%8)) & 1
}

func applyPublicCiphertextMask(aes *rtb_ciphers.AESCtr, keyStreamBit *rlwe.Ciphertext, ciphertext []byte, bit int) (*rlwe.Ciphertext, error) {
	multipliers := make([]float64, keyStreamBit.Slots())
	addends := make([]float64, keyStreamBit.Slots())
	for slot := range multipliers {
		cipherBit := byteAtBit(ciphertext, slot*16*8+bit)
		if cipherBit == 0 {
			multipliers[slot] = 1
			continue
		}
		multipliers[slot] = -1
		addends[slot] = 1
	}

	out, err := aes.Evaluator.MulNew(keyStreamBit, multipliers)
	if err != nil {
		return nil, fmt.Errorf("apply public ciphertext mask bit %d: %w", bit, err)
	}
	if err := aes.Evaluator.Rescale(out, out); err != nil {
		return nil, fmt.Errorf("rescale public ciphertext mask bit %d: %w", bit, err)
	}
	aes.Evaluator.Add(out, addends, out)
	return out, nil
}

func padToAESBlocks(data []byte, blocks int) []byte {
	out := make([]byte, blocks*16)
	copy(out, data)
	return out
}
