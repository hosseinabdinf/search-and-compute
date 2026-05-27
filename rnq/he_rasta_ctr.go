package rnq

import (
	"fmt"
	"math"
	"reveal-no-query/pkg/he/bootstrapping"
	"reveal-no-query/pkg/he/mod1"
	"reveal-no-query/pkg/he/rtb_ciphers"
	"reveal-no-query/pkg/ske/rasta"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/dft"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

const (
	rastaCTRBlockBits  = 351
	rastaCTRBlockBytes = (rastaCTRBlockBits + 7) / 8
)

type HERastaCTRResult struct {
	Plaintext          []byte
	SymmetricKey       []byte
	IV                 []byte
	SKECiphertext      []byte
	HEDecryptedPlain   []byte
	PlaintextBitCipher []*rlwe.Ciphertext
}

type heRastaCTRContext struct {
	params    ckks.Parameters
	btp       bootstrapping.Parameters
	sk        *rlwe.SecretKey
	evk       *bootstrapping.EvaluationKeys
	encoder   *ckks.Encoder
	encryptor *rlwe.Encryptor
	decryptor *rlwe.Decryptor
}

func RunHERastaCTRDemo() (*HERastaCTRResult, error) {
	ctx, err := newHERastaCTRContext()
	if err != nil {
		return nil, err
	}

	iv := make([]byte, rasta.RastaIVSize)
	ske, err := rasta.NewRasta(rasta.Rasta6Param351, iv)
	if err != nil {
		return nil, err
	}

	key, err := ske.Gen()
	if err != nil {
		return nil, err
	}
	plaintext := dummyFile(ctx.params.MaxSlots() * rastaCTRBlockBytes)
	skeCiphertext, err := ske.Enc(key, plaintext)
	if err != nil {
		return nil, err
	}

	plainBits, err := serverHERastaCTRDecrypt(ctx, key, iv, skeCiphertext, len(plaintext))
	if err != nil {
		return nil, err
	}
	decoded, err := decodeHEBitCiphertextsWithBlockBytes(ctx.params, ctx.encoder, ctx.decryptor, plainBits, len(plaintext), rastaCTRBlockBytes)
	if err != nil {
		return nil, err
	}
	restoreRastaUnusedBits(decoded, skeCiphertext, len(plaintext))

	return &HERastaCTRResult{
		Plaintext:          plaintext,
		SymmetricKey:       append([]byte(nil), key...),
		IV:                 append([]byte(nil), iv...),
		SKECiphertext:      append([]byte(nil), skeCiphertext...),
		HEDecryptedPlain:   decoded,
		PlaintextBitCipher: plainBits,
	}, nil
}

func serverHERastaCTRDecrypt(ctx *heRastaCTRContext, symmetricKey, iv, skeCiphertext []byte, plaintextLen int) ([]*rlwe.Ciphertext, error) {
	rastaCTR, err := rtb_ciphers.NewRastaCTR(symmetricKey, ctx.params, ctx.btp, ctx.evk, ctx.encoder, ctx.encryptor, ctx.decryptor, iv)
	if err != nil {
		return nil, err
	}
	rastaCTR.SetDebug(true)

	bits := plaintextLen * 8
	numBlocks := int(math.Ceil(float64(plaintextLen) / float64(rastaCTRBlockBytes)))
	paddedCiphertext := padToBitBlocks(skeCiphertext, numBlocks, rastaCTRBlockBits)
	keyStream := rastaCTR.HEDecrypt(paddedCiphertext, bits)

	plainBits := make([]*rlwe.Ciphertext, len(keyStream))
	for bit := range keyStream {
		plainBits[bit], err = applyPublicCiphertextMaskRTB(rastaCTR.Evaluator, keyStream[bit], paddedCiphertext, bit, rastaCTRBlockBytes*8)
		if err != nil {
			return nil, err
		}
	}

	return plainBits, nil
}

func restoreRastaUnusedBits(plaintext, ciphertext []byte, plaintextLen int) {
	for blockStart := rastaCTRBlockBytes - 1; blockStart < plaintextLen; blockStart += rastaCTRBlockBytes {
		if ciphertext[blockStart]&0x80 != 0 {
			plaintext[blockStart] |= 0x80
		} else {
			plaintext[blockStart] &^= 0x80
		}
	}
}

func newHERastaCTRContext() (*heRastaCTRContext, error) {
	params, btpParams, err := rastaParam14Parameters()
	if err != nil {
		return nil, err
	}

	kgen := rlwe.NewKeyGenerator(params)
	sk, pk := kgen.GenKeyPairNew()

	evk, _, err := btpParams.GenEvaluationKeys(sk)
	if err != nil {
		return nil, fmt.Errorf("generate bootstrapping evaluation keys: %w", err)
	}

	return &heRastaCTRContext{
		params:    params,
		btp:       btpParams,
		sk:        sk,
		evk:       evk,
		encoder:   ckks.NewEncoder(params),
		encryptor: rlwe.NewEncryptor(params, pk),
		decryptor: rlwe.NewDecryptor(params, sk),
	}, nil
}

func rastaParam14Parameters() (ckks.Parameters, bootstrapping.Parameters, error) {
	logN := 15
	logDefaultScale := 41

	q0 := []int{42}
	qiSlotsToCoeffs := []int{41, 41}
	qiCircuitSlots := []int{41, 41}
	qiEvalMod := []int{42, 42, 42, 42, 42, 42, 42}
	qiCoeffsToSlots := []int{40, 40, 40}

	logQ := append(q0, qiSlotsToCoeffs...)
	logQ = append(logQ, qiCircuitSlots...)
	logQ = append(logQ, qiEvalMod...)
	logQ = append(logQ, qiCoeffsToSlots...)

	params, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN:            logN,
		LogQ:            logQ,
		LogP:            []int{42, 42, 42, 42, 42},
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
		Levels:       []int{1, 1, 1},
	}
	mod1ParametersLiteral := mod1.ParametersLiteral{
		LevelQ:          params.MaxLevel() - coeffsToSlotsParameters.Depth(true),
		LogScale:        42,
		Mod1Type:        mod1.CosDiscrete,
		Mod1Degree:      124,
		DoubleAngle:     0,
		K:               12,
		LogMessageRatio: 1,
		Mod1InvDegree:   0,
	}
	slotsToCoeffsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicDecode,
		LogSlots:     params.LogMaxSlots(),
		LogBSGSRatio: 1,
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
