package pasta2

import (
	"fmt"
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/hhe/rtf_ciphers"
	"github.com/hosseinabdinf/sac/pkg/ske"
	sympasta2 "github.com/hosseinabdinf/sac/pkg/ske/pasta2"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

type Pasta2 struct {
	config      Config
	parallelCfg pkg.ParallelConfig
	rt          *rtf_ciphers.BGVRuntime
	fv          *rtf_ciphers.FVPasta2Evaluator
	key         []*rlwe.Ciphertext
	clearKey    []uint64
}

func NewPasta2(cfg Config) (*Pasta2, error) {
	var (
		rt  *rtf_ciphers.BGVRuntime
		err error
	)
	if cfg.UseResidualBGV {
		rt, err = rtf_ciphers.NewAlignedBGVRuntime(cfg.halfBootSpec())
	} else {
		rt, err = rtf_ciphers.NewDefaultBGVRuntime(cfg.BGVLogN, cfg.SymmetricParams.Modulus)
	}
	if err != nil {
		return nil, err
	}

	fv, err := rtf_ciphers.NewFVPasta2Evaluator(rt, cfg.SymmetricParams)
	if err != nil {
		return nil, err
	}

	return &Pasta2{config: cfg, parallelCfg: pkg.SerialConfig(), rt: rt, fv: fv}, nil
}

// NewPasta2WithConfig creates a Pasta2 instance using the given parallel config
// for the underlying FV evaluator.
func NewPasta2WithConfig(cfg Config, parallelCfg pkg.ParallelConfig) (*Pasta2, error) {
	var (
		rt  *rtf_ciphers.BGVRuntime
		err error
	)
	if cfg.UseResidualBGV {
		rt, err = rtf_ciphers.NewAlignedBGVRuntime(cfg.halfBootSpec())
	} else {
		rt, err = rtf_ciphers.NewDefaultBGVRuntime(cfg.BGVLogN, cfg.SymmetricParams.Modulus)
	}
	if err != nil {
		return nil, err
	}

	fv, err := rtf_ciphers.NewFVPasta2EvaluatorWithConfig(rt, cfg.SymmetricParams, parallelCfg)
	if err != nil {
		return nil, err
	}

	return &Pasta2{config: cfg, parallelCfg: parallelCfg, rt: rt, fv: fv}, nil
}

func (p *Pasta2) EncryptSymmetricKey(key []uint64) error {
	encryptedKey, err := p.fv.EncryptKey(key)
	if err != nil {
		return err
	}
	p.key = encryptedKey
	p.clearKey = append([]uint64(nil), key...)
	return nil
}

func (p *Pasta2) EvalKeystream(nonces [][]byte) ([]*rlwe.Ciphertext, error) {
	if p.key == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	return p.fv.Crypt(nonces, p.key)
}

func (p *Pasta2) DecryptKeystream(ciphertexts []*rlwe.Ciphertext, lanes int) ([][]uint64, error) {
	return p.rt.DecryptOutputs(ciphertexts, lanes)
}

func (p *Pasta2) DecryptTransciphered(ciphertexts []*rlwe.Ciphertext, plainSize int) ([]uint64, error) {
	blockWidth := p.config.SymmetricParams.BlockSize
	numBlocks := ske.CeilDiv(plainSize, blockWidth)
	outputs, err := p.rt.DecryptOutputs(ciphertexts, numBlocks)
	if err != nil {
		return nil, err
	}
	return rtf_ciphers.FlattenDecryptedBlocks(outputs, blockWidth, plainSize), nil
}

func (p *Pasta2) Decrypt(ciphertexts []*rlwe.Ciphertext, plainSize int) ([]uint64, error) {
	return p.DecryptTransciphered(ciphertexts, plainSize)
}

func (p *Pasta2) KeyEncrypted() []*rlwe.Ciphertext {
	return p.key
}

func (p *Pasta2) Runtime() *rtf_ciphers.BGVRuntime {
	return p.rt
}

func (p *Pasta2) HalfBootSpec() rtf_ciphers.LegacyHalfBootParameters {
	return p.config.halfBootSpec()
}

func (p *Pasta2) ModDownPlan() rtf_ciphers.ModDownPlan {
	return p.config.modDownPlan()
}

func (p *Pasta2) NewHalfBootstrapper() (*rtf_ciphers.HalfBootstrapper, error) {
	spec := p.HalfBootSpec()
	if p.config.UseResidualBGV {
		return rtf_ciphers.NewHalfBootstrapperWithKeys(spec, p.rt.SecretKey(), p.rt.PublicKey())
	}
	return rtf_ciphers.NewHalfBootstrapper(spec)
}

func (p *Pasta2) NewBridge() (*rtf_ciphers.RtFBridge, error) {
	return rtf_ciphers.NewRtFBridge(p.rt, p.HalfBootSpec())
}

func (p *Pasta2) NewSlotToCoeffTransformer() (*rtf_ciphers.SlotToCoeffTransformer, error) {
	return rtf_ciphers.NewSlotToCoeffTransformer(p.rt, p.rt.LogMaxSlots(), p.ModDownPlan().StCModDown)
}

// EvalKeystreamCoeffs evaluates the Pasta2 keystream and then applies the
// slot-to-coefficient transformation to each output ciphertext.
func (p *Pasta2) EvalKeystreamCoeffs(nonces [][]byte) ([]*rlwe.Ciphertext, error) {
	cts, err := p.EvalKeystream(nonces)
	if err != nil {
		return nil, err
	}
	transformer, err := p.NewSlotToCoeffTransformer()
	if err != nil {
		return nil, err
	}
	return transformer.TransformAll(cts)
}

// Transcipher runs the full RtF transciphering pipeline.
func (p *Pasta2) Transcipher(values []float64, nonces [][]byte) (*rtf_ciphers.TranscipherResult, error) {
	if !p.config.UseResidualBGV {
		return nil, fmt.Errorf("Transcipher requires UseResidualBGV=true")
	}
	if p.clearKey == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	if len(values) == 0 || len(values)%2 != 0 {
		return nil, fmt.Errorf("values length must be a non-zero even number")
	}
	if len(values) != len(nonces) {
		return nil, fmt.Errorf("values length %d must match nonce count %d", len(values), len(nonces))
	}

	type keystreamResult struct {
		cts []*rlwe.Ciphertext
		err error
	}

	keystreamCh := make(chan keystreamResult, 1)
	keystreamCoeffCh := make(chan keystreamResult, 1)
	plainCh := make(chan []uint64, 1)

	go func() {
		cts, err := p.EvalKeystream(nonces)
		keystreamCh <- keystreamResult{cts, err}
	}()

	go func() {
		cts, err := p.EvalKeystreamCoeffs(nonces)
		keystreamCoeffCh <- keystreamResult{cts, err}
	}()

	go func() {
		plainCh <- p.plainKeystreamComponent(nonces)
	}()

	// Collect concurrent results.
	ksRes := <-keystreamCh
	ksCoeffRes := <-keystreamCoeffCh
	plainVals := <-plainCh

	if ksRes.err != nil {
		return nil, fmt.Errorf("eval keystream: %w", ksRes.err)
	}
	if ksCoeffRes.err != nil {
		return nil, fmt.Errorf("eval keystream coeffs: %w", ksCoeffRes.err)
	}

	keystream := ksRes.cts
	keystreamCoeffs := ksCoeffRes.cts
	packedKeystream := rtf_ciphers.PackKeystreamComponent(plainVals, p.HalfBootSpec().LogN)

	bridge, err := p.NewBridge()
	if err != nil {
		return nil, err
	}
	halfBootstrapper, err := p.NewHalfBootstrapper()
	if err != nil {
		return nil, err
	}

	packedValues := rtf_ciphers.PackDataToCoefficients(values, p.HalfBootSpec().LogN, len(values))
	clientPlaintext, err := bridge.BuildClientPlaintext(packedValues, packedKeystream)
	if err != nil {
		return nil, err
	}

	halfBootInput, err := bridge.BuildHalfBootInputFromPlaintext(clientPlaintext, keystreamCoeffs[0])
	if err != nil {
		return nil, err
	}
	halfBootReal, halfBootImag, err := halfBootstrapper.HalfBoot(halfBootInput)
	if err != nil {
		return nil, err
	}

	return &rtf_ciphers.TranscipherResult{
		Runtime:          p.rt,
		Keystream:        keystream,
		KeystreamCoeffs:  keystreamCoeffs,
		ClientPlaintext:  clientPlaintext,
		HalfBootInput:    halfBootInput,
		HalfBootstrapper: halfBootstrapper,
		HalfBootReal:     halfBootReal,
		HalfBootImag:     halfBootImag,
	}, nil
}

// plainKeystreamComponent evaluates the plain Pasta2 cipher for each nonce and
// returns the first keystream word per lane.
func (p *Pasta2) plainKeystreamComponent(nonces [][]byte) []uint64 {
	out := make([]uint64, len(nonces))
	_ = pkg.ParallelDo(len(nonces), p.parallelCfg.MaxWorkers, p.parallelCfg.Guard, func(i int) error {
		sym := sympasta2.NewPasta2(p.clearKey, p.config.SymmetricParams)
		out[i] = sym.KeyStream(nonces[i][:ske.NonceSize], nonces[i][ske.NonceSize:])[0]
		return nil
	})
	return out
}

func (p *Pasta2) TranscipherSymCiphertext(ciphertext []uint64, nonce []byte) ([]*rlwe.Ciphertext, error) {
	if p.key == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	blockWidth := p.config.SymmetricParams.BlockSize
	numBlocks := ske.CeilDiv(len(ciphertext), blockWidth)

	// In Pasta2, nonces are nonce/counter seeds of length 2*ske.NonceSize (16 bytes).
	// We expand nonce to multiple blocks, each block having counter = block index.
	nonceCounterSeeds := make([][]byte, numBlocks)
	for b := 0; b < numBlocks; b++ {
		nonceCounterSeeds[b] = sympasta2.NonceCounterSeed(nonce, uint64(b))
	}

	packed := rtf_ciphers.PackCiphertextBlocks(ciphertext, blockWidth, p.rt.Slots())
	keystream, err := p.fv.Crypt(nonceCounterSeeds, p.key)
	if err != nil {
		return nil, err
	}
	return rtf_ciphers.SubtractPackedPlain(p.rt, keystream, packed)
}
