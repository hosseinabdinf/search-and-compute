package rubato

import (
	"fmt"
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/hhe/rtf_ciphers"
	"github.com/hosseinabdinf/sac/pkg/ske"
	symrubato "github.com/hosseinabdinf/sac/pkg/ske/rubato"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

type Rubato struct {
	config   Config
	rt       *rtf_ciphers.BGVRuntime
	fv       *rtf_ciphers.FVRubatoEvaluator
	key      []*rlwe.Ciphertext
	clearKey []uint64
}

func NewRubato(cfg Config) (*Rubato, error) {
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

	fv, err := rtf_ciphers.NewFVRubatoEvaluator(rt, cfg.SymmetricParams)
	if err != nil {
		return nil, err
	}

	return &Rubato{config: cfg, rt: rt, fv: fv}, nil
}

// NewRubatoWithConfig creates a Rubato instance using the given parallel config
// for the underlying FV evaluator.
func NewRubatoWithConfig(cfg Config, parallelCfg pkg.ParallelConfig) (*Rubato, error) {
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

	fv, err := rtf_ciphers.NewFVRubatoEvaluatorWithConfig(rt, cfg.SymmetricParams, parallelCfg)
	if err != nil {
		return nil, err
	}

	return &Rubato{config: cfg, rt: rt, fv: fv}, nil
}

func (r *Rubato) EncryptSymmetricKey(key []uint64) error {
	encryptedKey, err := r.fv.EncryptKey(key)
	if err != nil {
		return err
	}
	r.key = encryptedKey
	r.clearKey = append([]uint64(nil), key...)
	return nil
}

func (r *Rubato) EvalKeystream(nonces [][]byte, counter []byte) ([]*rlwe.Ciphertext, error) {
	if r.key == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	return r.fv.Crypt(nonces, counter, r.key)
}

func (r *Rubato) DecryptKeystream(ciphertexts []*rlwe.Ciphertext, lanes int) ([][]uint64, error) {
	return r.rt.DecryptOutputs(ciphertexts, lanes)
}

func (r *Rubato) DecryptTransciphered(ciphertexts []*rlwe.Ciphertext, plainSize int) ([]uint64, error) {
	blockWidth := r.config.SymmetricParams.BlockSize - 4
	numBlocks := ske.CeilDiv(plainSize, blockWidth)
	outputs, err := r.rt.DecryptOutputs(ciphertexts, numBlocks)
	if err != nil {
		return nil, err
	}
	return rtf_ciphers.FlattenDecryptedBlocks(outputs, blockWidth, plainSize), nil
}

func (r *Rubato) Decrypt(ciphertexts []*rlwe.Ciphertext, plainSize int) ([]uint64, error) {
	return r.DecryptTransciphered(ciphertexts, plainSize)
}

func (r *Rubato) KeyEncrypted() []*rlwe.Ciphertext {
	return r.key
}

func (r *Rubato) Runtime() *rtf_ciphers.BGVRuntime {
	return r.rt
}

func (r *Rubato) HalfBootSpec() rtf_ciphers.LegacyHalfBootParameters {
	return r.config.halfBootSpec()
}

func (r *Rubato) ModDownPlan() rtf_ciphers.ModDownPlan {
	return r.config.modDownPlan()
}

func (r *Rubato) NewHalfBootstrapper() (*rtf_ciphers.HalfBootstrapper, error) {
	spec := r.HalfBootSpec()
	if r.config.UseResidualBGV {
		return rtf_ciphers.NewHalfBootstrapperWithKeys(spec, r.rt.SecretKey(), r.rt.PublicKey())
	}
	return rtf_ciphers.NewHalfBootstrapper(spec)
}

func (r *Rubato) NewBridge() (*rtf_ciphers.RtFBridge, error) {
	return rtf_ciphers.NewRtFBridge(r.rt, r.HalfBootSpec())
}

func (r *Rubato) NewSlotToCoeffTransformer() (*rtf_ciphers.SlotToCoeffTransformer, error) {
	return rtf_ciphers.NewSlotToCoeffTransformer(r.rt, r.rt.LogMaxSlots(), r.ModDownPlan().StCModDown)
}

func (r *Rubato) EvalKeystreamCoeffs(nonces [][]byte, counter []byte) ([]*rlwe.Ciphertext, error) {
	cts, err := r.EvalKeystream(nonces, counter)
	if err != nil {
		return nil, err
	}
	transformer, err := r.NewSlotToCoeffTransformer()
	if err != nil {
		return nil, err
	}
	return transformer.TransformAll(cts)
}

func (r *Rubato) Transcipher(values []float64, nonces [][]byte, counter []byte) (*rtf_ciphers.TranscipherResult, error) {
	if !r.config.UseResidualBGV {
		return nil, fmt.Errorf("Transcipher requires UseResidualBGV=true")
	}
	if r.clearKey == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	if len(values) == 0 || len(values)%2 != 0 {
		return nil, fmt.Errorf("values length must be a non-zero even number")
	}
	if len(values) != len(nonces) {
		return nil, fmt.Errorf("values length %d must match nonce count %d", len(values), len(nonces))
	}

	keystream, err := r.EvalKeystream(nonces, counter)
	if err != nil {
		return nil, err
	}
	keystreamCoeffs, err := r.EvalKeystreamCoeffs(nonces, counter)
	if err != nil {
		return nil, err
	}

	bridge, err := r.NewBridge()
	if err != nil {
		return nil, err
	}
	halfBootstrapper, err := r.NewHalfBootstrapper()
	if err != nil {
		return nil, err
	}

	packedValues := rtf_ciphers.PackDataToCoefficients(values, r.HalfBootSpec().LogN, len(values))
	packedKeystream := rtf_ciphers.PackKeystreamComponent(r.plainKeystreamComponent(nonces, counter), r.HalfBootSpec().LogN)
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
		Runtime:          r.rt,
		Keystream:        keystream,
		KeystreamCoeffs:  keystreamCoeffs,
		ClientPlaintext:  clientPlaintext,
		HalfBootInput:    halfBootInput,
		HalfBootstrapper: halfBootstrapper,
		HalfBootReal:     halfBootReal,
		HalfBootImag:     halfBootImag,
	}, nil
}

func (r *Rubato) plainKeystreamComponent(nonces [][]byte, counter []byte) []uint64 {
	sym := symrubato.NewRubato(r.clearKey, r.config.SymmetricParams)
	out := make([]uint64, len(nonces))
	for i, nonce := range nonces {
		out[i] = sym.KeyStream(nonce, counter)[0]
	}
	return out
}

func (r *Rubato) TranscipherSymCiphertext(ciphertext []uint64, nonce []byte) ([]*rlwe.Ciphertext, error) {
	if r.key == nil {
		return nil, fmt.Errorf("symmetric key is not encrypted")
	}
	blockWidth := r.config.SymmetricParams.BlockSize - 4
	numBlocks := ske.CeilDiv(len(ciphertext), blockWidth)
	nonces := rtf_ciphers.ExpandNonceBlocks(nonce, numBlocks)
	counters := rtf_ciphers.ExpandRubatoCounters(numBlocks)
	packed := rtf_ciphers.PackCiphertextBlocks(ciphertext, blockWidth, r.rt.Slots())
	keystream, err := r.fv.CryptWithCounters(nonces, counters, r.key)
	if err != nil {
		return nil, err
	}
	return rtf_ciphers.SubtractPackedPlain(r.rt, keystream, packed)
}
