package rubato

import (
	"github.com/hosseinabdinf/sac/pkg"
	"github.com/hosseinabdinf/sac/pkg/hhe/rtf_ciphers"
	rubato2 "github.com/hosseinabdinf/sac/pkg/ske/rubato"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRubatoEvalKeystreamSmoke(t *testing.T) {
	heRubato, err := NewRubato(Config{Preset: Rubato80S, BGVLogN: 14, SymmetricParams: rubato2.Parameter{LogN: 14, BlockSize: 16, Modulus: rubato2.Rubato5Param2616.Modulus, Rounds: 2, Sigma: 0}})
	require.NoError(t, err)

	key := []uint64{1, 3, 5, 7, 9, 11, 13, 15, 2, 4, 6, 8, 10, 12, 14, 16}
	require.NoError(t, heRubato.EncryptSymmetricKey(key))

	nonces := rtf_ciphers.DeterministicNonces(6, 8)
	counter := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	ciphertexts, err := heRubato.EvalKeystream(nonces, counter)
	require.NoError(t, err)

	got, err := heRubato.DecryptKeystream(ciphertexts, len(nonces))
	require.NoError(t, err)

	plain := rubato2.NewRubato(key, rubato2.Parameter{LogN: 14, BlockSize: 16, Modulus: rubato2.Rubato5Param2616.Modulus, Rounds: 2, Sigma: 0})
	for lane, nonce := range nonces {
		require.Equal(t, []uint64(plain.KeyStream(nonce, counter)), got[lane])
	}
}

func TestRubatoEvalKeystreamParallelSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping parallel rubato smoke test in short mode")
	}
	heRubato, err := NewRubatoWithConfig(
		Config{Preset: Rubato80S, BGVLogN: 14, SymmetricParams: rubato2.Parameter{LogN: 14, BlockSize: 16, Modulus: rubato2.Rubato5Param2616.Modulus, Rounds: 2, Sigma: 0}},
		pkg.ParallelConfig{MaxWorkers: 4},
	)
	require.NoError(t, err)

	key := []uint64{1, 3, 5, 7, 9, 11, 13, 15, 2, 4, 6, 8, 10, 12, 14, 16}
	require.NoError(t, heRubato.EncryptSymmetricKey(key))

	nonces := rtf_ciphers.DeterministicNonces(6, 8)
	counter := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	ciphertexts, err := heRubato.EvalKeystream(nonces, counter)
	require.NoError(t, err)

	got, err := heRubato.DecryptKeystream(ciphertexts, len(nonces))
	require.NoError(t, err)

	plain := rubato2.NewRubato(key, rubato2.Parameter{LogN: 14, BlockSize: 16, Modulus: rubato2.Rubato5Param2616.Modulus, Rounds: 2, Sigma: 0})
	for lane, nonce := range nonces {
		require.Equal(t, []uint64(plain.KeyStream(nonce, counter)), got[lane])
	}
}

func TestRubatoHalfBootSpecBuildsParameters(t *testing.T) {
	spec := DefaultRubatoConfig(Rubato128S, rubato2.Rubato5Param2616).halfBootSpec()
	_, err := spec.ResidualParameters()
	require.NoError(t, err)
	require.Equal(t, spec.LogSlots, *spec.BootstrappingLiteral().LogSlots)
}
