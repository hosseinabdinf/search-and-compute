package pasta2

import (
	"github.com/hosseinabdinf/sac/pkg"
	pasta3 "github.com/hosseinabdinf/sac/pkg/ske/pasta2"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPasta2EvalKeystreamSmoke(t *testing.T) {
	hePasta, err := NewPasta2(Config{Preset: Pasta2_4_1614, BGVLogN: 14, SymmetricParams: pasta3.Pasta4Param1614})
	require.NoError(t, err)

	key := make([]uint64, pasta3.Pasta4Param1614.KeySize)
	for i := range key {
		key[i] = uint64((i*17 + 3) % int(pasta3.Pasta4Param1614.Modulus))
	}
	require.NoError(t, hePasta.EncryptSymmetricKey(key))

	// In Pasta2, the nonce input to EvalKeystream has length 2*ske.NonceSize = 16 bytes.
	nonces := [][]byte{
		pasta3.NonceCounterSeed([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0),
	}
	ciphertexts, err := hePasta.EvalKeystream(nonces)
	require.NoError(t, err)

	got, err := hePasta.DecryptKeystream(ciphertexts, len(nonces))
	require.NoError(t, err)
	require.Len(t, ciphertexts, pasta3.Pasta4Param1614.BlockSize)
	require.Len(t, got, len(nonces))
	require.Len(t, got[0], pasta3.Pasta4Param1614.BlockSize)
}

func TestPasta2EvalKeystreamParallelSmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping parallel pasta2 smoke test in short mode")
	}
	hePasta, err := NewPasta2WithConfig(
		Config{Preset: Pasta2_4_1614, BGVLogN: 14, SymmetricParams: pasta3.Pasta4Param1614},
		pkg.ParallelConfig{MaxWorkers: 4},
	)
	require.NoError(t, err)

	key := make([]uint64, pasta3.Pasta4Param1614.KeySize)
	for i := range key {
		key[i] = uint64((i*17 + 3) % int(pasta3.Pasta4Param1614.Modulus))
	}
	require.NoError(t, hePasta.EncryptSymmetricKey(key))

	nonces := [][]byte{
		pasta3.NonceCounterSeed([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0),
	}
	ciphertexts, err := hePasta.EvalKeystream(nonces)
	require.NoError(t, err)

	got, err := hePasta.DecryptKeystream(ciphertexts, len(nonces))
	require.NoError(t, err)
	require.Len(t, ciphertexts, pasta3.Pasta4Param1614.BlockSize)
	require.Len(t, got, len(nonces))
	require.Len(t, got[0], pasta3.Pasta4Param1614.BlockSize)
}

func TestPasta2HalfBootSpecBuildsParameters(t *testing.T) {
	spec := DefaultPasta2Config(Pasta2_4_1614, pasta3.Pasta4Param1614).halfBootSpec()
	_, err := spec.ResidualParameters()
	require.NoError(t, err)
	require.Equal(t, spec.LogSlots, *spec.BootstrappingLiteral().LogSlots)
}
