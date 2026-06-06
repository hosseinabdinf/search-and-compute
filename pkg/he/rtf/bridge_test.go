package rtf

import (
	"reveal-no-query/pkg/he/hera"
	symhera "reveal-no-query/pkg/ske/hera"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBridgeRequiresAlignedRuntime(t *testing.T) {
	heHera, err := hera.NewHera(hera.Config{Preset: hera.Hera128AF, BGVLogN: 14, SymmetricParams: symhera.Hera4Params2516})
	require.NoError(t, err)

	_, err = heHera.NewBridge()
	require.Error(t, err)
}

func TestBridgeBuildsHalfBootInput(t *testing.T) {
	heHera, err := hera.NewHera(hera.Config{Preset: hera.Hera128AF, UseResidualBGV: true, SymmetricParams: symhera.Hera4Params2516})
	require.NoError(t, err)

	bridge, err := heHera.NewBridge()
	require.NoError(t, err)

	coeffCipher, err := bridge.EncryptCoefficientCiphertext(make([]uint64, bridge.residual.N()))
	require.NoError(t, err)

	values := PackCoefficientsBitReversed([]float64{0.25, -0.5, 0.75, 0.0}, 2)
	ct, err := bridge.BuildHalfBootInput(values, coeffCipher)
	require.NoError(t, err)
	require.Equal(t, 0, ct.Level())
	require.True(t, ct.IsNTT)
	require.Equal(t, bridge.InputScale(), ct.Scale.Float64())
	_, err = heHera.NewHalfBootstrapper()
	require.NoError(t, err)
}
