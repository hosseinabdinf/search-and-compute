package rtf_ciphers_test

import (
	"github.com/hosseinabdinf/sac/pkg/hhe/rtf_ciphers"
	"github.com/hosseinabdinf/sac/pkg/ske"
	pasta3 "github.com/hosseinabdinf/sac/pkg/ske/pasta2"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

func testFVPasta2Params() pasta3.Parameter {
	return pasta3.Parameter{Rounds: 2, KeySize: 4, BlockSize: 2, Modulus: 65537}
}

func pasta2TestKey(params pasta3.Parameter) ske.Key {
	key := make(ske.Key, params.GetKeySize())
	for i := range key {
		key[i] = uint64((i*13 + 7) % int(params.GetModulus()))
	}
	return key
}

func newTestFVPasta2(t *testing.T, params pasta3.Parameter) (*rtf_ciphers.BGVRuntime, *rtf_ciphers.FVPasta2Evaluator) {
	t.Helper()

	runtime, err := rtf_ciphers.NewDefaultBGVRuntime(15, params.GetModulus())
	require.NoError(t, err)

	evaluator, err := rtf_ciphers.NewFVPasta2Evaluator(runtime, params)
	require.NoError(t, err)

	return runtime, evaluator
}

// -----------------------------------------------------------------------------
// constructor tests
// -----------------------------------------------------------------------------

func TestNewFVPasta2Evaluator_InvalidBlockSize(t *testing.T) {
	rt, err := rtf_ciphers.NewDefaultBGVRuntime(12, 65537)
	require.NoError(t, err)

	// BlockSize 0 → error
	_, err = rtf_ciphers.NewFVPasta2Evaluator(rt, pasta3.Parameter{KeySize: 0, BlockSize: 0, Rounds: 3, Modulus: 65537})
	require.Error(t, err)

	// KeySize != 2*BlockSize → error
	_, err = rtf_ciphers.NewFVPasta2Evaluator(rt, pasta3.Parameter{KeySize: 10, BlockSize: 3, Rounds: 3, Modulus: 65537})
	require.Error(t, err)
}

func TestNewFVPasta2Evaluator_ValidParams(t *testing.T) {
	for _, params := range []pasta3.Parameter{
		pasta3.Pasta3Param1614,
		pasta3.Pasta4Param1614,
	} {
		runtime, err := rtf_ciphers.NewDefaultBGVRuntime(15, params.GetModulus())
		require.NoError(t, err)
		ev, err := rtf_ciphers.NewFVPasta2Evaluator(runtime, params)
		require.NoError(t, err)
		require.NotNil(t, ev)
	}
}

// -----------------------------------------------------------------------------
// EncryptKey tests
// -----------------------------------------------------------------------------

func TestFVPasta2Evaluator_EncryptKey_WrongLength(t *testing.T) {
	params := pasta3.Pasta4Param1614
	runtime, err := rtf_ciphers.NewDefaultBGVRuntime(15, params.GetModulus())
	require.NoError(t, err)
	ev, err := rtf_ciphers.NewFVPasta2Evaluator(runtime, params)
	require.NoError(t, err)

	_, err = ev.EncryptKey(make([]uint64, params.GetKeySize()-1))
	require.Error(t, err)

	_, err = ev.EncryptKey(make([]uint64, params.GetKeySize()+1))
	require.Error(t, err)
}

func TestFVPasta2Evaluator_EncryptKey_CorrectLength(t *testing.T) {
	params := pasta3.Pasta4Param1614
	runtime, err := rtf_ciphers.NewDefaultBGVRuntime(15, params.GetModulus())
	require.NoError(t, err)
	ev, err := rtf_ciphers.NewFVPasta2Evaluator(runtime, params)
	require.NoError(t, err)

	key := make([]uint64, params.GetKeySize())
	for i := range key {
		key[i] = uint64(i + 1)
	}

	encKey, err := ev.EncryptKey(key)
	require.NoError(t, err)
	require.Len(t, encKey, params.GetKeySize())
	for i, ct := range encKey {
		require.NotNil(t, ct, "encrypted key element %d is nil", i)
	}
}

// -----------------------------------------------------------------------------
// Crypt correctness & trace tests
// -----------------------------------------------------------------------------

func TestFVPasta2CryptMatchesPlainKeystream(t *testing.T) {
	params := testFVPasta2Params()
	runtime, evaluator := newTestFVPasta2(t, params)

	evaluator.SetNoiseEstimator(rtf_ciphers.NewBGVResidualNoiseEstimator(runtime))

	key := pasta2TestKey(params)
	encryptedKey, err := evaluator.EncryptKey(key)
	require.NoError(t, err)

	seeds := [][]byte{
		pasta3.NonceCounterSeed([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0),
		pasta3.NonceCounterSeed([]byte{8, 7, 6, 5, 4, 3, 2, 1}, 3),
	}
	encryptedKeystream, trace, err := evaluator.CryptWithTrace(seeds, encryptedKey)
	require.NoError(t, err)
	require.Len(t, trace, params.GetRounds())

	require.Equal(t, "S_feistel", trace[0].Layer)
	require.Equal(t, 1, trace[0].Round)
	require.Equal(t, "S_cube", trace[1].Layer)
	require.Equal(t, params.GetRounds(), trace[1].Round)

	for _, record := range trace {
		require.Equal(t, params.GetKeySize(), record.Coordinates)
		require.True(t, record.MinLevel <= record.MaxLevel)
		require.NotNil(t, record.Noise)
		record.Print()
	}

	got, err := runtime.DecryptOutputs(encryptedKeystream, len(seeds))
	require.NoError(t, err)

	plain := pasta3.NewPasta2(key, params)
	want := [][]uint64{
		plain.KeyStream(seeds[0][:ske.NonceSize], seeds[0][ske.NonceSize:]),
		plain.KeyStream(seeds[1][:ske.NonceSize], seeds[1][ske.NonceSize:]),
	}
	require.True(t, reflect.DeepEqual(got, want))
}

func TestFVPasta2DecryptSymmetricBlocks(t *testing.T) {
	params := testFVPasta2Params()
	runtime, evaluator := newTestFVPasta2(t, params)

	key := pasta2TestKey(params)
	encryptedKey, err := evaluator.EncryptKey(key)
	require.NoError(t, err)

	nonce := []byte{11, 12, 13, 14, 15, 16, 17, 18}
	plaintext := ske.Plaintext{1, 2}
	ciphertext := pasta3.NewPasta2(key, params).NewEncryptor().EncryptWithNonce(plaintext, nonce)
	decrypted, err := evaluator.DecryptSymmetricBlocks(
		[][]byte{pasta3.NonceCounterSeed(nonce, 0)},
		encryptedKey,
		[][]uint64{ciphertext},
	)
	require.NoError(t, err)

	got, err := runtime.DecryptOutputs(decrypted[:len(plaintext)], 1)
	require.NoError(t, err)
	require.Equal(t, []uint64(plaintext), got[0])
}
