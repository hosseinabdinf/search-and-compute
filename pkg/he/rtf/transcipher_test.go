package rtf

//func TestHeraTranscipherSymCiphertext(t *testing.T) {
//	heHera, err := hera2.NewHera(hera2.Config{Preset: hera2.Hera128AF, BGVLogN: 15, SymmetricParams: hera.Hera4Params2516})
//	require.NoError(t, err)
//
//	key := []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
//	require.NoError(t, heHera.EncryptSymmetricKey(key))
//
//	plaintext := ske.Plaintext{1, 2, 3, 4, 5, 6, 7, 8}
//	nonce := []byte{10, 11, 12, 13, 14, 15, 16, 17}
//	ske, err := hera.NewHera(hera.Hera4Params2516)
//	utils.HandleError(err)
//	//.NewEncryptor().EncryptWithNonce(plaintext, nonce)
//	sk, err := ske.Gen()
//	utils.HandleError(err)
//
//	symCipher, err:= ske.Enc(sk, plaintext.ToBytes())
//	utils.HandleError(err)
//
//	heCipher, err := heHera.TranscipherSymCiphertext(cipher, nonce)
//	require.NoError(t, err)
//
//	newPlain, err := heHera.Decrypt(heCipher, len(plaintext))
//	require.NoError(t, err)
//	require.Equal(t, []uint64(plaintext), newPlain)
//}
