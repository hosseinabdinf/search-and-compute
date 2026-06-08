package rtb_ciphers

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

// Params returns the CKKS parameters.
func (rtb *RtBCipher) Params() ckks.Parameters {
	return rtb.params
}

// Encoder returns the CKKS encoder.
func (rtb *RtBCipher) Encoder() *ckks.Encoder {
	return rtb.encoder
}

// Decryptor returns the RLWE decryptor.
func (rtb *RtBCipher) Decryptor() *rlwe.Decryptor {
	return rtb.decryptor
}

// Encryptor returns the RLWE encryptor.
func (rtb *RtBCipher) Encryptor() *rlwe.Encryptor {
	return rtb.encryptor
}

// TotalLevel returns the total levels.
func (rtb *RtBCipher) TotalLevel() int {
	return rtb.totalLevel
}

// RemainingLevel returns the remaining levels.
func (rtb *RtBCipher) RemainingLevel() int {
	return rtb.remainingLevel
}

// InputEncrypted returns the input encrypted ciphertexts.
func (rtb *RtBCipher) InputEncrypted() []*rlwe.Ciphertext {
	return rtb.inputEncrypted
}

// KeyEncrypted returns the key encrypted ciphertexts.
func (rtb *RtBCipher) KeyEncrypted() []*rlwe.Ciphertext {
	return rtb.keyEncrypted
}

// Debug returns whether debug mode is enabled.
func (rtb *RtBCipher) Debug() bool {
	return rtb.debug
}

// EncryptKeyBits calls the unexported encryptKeyBits.
func (rtb *RtBCipher) EncryptKeyBits(keySize int, label string) {
	rtb.encryptKeyBits(keySize, label)
}

// EncryptInputBits calls the unexported encryptInputBits.
func (rtb *RtBCipher) EncryptInputBits(iv *BitSet, blockSize int, allZeroIn bool, allZeroValue int, label string) {
	rtb.encryptInputBits(iv, blockSize, allZeroIn, allZeroValue, label)
}

// EncodeCiphertextBits calls the unexported encodeCiphertextBits.
func (rtb *RtBCipher) EncodeCiphertextBits(ciphertexts []uint8, numBlock, blockSize int, allZeroIn bool, label string) {
	rtb.encodeCiphertextBits(ciphertexts, numBlock, blockSize, allZeroIn, label)
}

// Debugf calls the unexported debugf.
func (rtb *RtBCipher) Debugf(format string, args ...interface{}) {
	rtb.debugf(format, args...)
}

// Debugln calls the unexported debugln.
func (rtb *RtBCipher) Debugln(args ...interface{}) {
	rtb.debugln(args...)
}
