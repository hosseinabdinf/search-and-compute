package adapters

import (
	"fmt"
	rtf "github.com/hosseinabdinf/sac/pkg/ske"
	rasta2 "github.com/hosseinabdinf/sac/pkg/ske/rasta"
)

const rtfRastaSchemeID = "RTF-RASTA"

// RTFRastaSKE adapts the field-native Rasta bit cipher to NTL's byte-oriented SKE API.
type RTFRastaSKE struct {
	Params rasta2.Parameter
}

func NewRTFRastaSKE(params rasta2.Parameter) RTFRastaSKE {
	return RTFRastaSKE{Params: params}
}

func (s RTFRastaSKE) SchemeID() string { return rtfRastaSchemeID }

func (s RTFRastaSKE) Gen() ([]byte, error) {
	return encodeKey(rasta2.GenerateSymKey(s.params())), nil
}

func (s RTFRastaSKE) ValidateKey(key []byte) error {
	fieldKey, err := decodeKey(key, s.params().GetKeySize())
	if err != nil {
		return err
	}
	for i, v := range fieldKey {
		if v > 1 {
			return fmt.Errorf("adapters: invalid Rasta key bit at index %d: got %d", i, v)
		}
	}
	return nil
}

func (s RTFRastaSKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	cipher, err := rasta2.NewRastaChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Rasta cipher: %w", err)
	}
	pt := bytesToBits(plaintext)
	ct := cipher.NewEncryptor().EncryptWithNonce(pt, nonce)
	return encodeCiphertextEnvelope(s.SchemeID(), len(plaintext), nonce, rtf.Ciphertext(ct))
}

func (s RTFRastaSKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	plaintextLen, nonce, ct, err := decodeCiphertextEnvelope(s.SchemeID(), ciphertext)
	if err != nil {
		return nil, err
	}
	cipher, err := rasta2.NewRastaChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Rasta cipher: %w", err)
	}
	pt := cipher.NewEncryptor().DecryptWithNonce(ct, nonce)
	return bitsToBytes(pt, plaintextLen)
}

func (s RTFRastaSKE) params() rasta2.Parameter {
	if s.Params == (rasta2.Parameter{}) {
		return rasta2.Rasta6Param351
	}
	return s.Params
}

func bytesToBits(data []byte) rtf.Plaintext {
	out := make(rtf.Plaintext, len(data)*8)
	for i := range out {
		out[i] = uint64((data[i/8] >> uint(i%8)) & 1)
	}
	return out
}

func bitsToBytes(bits rtf.Plaintext, plaintextLen int) ([]byte, error) {
	if plaintextLen < 0 || plaintextLen*8 > len(bits) {
		return nil, fmt.Errorf("adapters: invalid Rasta plaintext length")
	}
	out := make([]byte, plaintextLen)
	for i := 0; i < plaintextLen*8; i++ {
		if bits[i] > 1 {
			return nil, fmt.Errorf("adapters: invalid decrypted Rasta bit at index %d: got %d", i, bits[i])
		}
		out[i/8] |= byte(bits[i]) << uint(i%8)
	}
	return out, nil
}
