package adapters

import (
	"errors"
	"fmt"
	rtf "github.com/hosseinabdinf/sac/pkg/ske"
	rubato2 "github.com/hosseinabdinf/sac/pkg/ske/rubato"
)

const rtfRubatoSchemeID = "RTF-RUBATO"

// RTFRubatoSKE adapts the field-native Rubato cipher to NTL's byte-oriented SKE API.
// It requires Sigma == 0 because NTL byte encryption must decrypt exactly.
type RTFRubatoSKE struct {
	Params rubato2.Parameter
}

func NewRTFRubatoSKE(params rubato2.Parameter) RTFRubatoSKE {
	return RTFRubatoSKE{Params: params}
}

func (s RTFRubatoSKE) SchemeID() string { return rtfRubatoSchemeID }

func (s RTFRubatoSKE) Gen() ([]byte, error) {
	params := s.params()
	if err := validateRubatoParams(params); err != nil {
		return nil, err
	}
	return encodeKey(rubato2.GenerateSymKey(params)), nil
}

func (s RTFRubatoSKE) ValidateKey(key []byte) error {
	params := s.params()
	if err := validateRubatoParams(params); err != nil {
		return err
	}
	_, err := decodeKey(key, params.GetBlockSize())
	return err
}

func (s RTFRubatoSKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	params := s.params()
	if err := validateRubatoParams(params); err != nil {
		return nil, err
	}
	fieldKey, err := decodeKey(key, params.GetBlockSize())
	if err != nil {
		return nil, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	cipher, err := rubato2.NewRubatoChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Rubato cipher: %w", err)
	}
	pt := plaintextToFieldElements(plaintext)
	ct := cipher.NewEncryptor().EncryptWithNonce(pt, nonce)
	return encodeCiphertextEnvelope(s.SchemeID(), len(plaintext), nonce, rtf.Ciphertext(ct))
}

func (s RTFRubatoSKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	params := s.params()
	if err := validateRubatoParams(params); err != nil {
		return nil, err
	}
	fieldKey, err := decodeKey(key, params.GetBlockSize())
	if err != nil {
		return nil, err
	}
	plaintextLen, nonce, ct, err := decodeCiphertextEnvelope(s.SchemeID(), ciphertext)
	if err != nil {
		return nil, err
	}
	cipher, err := rubato2.NewRubatoChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Rubato cipher: %w", err)
	}
	pt := cipher.NewEncryptor().DecryptWithNonce(ct, nonce)
	return fieldElementsToPlaintext(pt, plaintextLen)
}

// params will make the Exact Rubato parameters instead of noisy one, since it can't work with NTL
func (s RTFRubatoSKE) params() rubato2.Parameter {
	if s.Params == (rubato2.Parameter{}) {
		params := rubato2.Rubato2Param2516
		params.Sigma = 0
		return params
	}
	return s.Params
}

func validateRubatoParams(params rubato2.Parameter) error {
	if params.GetBlockSize() <= 4 {
		return errors.New("adapters: Rubato block size must be greater than 4")
	}
	if params.GetModulus() <= maxUint8 {
		return errors.New("adapters: Rubato modulus must encode byte values")
	}
	if params.GetSigma() != 0 {
		return errors.New("adapters: Rubato byte SKE adapter requires Sigma == 0")
	}
	return nil
}
