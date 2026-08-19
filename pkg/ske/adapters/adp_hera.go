package adapters

import (
	"fmt"
	rtf "github.com/hosseinabdinf/sac/pkg/ske"
	hera2 "github.com/hosseinabdinf/sac/pkg/ske/hera"
)

const rtfHeraSchemeID = "RTF-HERA"

// RTFHeraSKE adapts the field-native Hera cipher to NTL's byte-oriented SKE API.
type RTFHeraSKE struct {
	Params hera2.Parameter
}

func NewRTFHeraSKE(params hera2.Parameter) RTFHeraSKE {
	return RTFHeraSKE{Params: params}
}

func (s RTFHeraSKE) SchemeID() string { return rtfHeraSchemeID }

func (s RTFHeraSKE) Gen() ([]byte, error) {
	return encodeKey(hera2.GenerateSymKey(s.params())), nil
}

func (s RTFHeraSKE) ValidateKey(key []byte) error {
	_, err := decodeKey(key, s.params().GetBlockSize())
	return err
}

func (s RTFHeraSKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetBlockSize())
	if err != nil {
		return nil, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	cipher, err := hera2.NewHeraChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Hera cipher: %w", err)
	}
	pt := plaintextToFieldElements(plaintext)
	ct := cipher.NewEncryptor().EncryptWithNonce(pt, nonce)
	return encodeCiphertextEnvelope(s.SchemeID(), len(plaintext), nonce, rtf.Ciphertext(ct))
}

func (s RTFHeraSKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetBlockSize())
	if err != nil {
		return nil, err
	}
	plaintextLen, nonce, ct, err := decodeCiphertextEnvelope(s.SchemeID(), ciphertext)
	if err != nil {
		return nil, err
	}
	cipher, err := hera2.NewHeraChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Hera cipher: %w", err)
	}
	pt := cipher.NewEncryptor().DecryptWithNonce(ct, nonce)
	return fieldElementsToPlaintext(pt, plaintextLen)
}

func (s RTFHeraSKE) params() hera2.Parameter {
	if s.Params == (hera2.Parameter{}) {
		return hera2.Hera4Params2816
	}
	return s.Params
}
