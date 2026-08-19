package adapters

import (
	"fmt"
	rtf "github.com/hosseinabdinf/sac/pkg/ske"
	pasta2 "github.com/hosseinabdinf/sac/pkg/ske/pasta"
)

const rtfPastaSchemeID = "RTF-PASTA"

// RTFPastaSKE adapts the field-native Pasta cipher to NTL's byte-oriented SKE API.
type RTFPastaSKE struct {
	Params pasta2.Parameter
}

func NewRTFPastaSKE(params pasta2.Parameter) RTFPastaSKE {
	return RTFPastaSKE{Params: params}
}

func (s RTFPastaSKE) SchemeID() string { return rtfPastaSchemeID }

func (s RTFPastaSKE) Gen() ([]byte, error) {
	return encodeKey(pasta2.GenerateSymKey(s.params())), nil
}

func (s RTFPastaSKE) ValidateKey(key []byte) error {
	_, err := decodeKey(key, s.params().GetKeySize())
	return err
}

func (s RTFPastaSKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	cipher, err := pasta2.NewPastaChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Pasta cipher: %w", err)
	}
	pt := plaintextToFieldElements(plaintext)
	ct := cipher.NewEncryptor().EncryptWithNonce(pt, nonce)
	return encodeCiphertextEnvelope(s.SchemeID(), len(plaintext), nonce, rtf.Ciphertext(ct))
}

func (s RTFPastaSKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	params := s.params()
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	plaintextLen, nonce, ct, err := decodeCiphertextEnvelope(s.SchemeID(), ciphertext)
	if err != nil {
		return nil, err
	}
	cipher, err := pasta2.NewPastaChecked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Pasta cipher: %w", err)
	}
	pt := cipher.NewEncryptor().DecryptWithNonce(ct, nonce)
	return fieldElementsToPlaintext(pt, plaintextLen)
}

func (s RTFPastaSKE) params() pasta2.Parameter {
	if s.Params == (pasta2.Parameter{}) {
		return pasta2.Pasta4Param1614
	}
	return s.Params
}
