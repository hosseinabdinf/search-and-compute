package adapters

import (
	"fmt"
	rtf "github.com/hosseinabdinf/sac/pkg/ske"
	pasta3 "github.com/hosseinabdinf/sac/pkg/ske/pasta2"
)

const rtfPasta2SchemeID = "RTF-PASTA2"

// RTFPasta2SKE adapts the field-native Pasta2 cipher to NTL's byte-oriented SKE API.
type RTFPasta2SKE struct {
	Params pasta3.Parameter
}

func NewRTFPasta2SKE(params pasta3.Parameter) RTFPasta2SKE {
	return RTFPasta2SKE{Params: params}
}

func (s RTFPasta2SKE) SchemeID() string { return rtfPasta2SchemeID }

func (s RTFPasta2SKE) Gen() ([]byte, error) {
	params := s.params()
	if err := params.Validate(); err != nil {
		return nil, err
	}
	return encodeKey(pasta3.GenerateSymKey(params)), nil
}

func (s RTFPasta2SKE) ValidateKey(key []byte) error {
	params := s.params()
	if err := params.Validate(); err != nil {
		return err
	}
	_, err := decodeKey(key, params.GetKeySize())
	return err
}

func (s RTFPasta2SKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	params := s.params()
	if err := params.Validate(); err != nil {
		return nil, err
	}
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return nil, err
	}
	cipher, err := pasta3.NewPasta2Checked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Pasta2 cipher: %w", err)
	}
	pt := plaintextToFieldElements(plaintext)
	ct := cipher.NewEncryptor().EncryptWithNonce(pt, nonce)
	return encodeCiphertextEnvelope(s.SchemeID(), len(plaintext), nonce, rtf.Ciphertext(ct))
}

func (s RTFPasta2SKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	params := s.params()
	if err := params.Validate(); err != nil {
		return nil, err
	}
	fieldKey, err := decodeKey(key, params.GetKeySize())
	if err != nil {
		return nil, err
	}
	plaintextLen, nonce, ct, err := decodeCiphertextEnvelope(s.SchemeID(), ciphertext)
	if err != nil {
		return nil, err
	}
	cipher, err := pasta3.NewPasta2Checked(fieldKey, params)
	if err != nil {
		return nil, fmt.Errorf("adapters: create Pasta2 cipher: %w", err)
	}
	pt := cipher.NewEncryptor().DecryptWithNonce(ct, nonce)
	return fieldElementsToPlaintext(pt, plaintextLen)
}

func (s RTFPasta2SKE) params() pasta3.Parameter {
	if s.Params == (pasta3.Parameter{}) {
		return pasta3.Pasta4Param1614
	}
	return s.Params
}
