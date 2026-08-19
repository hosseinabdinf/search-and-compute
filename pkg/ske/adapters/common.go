package adapters

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/hosseinabdinf/sac/pkg/ske"
	"io"
)

const (
	envelopeVersion byte = 1
	nonceSize            = ske.NonceSize
	maxUint8             = 1<<8 - 1
	maxUint16            = 1<<16 - 1
	maxInt               = int(^uint(0) >> 1)
)

var envelopeMagic = [4]byte{'R', 'T', 'F', 'S'}

func encodeKey(key ske.Key) []byte {
	out := make([]byte, len(key)*8)
	for i, v := range key {
		binary.BigEndian.PutUint64(out[i*8:], v)
	}
	return out
}

func decodeKey(data []byte, expectedLen int) (ske.Key, error) {
	if expectedLen < 0 {
		return nil, errors.New("adapters: invalid expected key length")
	}
	if len(data)%8 != 0 {
		return nil, errors.New("adapters: malformed key encoding")
	}
	key := make(ske.Key, len(data)/8)
	for i := range key {
		key[i] = binary.BigEndian.Uint64(data[i*8:])
	}
	if len(key) != expectedLen {
		return nil, fmt.Errorf("adapters: invalid key length: got %d, want %d", len(key), expectedLen)
	}
	return key, nil
}

func plaintextToFieldElements(plaintext []byte) ske.Plaintext {
	out := make(ske.Plaintext, len(plaintext))
	for i, b := range plaintext {
		out[i] = uint64(b)
	}
	return out
}

func fieldElementsToPlaintext(pt ske.Plaintext, plaintextLen int) ([]byte, error) {
	if plaintextLen < 0 || plaintextLen > len(pt) {
		return nil, errors.New("adapters: invalid plaintext length")
	}
	out := make([]byte, plaintextLen)
	for i := 0; i < plaintextLen; i++ {
		if pt[i] > maxUint8 {
			return nil, fmt.Errorf("adapters: field element %d is outside byte range", i)
		}
		out[i] = byte(pt[i])
	}
	return out, nil
}

func randomNonce() ([]byte, error) {
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("adapters: nonce generation failed: %w", err)
	}
	return nonce, nil
}

func encodeCiphertextEnvelope(schemeID string, plaintextLen int, nonce []byte, ct ske.Ciphertext) ([]byte, error) {
	if plaintextLen < 0 {
		return nil, errors.New("adapters: invalid plaintext length")
	}
	if len(nonce) != nonceSize {
		return nil, fmt.Errorf("adapters: invalid nonce length: got %d, want %d", len(nonce), nonceSize)
	}
	if len(schemeID) > maxUint16 {
		return nil, errors.New("adapters: scheme ID too long")
	}

	headerLen := 4 + 1 + 2 + 8 + 2 + 8
	out := make([]byte, headerLen+len(schemeID)+len(nonce)+len(ct)*8)
	offset := 0
	copy(out[offset:], envelopeMagic[:])
	offset += 4
	out[offset] = envelopeVersion
	offset++
	binary.BigEndian.PutUint16(out[offset:], uint16(len(schemeID)))
	offset += 2
	binary.BigEndian.PutUint64(out[offset:], uint64(plaintextLen))
	offset += 8
	binary.BigEndian.PutUint16(out[offset:], uint16(len(nonce)))
	offset += 2
	binary.BigEndian.PutUint64(out[offset:], uint64(len(ct)))
	offset += 8
	copy(out[offset:], []byte(schemeID))
	offset += len(schemeID)
	copy(out[offset:], nonce)
	offset += len(nonce)
	for _, v := range ct {
		binary.BigEndian.PutUint64(out[offset:], v)
		offset += 8
	}
	return out, nil
}

func decodeCiphertextEnvelope(expectedSchemeID string, data []byte) (int, []byte, ske.Ciphertext, error) {
	headerLen := 4 + 1 + 2 + 8 + 2 + 8
	if len(data) < headerLen {
		return 0, nil, nil, errors.New("adapters: ciphertext envelope too short")
	}
	offset := 0
	if string(data[offset:offset+4]) != string(envelopeMagic[:]) {
		return 0, nil, nil, errors.New("adapters: bad ciphertext envelope magic")
	}
	offset += 4
	if data[offset] != envelopeVersion {
		return 0, nil, nil, fmt.Errorf("adapters: unsupported ciphertext envelope version %d", data[offset])
	}
	offset++
	schemeLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2
	plaintextLen64 := binary.BigEndian.Uint64(data[offset:])
	if plaintextLen64 > uint64(maxInt) {
		return 0, nil, nil, errors.New("adapters: plaintext length too large")
	}
	offset += 8
	nonceLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2
	elemCount64 := binary.BigEndian.Uint64(data[offset:])
	if elemCount64 > uint64(maxInt/8) {
		return 0, nil, nil, errors.New("adapters: ciphertext element count too large")
	}
	elemCount := int(elemCount64)
	offset += 8

	totalLen := headerLen + schemeLen + nonceLen + elemCount*8
	if len(data) != totalLen {
		return 0, nil, nil, errors.New("adapters: malformed ciphertext envelope length")
	}
	schemeID := string(data[offset : offset+schemeLen])
	offset += schemeLen
	if schemeID != expectedSchemeID {
		return 0, nil, nil, fmt.Errorf("adapters: ciphertext scheme %q does not match %q", schemeID, expectedSchemeID)
	}
	if nonceLen != nonceSize {
		return 0, nil, nil, fmt.Errorf("adapters: invalid nonce length: got %d, want %d", nonceLen, nonceSize)
	}
	nonce := append([]byte(nil), data[offset:offset+nonceLen]...)
	offset += nonceLen
	ct := make(ske.Ciphertext, elemCount)
	for i := range ct {
		ct[i] = binary.BigEndian.Uint64(data[offset:])
		offset += 8
	}
	return int(plaintextLen64), nonce, ct, nil
}
