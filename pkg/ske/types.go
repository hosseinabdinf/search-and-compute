package ske

import (
	"encoding/binary"
	"errors"
	"fmt"
)

type Block []uint64
type Vector3D [][][]uint64
type Key []uint64
type Plaintext []uint64
type Ciphertext []uint64
type Matrix [][]uint64
type SBox []uint64

func uint64SliceToBytes(data []uint64) []byte {
	if len(data) == 0 {
		return []byte{}
	}

	out := make([]byte, len(data)*8)
	for i, val := range data {
		binary.BigEndian.PutUint64(out[i*8:], val)
	}
	return out
}

func bytesToUint64Slice(data []byte) []uint64 {
	if len(data) == 0 {
		return []uint64{}
	}

	n := (len(data) + 7) / 8
	out := make([]uint64, n)
	for i := 0; i < n; i++ {
		start := i * 8
		end := start + 8
		if end > len(data) {
			end = len(data)
		}

		var chunk [8]byte
		copy(chunk[:], data[start:end])
		out[i] = binary.BigEndian.Uint64(chunk[:])
	}
	return out
}

func (b Block) ToBytes() []byte {
	return uint64SliceToBytes([]uint64(b))
}

func BlockFromBytes(data []byte) Block {
	return Block(bytesToUint64Slice(data))
}

func (k Key) ToBytes() []byte {
	return uint64SliceToBytes([]uint64(k))
}

func KeyFromBytes(data []byte) Key {
	return Key(bytesToUint64Slice(data))
}

func (p Plaintext) ToBytes() []byte {
	return uint64SliceToBytes([]uint64(p))
}

func PlaintextFromBytes(data []byte) Plaintext {
	return Plaintext(bytesToUint64Slice(data))
}

func (c Ciphertext) ToBytes() []byte {
	return uint64SliceToBytes([]uint64(c))
}

func CiphertextFromBytes(data []byte) Ciphertext {
	return Ciphertext(bytesToUint64Slice(data))
}

func PlaintextBytesToFieldElements(plaintext []byte) Plaintext {
	pt := make(Plaintext, len(plaintext))
	for i, b := range plaintext {
		pt[i] = uint64(b)
	}
	return pt
}

func FieldElementsToPlaintextBytes(pt Plaintext, plaintextLen int) ([]byte, error) {
	if plaintextLen < 0 || plaintextLen > len(pt) {
		return nil, errors.New("invalid plaintext length in ciphertext")
	}
	out := make([]byte, plaintextLen)
	for i := 0; i < plaintextLen; i++ {
		if pt[i] > 0xff {
			return nil, fmt.Errorf("decrypted field element %d is outside byte range", i)
		}
		out[i] = byte(pt[i])
	}
	return out, nil
}

func EncodeCiphertextEnvelope(plaintextLen int, ct Ciphertext) []byte {
	out := make([]byte, 8+len(ct)*8)
	binary.BigEndian.PutUint64(out[:8], uint64(plaintextLen))
	copy(out[8:], ct.ToBytes())
	return out
}

func DecodeCiphertextEnvelope(ciphertext []byte) (int, Ciphertext, error) {
	if len(ciphertext) < 8 {
		return 0, nil, errors.New("ciphertext envelope too short")
	}
	if (len(ciphertext)-8)%8 != 0 {
		return 0, nil, errors.New("malformed ciphertext field encoding")
	}
	plaintextLen := binary.BigEndian.Uint64(ciphertext[:8])
	if plaintextLen > uint64((len(ciphertext)-8)/8) {
		return 0, nil, errors.New("plaintext length exceeds ciphertext elements")
	}
	return int(plaintextLen), CiphertextFromBytes(ciphertext[8:]), nil
}
