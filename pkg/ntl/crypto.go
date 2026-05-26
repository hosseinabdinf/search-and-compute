package ntl

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
)

var (
	domainKeywordKey = []byte("ntl.kw.v1")
	domainAddress    = []byte("ntl.addr.v1")
	domainIPRF       = []byte("ntl.hmac-prf.v1")
)

// NewIPRF creates the HMAC-SHA256 PRF wrapper used as G.
func NewIPRF(key []byte) (*IPRF, error) {
	if len(key) == 0 {
		return nil, errors.New("empty PRF key")
	}
	return &IPRF{key: cloneBytes(key)}, nil
}

// G implements G(K, x) with HMAC-SHA256.
func (iprf *IPRF) G(input []byte) []byte {
	if iprf == nil {
		return nil
	}
	return hmacSHA256(iprf.key, domainIPRF, input)
}

// GInverse is intentionally unsupported in this HMAC-based variant.
func (iprf *IPRF) GInverse(output []byte) ([]byte, error) {
	return nil, ErrNotInvertible
}

// Hash computes SHA-256(input).
func Hash(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// HashWithCounter computes SHA256(domain || len(key) || key || counter).
func HashWithCounter(key []byte, counter uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	return hashParts(domainAddress, key, b[:])
}

// GenerateKey generates random key material.
func GenerateKey(length int) ([]byte, error) {
	if length <= 0 {
		return nil, errors.New("key length must be positive")
	}
	key := make([]byte, length)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("key generation failed: %w", err)
	}
	return key, nil
}

// Encrypt performs default AES-256-GCM encryption. It is kept as a convenience
// wrapper; NTL internals call client.SKE.Enc instead.
func Encrypt(key []byte, plaintext []byte) ([]byte, error) {
	return AESGCM{}.Enc(key, plaintext)
}

// Decrypt performs default AES-256-GCM decryption. It is kept as a convenience
// wrapper; NTL internals call client.SKE.Dec instead.
func Decrypt(key []byte, ciphertext []byte) ([]byte, error) {
	return AESGCM{}.Dec(key, ciphertext)
}

// CombineBytes concatenates byte slices with 32-bit length prefixes.
func CombineBytes(parts ...[]byte) []byte {
	totalLen := 0
	for _, p := range parts {
		if len(p) > math.MaxUint32 {
			panic("CombineBytes part too large")
		}
		totalLen += 4 + len(p)
	}
	result := make([]byte, totalLen)
	offset := 0
	for _, p := range parts {
		binary.BigEndian.PutUint32(result[offset:], uint32(len(p)))
		offset += 4
		copy(result[offset:], p)
		offset += len(p)
	}
	return result
}

// SplitBytes reverses CombineBytes and requires the whole input to be consumed.
func SplitBytes(data []byte, numParts int) ([][]byte, error) {
	if numParts < 0 {
		return nil, errors.New("numParts must be non-negative")
	}
	parts := make([][]byte, numParts)
	offset := 0
	for i := 0; i < numParts; i++ {
		if offset+4 > len(data) {
			return nil, errors.New("invalid length-prefixed data")
		}
		length := binary.BigEndian.Uint32(data[offset:])
		offset += 4
		if uint64(offset)+uint64(length) > uint64(len(data)) {
			return nil, errors.New("invalid length-prefixed data")
		}
		parts[i] = cloneBytes(data[offset : offset+int(length)])
		offset += int(length)
	}
	if offset != len(data) {
		return nil, errors.New("trailing bytes in length-prefixed data")
	}
	return parts, nil
}

func hmacSHA256(key []byte, domain []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, key)
	writePart(mac, domain)
	for _, part := range parts {
		writePart(mac, part)
	}
	return mac.Sum(nil)
}

func hashParts(parts ...[]byte) []byte {
	h := sha256.New()
	for _, part := range parts {
		writePart(h, part)
	}
	return h.Sum(nil)
}

func writePart(w io.Writer, part []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(part)))
	_, _ = w.Write(l[:])
	_, _ = w.Write(part)
}

func counterBytes(counter uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	return b[:]
}

func uint64FromBytes(data []byte) (uint64, error) {
	if len(data) != 8 {
		return 0, fmt.Errorf("bad uint64 length %d", len(data))
	}
	return binary.BigEndian.Uint64(data), nil
}

func keywordKey(kg []byte, keywordHash []byte, noSearch uint64) []byte {
	return hmacSHA256(kg, domainKeywordKey, keywordHash, counterBytes(noSearch))
}

func addressFor(kw []byte, pos uint64) []byte {
	return HashWithCounter(kw, pos)
}

func addressKey(address []byte) string {
	return hex.EncodeToString(address)
}

func keywordMapKey(keywordHash []byte) string {
	return hex.EncodeToString(keywordHash)
}

// encodeIndexValue binds a Dict value to its expected address without requiring
// an AAD-capable SKE interface. On decryption, decodeIndexValue checks that the
// embedded address equals the address used to retrieve the Dict entry.
func encodeIndexValue(address []byte, fileID FileID, pos uint64) []byte {
	return CombineBytes(
		[]byte{indexValueVersion},
		address,
		counterBytes(pos),
		[]byte(fileID),
	)
}

func decodeIndexValue(data []byte, expectedAddress []byte) (FileID, uint64, error) {
	parts, err := SplitBytes(data, 4)
	if err != nil {
		return "", 0, err
	}
	if len(parts[0]) != 1 || parts[0][0] != indexValueVersion {
		return "", 0, errors.New("unsupported index value version")
	}
	if !bytes.Equal(parts[1], expectedAddress) {
		return "", 0, errors.New("Dict value was not encrypted for this address")
	}
	pos, err := uint64FromBytes(parts[2])
	if err != nil {
		return "", 0, err
	}
	if pos == 0 {
		return "", 0, errors.New("index value position must be positive")
	}
	if len(parts[3]) == 0 {
		return "", 0, errors.New("empty fileID in index value")
	}
	return FileID(string(parts[3])), pos, nil
}

func encodeFileValue(fileID FileID, plaintext []byte) []byte {
	return CombineBytes(
		[]byte{fileValueVersion},
		[]byte(fileID),
		plaintext,
	)
}

func decodeFileValue(data []byte, expectedFileID FileID) ([]byte, error) {
	parts, err := SplitBytes(data, 3)
	if err != nil {
		return nil, err
	}
	if len(parts[0]) != 1 || parts[0][0] != fileValueVersion {
		return nil, errors.New("unsupported file value version")
	}
	if FileID(string(parts[1])) != expectedFileID {
		return nil, errors.New("ciphertext was not encrypted for this fileID")
	}
	return cloneBytes(parts[2]), nil
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
