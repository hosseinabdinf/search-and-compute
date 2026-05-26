package ntl

import "errors"

const (
	// KeySize is the recommended size, in bytes, for KG. KSKE size is chosen by
	// the selected SKE implementation's Gen method.
	KeySize = 32

	indexValueVersion byte = 1
	fileValueVersion  byte = 1

	OpAdd    = "add"
	OpDelete = "delete"
)

// FileID represents a unique file identifier.
type FileID string

// Keyword represents a search keyword before canonicalization and hashing.
type Keyword string

// SKE is the only interface NTL needs from a symmetric-key encryption scheme.
//
// This mirrors the paper notation SKE = (Gen, Enc, Dec):
//   - Gen returns a fresh secret key KSKE for this concrete scheme.
//   - Enc encrypts plaintext under KSKE and returns a self-contained ciphertext.
//   - Dec decrypts that self-contained ciphertext under KSKE.
//
// A concrete SKE may be deterministic or randomized, and may encode nonces,
// IVs, tags, or other public parameters inside the ciphertext returned by Enc.
// For a real deployment, prefer authenticated encryption or an encrypt-then-MAC
// construction, even though the paper only assumes IND-CPA SKE.
type SKE interface {
	Gen() ([]byte, error)
	Enc(key []byte, plaintext []byte) ([]byte, error)
	Dec(key []byte, ciphertext []byte) ([]byte, error)
}

// SymmetricEncryption is an alias kept for callers that prefer the longer name.
type SymmetricEncryption = SKE

// NamedSKE is optional. Implement it when you want the scheme identifier to be
// recorded in KeyMaterial for persistence/debugging. NTL does not require it.
type NamedSKE interface {
	SKE
	SchemeID() string
}

// KeyValidator is optional. Implement it when the scheme can cheaply validate
// caller-provided keys before Enc/Dec.
type KeyValidator interface {
	ValidateKey(key []byte) error
}

// KeyMaterial holds the user-side secret keys.
//
// KG is used by HMAC-SHA256 to derive per-keyword search keys. KSKE is generated
// by the selected SKE.Gen and is later passed to SKE.Enc/SKE.Dec. SKEScheme is
// informational; custom schemes can leave it empty.
type KeyMaterial struct {
	KG        []byte
	KSKE      []byte
	SKEScheme string
}

// ClientState holds the user-side TA and DA state.
//
// NoFiles and NoSearch are keyed by hex(SHA256(canonicalKeyword)). The raw
// keyword is not stored in these maps. ToDelete is the DA's lazy deletion set.
type ClientState struct {
	NoFiles  map[string]uint64
	NoSearch map[string]uint64
	ToDelete map[FileID]bool
	Keys     *KeyMaterial
	SKE      SKE
}

// DictEntry represents one CSP dictionary entry.
type DictEntry struct {
	Address []byte
	Value   []byte
}

// CSPState holds the untrusted CSP state.
//
// Dict maps hex(address) -> encrypted index value. Ciphertexts maps fileID ->
// encrypted file. For a production system, file identifiers used as CSP keys
// should themselves be opaque ciphertext IDs.
type CSPState struct {
	Dict        map[string][]byte
	Ciphertexts map[FileID][]byte
}

// SearchToken is the token the TA would send to the CSP in the paper workflow.
// It is also useful for tests and for a future split-client/server refactor.
type SearchToken struct {
	Kw       []byte
	NumFiles uint64
	Updates  [][]byte // L_up: fresh addresses for the next epoch.
}

// SearchResult is returned by Search after DA filtering.
type SearchResult struct {
	FileIDs     []FileID
	Ciphertexts map[FileID][]byte
}

// UpdateToken represents add/delete updates in a form similar to the paper.
type UpdateToken struct {
	Op         string
	CipherFile []byte
	Entries    []DictEntry
	FileID     FileID
}

// IPRF wraps the PRF key used by G. With HMAC-SHA256 this is not actually
// invertible; GInverse always returns ErrNotInvertible.
type IPRF struct {
	key []byte
}

// ErrNotInvertible is returned by GInverse for the HMAC-based PRF variant.
var ErrNotInvertible = errors.New("HMAC-SHA256 is a PRF, not an invertible PRF")
