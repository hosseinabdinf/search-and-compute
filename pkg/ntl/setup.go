package ntl

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// NewClientState generates an empty user-side TA / DA state using the default SKE.
// Passing a single KeyMaterial restores keys with the default/built-in scheme.
func NewClientState(keys ...*KeyMaterial) (*ClientState, error) {
	if len(keys) > 1 {
		return nil, fmt.Errorf("NewClientState accepts at most one KeyMaterial")
	}
	if len(keys) == 1 {
		return NewClientStateFromKeys(keys[0])
	}
	return NewClientStateWithSKE(DefaultSKE())
}

// NewClientStateWithSKE generates an empty user-side TA / DA state using the chosen
// SKE. Passing a single KeyMaterial restores the state with the chosen SKE.
func NewClientStateWithSKE(ske SKE, keys ...*KeyMaterial) (*ClientState, error) {
	if len(keys) > 1 {
		return nil, fmt.Errorf("NewClientStateWithSKE accepts at most one KeyMaterial")
	}
	if ske == nil {
		return nil, fmt.Errorf("nil SKE scheme")
	}
	if len(keys) == 1 {
		return NewClientStateFromKeysWithSKE(keys[0], ske)
	}
	generated, err := NewKeyMaterialForSKE(ske)
	if err != nil {
		return nil, err
	}
	return NewClientStateFromKeysWithSKE(generated, ske)
}

// NewKeyMaterial generates fresh key material for the default SKE.
func NewKeyMaterial() (*KeyMaterial, error) {
	return NewKeyMaterialForSKE(DefaultSKE())
}

// NewKeyMaterialForSKE generates fresh key material for the chosen SKE.
func NewKeyMaterialForSKE(ske SKE) (*KeyMaterial, error) {
	if ske == nil {
		return nil, fmt.Errorf("nil SKE scheme")
	}
	kg, err := GenerateKey(KeySize)
	if err != nil {
		return nil, fmt.Errorf("generate KG: %w", err)
	}
	kske, err := ske.Gen()
	if err != nil {
		return nil, fmt.Errorf("SKE.Gen: %w", err)
	}
	if err := validateSKE(ske, kske); err != nil {
		return nil, fmt.Errorf("generated KSKE rejected by scheme: %w", err)
	}
	return &KeyMaterial{KG: kg, KSKE: kske, SKEScheme: schemeIDOf(ske)}, nil
}

// NewClientStateWithKeys builds a user-side state from caller-provided keys using
// the default SKE. It is kept for compatibility with the AES-GCM-only API.
func NewClientStateWithKeys(kg []byte, kske []byte) (*ClientState, error) {
	return NewClientStateWithKeysAndSKE(kg, kske, DefaultSKE())
}

// NewClientStateWithKeysAndSKE builds user-side state from caller-provided keys
// and the chosen SKE implementation.
func NewClientStateWithKeysAndSKE(kg []byte, kske []byte, ske SKE) (*ClientState, error) {
	if ske == nil {
		return nil, fmt.Errorf("nil SKE scheme")
	}
	if len(kg) == 0 {
		return nil, fmt.Errorf("KG must not be empty")
	}
	if err := validateSKE(ske, kske); err != nil {
		return nil, fmt.Errorf("KSKE: %w", err)
	}
	return &ClientState{
		NoFiles:  make(map[string]uint64),
		NoSearch: make(map[string]uint64),
		ToDelete: make(map[FileID]bool),
		Keys: &KeyMaterial{
			KG:        cloneBytes(kg),
			KSKE:      cloneBytes(kske),
			SKEScheme: schemeIDOf(ske),
		},
		SKE: ske,
	}, nil
}

// NewClientStateFromKeys restores user-side state from a KeyMaterial value. If
// keys.SKEScheme is empty or AES-GCM, the default AES-GCM implementation is used.
// For custom schemes, use NewClientStateFromKeysWithSKE.
func NewClientStateFromKeys(keys *KeyMaterial) (*ClientState, error) {
	if keys == nil {
		return nil, fmt.Errorf("nil key material")
	}
	ske, err := BuiltinSKE(keys.SKEScheme)
	if err != nil {
		return nil, err
	}
	return NewClientStateFromKeysWithSKE(keys, ske)
}

// NewClientStateFromKeysWithSKE restores the user-side state using caller-provided
// key material and an explicit SKE implementation. Use this for custom schemes.
func NewClientStateFromKeysWithSKE(keys *KeyMaterial, ske SKE) (*ClientState, error) {
	if keys == nil {
		return nil, fmt.Errorf("nil key material")
	}
	return NewClientStateWithKeysAndSKE(keys.KG, keys.KSKE, ske)
}

// NewCSPState returns an empty untrusted CSP state.
func NewCSPState() *CSPState {
	return &CSPState{
		Dict:        make(map[string][]byte),
		Ciphertexts: make(map[FileID][]byte),
	}
}

// Setup initializes the SSE state with a collection of plaintext files using the
// default SKE.
func Setup(files map[FileID]string) (*ClientState, *CSPState, error) {
	return SetupWithSKE(files, DefaultSKE())
}

// SetupWithSKE initializes the SSE state with a caller-selected SKE.
func SetupWithSKE(files map[FileID]string, ske SKE) (*ClientState, *CSPState, error) {
	client, err := NewClientStateWithSKE(ske)
	if err != nil {
		return nil, nil, err
	}
	csp := NewCSPState()

	fileIDs := make([]string, 0, len(files))
	for fileID := range files {
		fileIDs = append(fileIDs, string(fileID))
	}
	sort.Strings(fileIDs)

	for _, id := range fileIDs {
		fileID := FileID(id)
		content := files[fileID]
		if err := AddFile(client, csp, fileID, content); err != nil {
			return nil, nil, fmt.Errorf("setup add %s: %w", fileID, err)
		}
	}
	return client, csp, nil
}

// CanonicalizeKeyword converts a user keyword into the byte string used by the
// index. This function intentionally uses only Go's standard library.
func CanonicalizeKeyword(keyword string) string {
	keyword = strings.ToLower(strings.TrimSpace(keyword))
	keyword = strings.TrimFunc(keyword, func(r rune) bool {
		return unicode.IsPunct(r) || unicode.IsSymbol(r) || unicode.IsSpace(r)
	})
	return keyword
}

// HashKeyword returns SHA256(canonicalKeyword).
func HashKeyword(keyword Keyword) []byte {
	canonical := CanonicalizeKeyword(string(keyword))
	return Hash([]byte(canonical))
}

// KeywordStateKey returns the map key used in ClientState.NoFiles and
// ClientState.NoSearch for keyword.
func KeywordStateKey(keyword Keyword) string {
	return keywordMapKey(HashKeyword(keyword))
}

// ExtractKeywordsFromFile extracts unique canonical keywords from content.
func ExtractKeywordsFromFile(content string) []string {
	keywordMap := extractKeywords(content)
	keywords := make([]string, 0, len(keywordMap))
	for keyword := range keywordMap {
		keywords = append(keywords, keyword)
	}
	sort.Strings(keywords)
	return keywords
}

func extractKeywords(content string) map[string]bool {
	keywords := make(map[string]bool)
	for _, word := range strings.Fields(content) {
		word = CanonicalizeKeyword(word)
		if word != "" {
			keywords[word] = true
		}
	}
	return keywords
}

// StringKeywords converts []string to []Keyword.
func StringKeywords(in []string) []Keyword {
	out := make([]Keyword, 0, len(in))
	for _, kw := range in {
		out = append(out, Keyword(kw))
	}
	return out
}
