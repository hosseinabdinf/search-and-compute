package ntl

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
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

// SetupParallel initializes the SSE state with the default SKE and encrypts
// independent setup values concurrently.
func SetupParallel(files map[FileID]string, workers int) (*ClientState, *CSPState, error) {
	return SetupWithSKEParallel(files, DefaultSKE(), workers)
}

// SetupWithSKEParallel initializes the SSE state with a caller-selected SKE and
// encrypts independent Dict/file values concurrently. It preserves the same
// deterministic file ordering and keyword positions as SetupWithSKE. The SKE
// implementation must allow concurrent Enc calls with the same key.
func SetupWithSKEParallel(files map[FileID]string, ske SKE, workers int) (*ClientState, *CSPState, error) {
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

	jobs := make([]cryptJob, 0, len(fileIDs))
	dictEntries := make([]setupPlannedDictEntry, 0, len(fileIDs))
	cipherFiles := make([]setupPlannedFile, 0, len(fileIDs))
	plannedAddresses := make(map[string]struct{})

	for _, id := range fileIDs {
		fileID := FileID(id)
		if fileID == "" {
			return nil, nil, fmt.Errorf("setup add %s: fileID must not be empty", fileID)
		}
		content := files[fileID]
		unique := uniqueKeywordHashes(StringKeywords(ExtractKeywordsFromFile(content)))
		newNoFiles := make(map[string]uint64, len(unique))

		for _, keywordHash := range unique {
			stateKey := keywordMapKey(keywordHash)
			pos := client.NoFiles[stateKey] + 1
			kw := keywordKey(client.Keys.KG, keywordHash, client.NoSearch[stateKey])
			addr := addressFor(kw, pos)
			addrKey := addressKey(addr)
			if _, exists := plannedAddresses[addrKey]; exists {
				return nil, nil, fmt.Errorf("setup add %s: dictionary address collision for %x", fileID, addr)
			}
			plannedAddresses[addrKey] = struct{}{}

			jobID := len(jobs)
			jobs = append(jobs, cryptJob{
				id:    jobID,
				input: encodeIndexValue(addr, fileID, pos),
			})
			dictEntries = append(dictEntries, setupPlannedDictEntry{
				jobID:   jobID,
				address: cloneBytes(addr),
			})
			newNoFiles[stateKey] = pos
		}

		jobID := len(jobs)
		jobs = append(jobs, cryptJob{
			id:    jobID,
			input: encodeFileValue(fileID, []byte(content)),
		})
		cipherFiles = append(cipherFiles, setupPlannedFile{
			jobID:  jobID,
			fileID: fileID,
		})

		for stateKey, pos := range newNoFiles {
			client.NoFiles[stateKey] = pos
		}
		delete(client.ToDelete, fileID)
	}

	results, err := encryptJobsParallel(client.SKE, client.Keys.KSKE, jobs, workers)
	if err != nil {
		return nil, nil, err
	}

	for _, entry := range dictEntries {
		csp.Dict[addressKey(entry.address)] = cloneBytes(results[entry.jobID])
	}
	for _, file := range cipherFiles {
		csp.Ciphertexts[file.fileID] = cloneBytes(results[file.jobID])
	}

	return client, csp, nil
}

type cryptJob struct {
	id    int
	input []byte
}

type setupPlannedDictEntry struct {
	jobID   int
	address []byte
}

type setupPlannedFile struct {
	jobID  int
	fileID FileID
}

type cryptJobError struct {
	jobID int
	err   error
}

func encryptJobsParallel(ske SKE, key []byte, jobs []cryptJob, workers int) ([][]byte, error) {
	return runCryptJobs(jobs, workers, func(input []byte) ([]byte, error) {
		return ske.Enc(key, input)
	})
}

func decryptJobsParallel(ske SKE, key []byte, jobs []cryptJob, workers int) ([][]byte, error) {
	return runCryptJobs(jobs, workers, func(input []byte) ([]byte, error) {
		return ske.Dec(key, input)
	})
}

func runCryptJobs(jobs []cryptJob, workers int, run func([]byte) ([]byte, error)) ([][]byte, error) {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}
	results := make([][]byte, len(jobs))
	if len(jobs) == 0 {
		return results, nil
	}

	jobCh := make(chan cryptJob)
	errCh := make(chan cryptJobError, 1)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				out, err := run(job.input)
				if err != nil {
					select {
					case errCh <- cryptJobError{jobID: job.id, err: err}:
					default:
					}
					continue
				}
				results[job.id] = out
			}
		}()
	}

	for _, job := range jobs {
		jobCh <- job
	}
	close(jobCh)
	wg.Wait()

	select {
	case jobErr := <-errCh:
		return nil, fmt.Errorf("crypt job %d: %w", jobErr.jobID, jobErr.err)
	default:
		return results, nil
	}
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
