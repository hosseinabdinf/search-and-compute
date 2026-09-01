package ntl

import (
	"errors"
	"fmt"
)

// AddFile encrypts a text file after extracting keywords from content.
func AddFile(client *ClientState, csp *CSPState, fileID FileID, content string) error {
	return AddFileBytes(client, csp, fileID, []byte(content), StringKeywords(ExtractKeywordsFromFile(content)))
}

// AddFileBytes encrypts plaintext and inserts one encrypted Dict entry for each
// unique keyword. It is the op=add branch of the paper's Update algorithm.
func AddFileBytes(client *ClientState, csp *CSPState, fileID FileID, plaintext []byte, keywords []Keyword) error {
	return addFile(client, csp, fileID, plaintext, keywords, true)
}

// AddHandle inserts encrypted keyword-to-handle associations without storing a
// payload in NTL. Use SearchHandles when payload ciphertexts belong to another
// storage layer.
func AddHandle(client *ClientState, csp *CSPState, fileID FileID, keywords []Keyword) error {
	return addFile(client, csp, fileID, nil, keywords, false)
}

func addFile(client *ClientState, csp *CSPState, fileID FileID, plaintext []byte, keywords []Keyword, storePayload bool) error {
	if err := validateStates(client, csp); err != nil {
		return err
	}
	if fileID == "" {
		return errors.New("fileID must not be empty")
	}
	if _, exists := csp.Ciphertexts[fileID]; exists {
		return fmt.Errorf("fileID already exists in CSP state: %s", fileID)
	}

	unique := uniqueKeywordHashes(keywords)
	entries := make([]DictEntry, 0, len(unique))
	newNoFiles := make(map[string]uint64, len(unique))

	for _, keywordHash := range unique {
		stateKey := keywordMapKey(keywordHash)
		pos := client.NoFiles[stateKey] + 1
		kw := keywordKey(client.Keys.KG, keywordHash, client.NoSearch[stateKey])
		addr := addressFor(kw, pos)
		addrKey := addressKey(addr)
		if _, exists := csp.Dict[addrKey]; exists {
			return fmt.Errorf("dictionary address collision for %x", addr)
		}
		valuePlain := encodeIndexValue(addr, fileID, pos)
		//fmt.Println("Len: ", len(valuePlain), " - Value: ", string(valuePlain))
		valueCipher, err := client.SKE.Enc(client.Keys.KSKE, valuePlain)
		if err != nil {
			return fmt.Errorf("SKE.Enc Dict value: %w", err)
		}
		entries = append(entries, DictEntry{Address: cloneBytes(addr), Value: valueCipher})
		newNoFiles[stateKey] = pos
	}

	var cipherFile []byte
	if storePayload {
		var err error
		cipherFile, err = client.SKE.Enc(client.Keys.KSKE, encodeFileValue(fileID, plaintext))
		if err != nil {
			return fmt.Errorf("SKE.Enc file: %w", err)
		}
	}

	for stateKey, pos := range newNoFiles {
		client.NoFiles[stateKey] = pos
	}
	for _, entry := range entries {
		csp.Dict[addressKey(entry.Address)] = cloneBytes(entry.Value)
	}
	csp.Ciphertexts[fileID] = cipherFile
	delete(client.ToDelete, fileID)
	return nil
}

// AddFileParallel encrypts a text file with a worker pool after extracting
// keywords from content. It is useful when the selected SKE is expensive and
// allows concurrent Enc calls with the same key.
func AddFileParallel(client *ClientState, csp *CSPState, fileID FileID, content string, workers int) error {
	return AddFileBytesParallel(client, csp, fileID, []byte(content), StringKeywords(ExtractKeywordsFromFile(content)), workers)
}

// AddFileBytesParallel is the parallel encryption variant of AddFileBytes. It
// keeps client/CSP mutations serial while encrypting independent values in a
// worker pool.
func AddFileBytesParallel(client *ClientState, csp *CSPState, fileID FileID, plaintext []byte, keywords []Keyword, workers int) error {
	if err := validateStates(client, csp); err != nil {
		return err
	}
	if fileID == "" {
		return errors.New("fileID must not be empty")
	}
	if _, exists := csp.Ciphertexts[fileID]; exists {
		return fmt.Errorf("fileID already exists in CSP state: %s", fileID)
	}

	unique := uniqueKeywordHashes(keywords)
	entries := make([]DictEntry, 0, len(unique))
	newNoFiles := make(map[string]uint64, len(unique))
	jobs := make([]cryptJob, 0, len(unique)+1)

	for _, keywordHash := range unique {
		stateKey := keywordMapKey(keywordHash)
		pos := client.NoFiles[stateKey] + 1
		kw := keywordKey(client.Keys.KG, keywordHash, client.NoSearch[stateKey])
		addr := addressFor(kw, pos)
		addrKey := addressKey(addr)
		if _, exists := csp.Dict[addrKey]; exists {
			return fmt.Errorf("dictionary address collision for %x", addr)
		}

		jobID := len(jobs)
		jobs = append(jobs, cryptJob{id: jobID, input: encodeIndexValue(addr, fileID, pos)})
		entries = append(entries, DictEntry{Address: cloneBytes(addr)})
		newNoFiles[stateKey] = pos
	}

	fileJobID := len(jobs)
	jobs = append(jobs, cryptJob{id: fileJobID, input: encodeFileValue(fileID, plaintext)})

	results, err := encryptJobsParallel(client.SKE, client.Keys.KSKE, jobs, workers)
	if err != nil {
		return fmt.Errorf("SKE.Enc add values: %w", err)
	}

	for i := range entries {
		entries[i].Value = results[i]
	}
	cipherFile := results[fileJobID]

	for stateKey, pos := range newNoFiles {
		client.NoFiles[stateKey] = pos
	}
	for _, entry := range entries {
		csp.Dict[addressKey(entry.Address)] = cloneBytes(entry.Value)
	}
	csp.Ciphertexts[fileID] = cipherFile
	delete(client.ToDelete, fileID)
	return nil
}

// CreateAddToken computes an add token without applying it to the CSP. It does
// update the client counters, so callers should apply the token immediately or
// use AddFile for the safer all-in-one path.
func CreateAddToken(client *ClientState, fileID FileID, plaintext []byte, keywords []Keyword) (*UpdateToken, error) {
	if client == nil {
		return nil, errors.New("nil client state")
	}
	if client.Keys == nil {
		return nil, errors.New("nil key material")
	}
	if len(client.Keys.KG) == 0 {
		return nil, errors.New("empty KG")
	}
	if err := ensureClientSKE(client); err != nil {
		return nil, err
	}
	if client.NoFiles == nil {
		client.NoFiles = make(map[string]uint64)
	}
	if client.NoSearch == nil {
		client.NoSearch = make(map[string]uint64)
	}
	if client.ToDelete == nil {
		client.ToDelete = make(map[FileID]bool)
	}
	if fileID == "" {
		return nil, errors.New("fileID must not be empty")
	}

	unique := uniqueKeywordHashes(keywords)
	entries := make([]DictEntry, 0, len(unique))
	newNoFiles := make(map[string]uint64, len(unique))
	for _, keywordHash := range unique {
		stateKey := keywordMapKey(keywordHash)
		pos := client.NoFiles[stateKey] + 1
		kw := keywordKey(client.Keys.KG, keywordHash, client.NoSearch[stateKey])
		addr := addressFor(kw, pos)
		valueCipher, err := client.SKE.Enc(client.Keys.KSKE, encodeIndexValue(addr, fileID, pos))
		if err != nil {
			return nil, fmt.Errorf("SKE.Enc Dict value: %w", err)
		}
		entries = append(entries, DictEntry{Address: cloneBytes(addr), Value: valueCipher})
		newNoFiles[stateKey] = pos
	}
	cipherFile, err := client.SKE.Enc(client.Keys.KSKE, encodeFileValue(fileID, plaintext))
	if err != nil {
		return nil, fmt.Errorf("SKE.Enc file: %w", err)
	}
	for stateKey, pos := range newNoFiles {
		client.NoFiles[stateKey] = pos
	}
	delete(client.ToDelete, fileID)
	return &UpdateToken{Op: OpAdd, FileID: fileID, CipherFile: cipherFile, Entries: entries}, nil
}

// ApplyUpdateToken applies an update token to the CSP. For add tokens, the
// token should have been produced by CreateAddToken. For delete tokens, this
// records a lazy deletion in the user-side DA state.
func ApplyUpdateToken(client *ClientState, csp *CSPState, token *UpdateToken) error {
	if token == nil {
		return errors.New("nil update token")
	}
	if csp == nil {
		return errors.New("nil CSP state")
	}
	if csp.Dict == nil {
		csp.Dict = make(map[string][]byte)
	}
	if csp.Ciphertexts == nil {
		csp.Ciphertexts = make(map[FileID][]byte)
	}
	switch token.Op {
	case OpAdd:
		if token.FileID == "" {
			return errors.New("add token has empty fileID")
		}
		if _, exists := csp.Ciphertexts[token.FileID]; exists {
			return fmt.Errorf("fileID already exists in CSP state: %s", token.FileID)
		}
		for _, entry := range token.Entries {
			if len(entry.Address) == 0 || len(entry.Value) == 0 {
				return errors.New("add token contains empty Dict entry")
			}
			addrKey := addressKey(entry.Address)
			if _, exists := csp.Dict[addrKey]; exists {
				return fmt.Errorf("dictionary address collision for %x", entry.Address)
			}
		}
		for _, entry := range token.Entries {
			csp.Dict[addressKey(entry.Address)] = cloneBytes(entry.Value)
		}
		csp.Ciphertexts[token.FileID] = cloneBytes(token.CipherFile)
		return nil
	case OpDelete:
		return DeleteFile(client, token.FileID)
	default:
		return fmt.Errorf("unknown update operation %q", token.Op)
	}
}

// DeleteFile marks a file for lazy deletion. Physical Dict cleanup happens the
// next time a keyword that matched this file is searched.
func DeleteFile(client *ClientState, fileID FileID) error {
	if client == nil {
		return errors.New("nil client state")
	}
	if fileID == "" {
		return errors.New("fileID must not be empty")
	}
	if client.ToDelete == nil {
		client.ToDelete = make(map[FileID]bool)
	}
	client.ToDelete[fileID] = true
	return nil
}

// CreateDeleteToken creates a lazy delete token for fileID.
func CreateDeleteToken(fileID FileID) *UpdateToken {
	return &UpdateToken{Op: OpDelete, FileID: fileID}
}

// Search executes the local-TA/local-DA search workflow. It rotates the row for
// keyword into a fresh epoch, filters file IDs marked in ToDelete, compacts the
// remaining row, and returns encrypted files for live results.
func Search(client *ClientState, csp *CSPState, keyword Keyword) (*SearchResult, error) {
	return search(client, csp, keyword, true)
}

// SearchHandles executes the SSE search and refresh workflow but returns only
// matching opaque handles. It does not read payloads from NTL storage.
func SearchHandles(client *ClientState, csp *CSPState, keyword Keyword) ([]FileID, error) {
	result, err := search(client, csp, keyword, false)
	if err != nil {
		return nil, err
	}
	return result.FileIDs, nil
}

func search(client *ClientState, csp *CSPState, keyword Keyword, includeCiphertexts bool) (*SearchResult, error) {
	if err := validateStates(client, csp); err != nil {
		return nil, err
	}
	if CanonicalizeKeyword(string(keyword)) == "" {
		return nil, errors.New("keyword canonicalizes to empty")
	}

	keywordHash := HashKeyword(keyword)
	stateKey := keywordMapKey(keywordHash)
	oldNoSearch := client.NoSearch[stateKey]
	oldNoFiles := client.NoFiles[stateKey]

	oldKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch)
	newKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch+1)

	oldAddresses := make([][]byte, 0, oldNoFiles)
	oldAddressKeys := make(map[string]struct{}, oldNoFiles)
	for i := uint64(1); i <= oldNoFiles; i++ {
		oldAddr := addressFor(oldKw, i)
		oldAddresses = append(oldAddresses, oldAddr)
		oldAddressKeys[addressKey(oldAddr)] = struct{}{}
	}

	liveIDs := make([]FileID, 0, oldNoFiles)
	newEntries := make([]DictEntry, 0, oldNoFiles)
	newAddressKeys := make(map[string]struct{}, oldNoFiles)
	for _, oldAddr := range oldAddresses {
		addrKey := addressKey(oldAddr)
		cipherValue, ok := csp.Dict[addrKey]
		if !ok {
			return nil, fmt.Errorf("missing Dict entry at address %s", addrKey)
		}
		plainValue, err := client.SKE.Dec(client.Keys.KSKE, cipherValue)
		if err != nil {
			return nil, fmt.Errorf("SKE.Dec Dict value at address %s: %w", addrKey, err)
		}
		fileID, _, err := decodeIndexValue(plainValue, oldAddr)
		if err != nil {
			return nil, fmt.Errorf("decode Dict value at address %s: %w", addrKey, err)
		}
		if client.ToDelete[fileID] {
			continue
		}

		newPos := uint64(len(liveIDs) + 1)
		newAddr := addressFor(newKw, newPos)
		newAddrKey := addressKey(newAddr)
		if _, duplicate := newAddressKeys[newAddrKey]; duplicate {
			return nil, fmt.Errorf("duplicate refreshed address %s", newAddrKey)
		}
		newAddressKeys[newAddrKey] = struct{}{}
		if _, exists := csp.Dict[newAddrKey]; exists {
			if _, oldRow := oldAddressKeys[newAddrKey]; !oldRow {
				return nil, fmt.Errorf("dictionary address collision during refresh for %s", newAddrKey)
			}
		}

		newValue, err := client.SKE.Enc(client.Keys.KSKE, encodeIndexValue(newAddr, fileID, newPos))
		if err != nil {
			return nil, fmt.Errorf("SKE.Enc refreshed Dict value: %w", err)
		}
		liveIDs = append(liveIDs, fileID)
		newEntries = append(newEntries, DictEntry{Address: newAddr, Value: newValue})
	}

	var ciphertexts map[FileID][]byte
	if includeCiphertexts {
		ciphertexts = make(map[FileID][]byte, len(liveIDs))
		for _, fileID := range liveIDs {
			cipherFile, ok := csp.Ciphertexts[fileID]
			if !ok {
				return nil, fmt.Errorf("missing encrypted file for %s", fileID)
			}
			ciphertexts[fileID] = cloneBytes(cipherFile)
		}
	}

	// Commit CSP and TA state only after every decrypt, re-encrypt, collision,
	// and ciphertext lookup check succeeded.
	for _, oldAddr := range oldAddresses {
		delete(csp.Dict, addressKey(oldAddr))
	}
	for _, entry := range newEntries {
		csp.Dict[addressKey(entry.Address)] = cloneBytes(entry.Value)
	}
	client.NoSearch[stateKey] = oldNoSearch + 1
	client.NoFiles[stateKey] = uint64(len(liveIDs))

	return &SearchResult{FileIDs: liveIDs, Ciphertexts: ciphertexts}, nil
}

// SearchParallel executes the same workflow as Search, but decrypts the current
// Dict row and encrypts the refreshed row with a worker pool. The SKE
// implementation must allow concurrent Enc and Dec calls with the same key.
func SearchParallel(client *ClientState, csp *CSPState, keyword Keyword, workers int) (*SearchResult, error) {
	if err := validateStates(client, csp); err != nil {
		return nil, err
	}
	if CanonicalizeKeyword(string(keyword)) == "" {
		return nil, errors.New("keyword canonicalizes to empty")
	}

	keywordHash := HashKeyword(keyword)
	stateKey := keywordMapKey(keywordHash)
	oldNoSearch := client.NoSearch[stateKey]
	oldNoFiles := client.NoFiles[stateKey]

	oldKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch)
	newKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch+1)

	oldAddresses := make([][]byte, 0, oldNoFiles)
	oldAddressKeys := make(map[string]struct{}, oldNoFiles)
	decryptJobs := make([]cryptJob, 0, oldNoFiles)
	for i := uint64(1); i <= oldNoFiles; i++ {
		oldAddr := addressFor(oldKw, i)
		addrKey := addressKey(oldAddr)
		cipherValue, ok := csp.Dict[addrKey]
		if !ok {
			return nil, fmt.Errorf("missing Dict entry at address %s", addrKey)
		}
		oldAddresses = append(oldAddresses, oldAddr)
		oldAddressKeys[addrKey] = struct{}{}
		decryptJobs = append(decryptJobs, cryptJob{id: len(decryptJobs), input: cloneBytes(cipherValue)})
	}

	plainValues, err := decryptJobsParallel(client.SKE, client.Keys.KSKE, decryptJobs, workers)
	if err != nil {
		return nil, fmt.Errorf("SKE.Dec Dict values: %w", err)
	}

	liveIDs := make([]FileID, 0, oldNoFiles)
	newEntries := make([]DictEntry, 0, oldNoFiles)
	newAddressKeys := make(map[string]struct{}, oldNoFiles)
	encryptJobs := make([]cryptJob, 0, oldNoFiles)
	for i, oldAddr := range oldAddresses {
		addrKey := addressKey(oldAddr)
		fileID, _, err := decodeIndexValue(plainValues[i], oldAddr)
		if err != nil {
			return nil, fmt.Errorf("decode Dict value at address %s: %w", addrKey, err)
		}
		if client.ToDelete[fileID] {
			continue
		}

		newPos := uint64(len(liveIDs) + 1)
		newAddr := addressFor(newKw, newPos)
		newAddrKey := addressKey(newAddr)
		if _, duplicate := newAddressKeys[newAddrKey]; duplicate {
			return nil, fmt.Errorf("duplicate refreshed address %s", newAddrKey)
		}
		newAddressKeys[newAddrKey] = struct{}{}
		if _, exists := csp.Dict[newAddrKey]; exists {
			if _, oldRow := oldAddressKeys[newAddrKey]; !oldRow {
				return nil, fmt.Errorf("dictionary address collision during refresh for %s", newAddrKey)
			}
		}

		jobID := len(encryptJobs)
		encryptJobs = append(encryptJobs, cryptJob{id: jobID, input: encodeIndexValue(newAddr, fileID, newPos)})
		liveIDs = append(liveIDs, fileID)
		newEntries = append(newEntries, DictEntry{Address: newAddr})
	}

	newValues, err := encryptJobsParallel(client.SKE, client.Keys.KSKE, encryptJobs, workers)
	if err != nil {
		return nil, fmt.Errorf("SKE.Enc refreshed Dict values: %w", err)
	}
	for i := range newEntries {
		newEntries[i].Value = newValues[i]
	}

	ciphertexts := make(map[FileID][]byte, len(liveIDs))
	for _, fileID := range liveIDs {
		cipherFile, ok := csp.Ciphertexts[fileID]
		if !ok {
			return nil, fmt.Errorf("missing encrypted file for %s", fileID)
		}
		ciphertexts[fileID] = cloneBytes(cipherFile)
	}

	for _, oldAddr := range oldAddresses {
		delete(csp.Dict, addressKey(oldAddr))
	}
	for _, entry := range newEntries {
		csp.Dict[addressKey(entry.Address)] = cloneBytes(entry.Value)
	}
	client.NoSearch[stateKey] = oldNoSearch + 1
	client.NoFiles[stateKey] = uint64(len(liveIDs))

	return &SearchResult{FileIDs: liveIDs, Ciphertexts: ciphertexts}, nil
}

// DecryptFile decrypts a file ciphertext returned by Search or stored in CSPState.
func DecryptFile(client *ClientState, fileID FileID, ciphertext []byte) ([]byte, error) {
	if client == nil || client.Keys == nil {
		return nil, errors.New("nil client state")
	}
	if err := ensureClientSKE(client); err != nil {
		return nil, err
	}
	plainEnvelope, err := client.SKE.Dec(client.Keys.KSKE, ciphertext)
	if err != nil {
		return nil, err
	}
	return decodeFileValue(plainEnvelope, fileID)
}

// DecryptCiphertext is an alias for DecryptFile.
func DecryptCiphertext(client *ClientState, fileID FileID, ciphertext []byte) ([]byte, error) {
	return DecryptFile(client, fileID, ciphertext)
}

// BuildSearchToken constructs the paper-style token without mutating the CSP.
// Search is usually easier and safer because it performs the whole transaction.
func BuildSearchToken(client *ClientState, keyword Keyword) (*SearchToken, error) {
	if client == nil || client.Keys == nil {
		return nil, errors.New("nil client state")
	}
	if CanonicalizeKeyword(string(keyword)) == "" {
		return nil, errors.New("keyword canonicalizes to empty")
	}
	keywordHash := HashKeyword(keyword)
	stateKey := keywordMapKey(keywordHash)
	oldNoSearch := client.NoSearch[stateKey]
	oldNoFiles := client.NoFiles[stateKey]
	oldKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch)
	newKw := keywordKey(client.Keys.KG, keywordHash, oldNoSearch+1)
	updates := make([][]byte, 0, oldNoFiles)
	for i := uint64(1); i <= oldNoFiles; i++ {
		updates = append(updates, addressFor(newKw, i))
	}
	return &SearchToken{Kw: oldKw, NumFiles: oldNoFiles, Updates: updates}, nil
}

// ExecuteSearchToken is the CSP-side lookup for a SearchToken. It returns the
// encrypted Dict values from the current epoch but does not mutate the CSP.
func ExecuteSearchToken(csp *CSPState, token *SearchToken) ([][]byte, error) {
	if csp == nil {
		return nil, errors.New("nil CSP state")
	}
	if token == nil {
		return nil, errors.New("nil search token")
	}
	values := make([][]byte, 0, token.NumFiles)
	for i := uint64(1); i <= token.NumFiles; i++ {
		addr := addressFor(token.Kw, i)
		value, ok := csp.Dict[addressKey(addr)]
		if !ok {
			return nil, fmt.Errorf("missing Dict entry at address %x", addr)
		}
		values = append(values, cloneBytes(value))
	}
	return values, nil
}

func validateStates(client *ClientState, csp *CSPState) error {
	if client == nil {
		return errors.New("nil client state")
	}
	if client.Keys == nil {
		return errors.New("nil key material")
	}
	if len(client.Keys.KG) == 0 {
		return errors.New("empty KG")
	}
	if err := ensureClientSKE(client); err != nil {
		return err
	}
	if client.NoFiles == nil {
		client.NoFiles = make(map[string]uint64)
	}
	if client.NoSearch == nil {
		client.NoSearch = make(map[string]uint64)
	}
	if client.ToDelete == nil {
		client.ToDelete = make(map[FileID]bool)
	}
	if csp == nil {
		return errors.New("nil CSP state")
	}
	if csp.Dict == nil {
		csp.Dict = make(map[string][]byte)
	}
	if csp.Ciphertexts == nil {
		csp.Ciphertexts = make(map[FileID][]byte)
	}
	return nil
}

func uniqueKeywordHashes(keywords []Keyword) [][]byte {
	seen := make(map[string]struct{}, len(keywords))
	out := make([][]byte, 0, len(keywords))
	for _, keyword := range keywords {
		canonical := CanonicalizeKeyword(string(keyword))
		if canonical == "" {
			continue
		}
		hash := Hash([]byte(canonical))
		key := keywordMapKey(hash)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, hash)
	}
	return out
}

func ensureClientSKE(client *ClientState) error {
	if client == nil || client.Keys == nil {
		return errors.New("nil client state")
	}
	if client.SKE == nil {
		ske, err := BuiltinSKE(client.Keys.SKEScheme)
		if err != nil {
			return err
		}
		client.SKE = ske
	}
	if err := validateSKE(client.SKE, client.Keys.KSKE); err != nil {
		return fmt.Errorf("KSKE: %w", err)
	}
	if client.Keys.SKEScheme == "" {
		client.Keys.SKEScheme = schemeIDOf(client.SKE)
	}
	return nil
}
