package ntl

import (
	"encoding/hex"
	"testing"
)

func TestSetupSearchDecrypt(t *testing.T) {
	client, csp, err := Setup(map[FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "delta",
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d alpha hits, want 2: %+v", len(result.FileIDs), result.FileIDs)
	}
	for _, id := range result.FileIDs {
		pt, err := DecryptFile(client, id, result.Ciphertexts[id])
		if err != nil {
			t.Fatalf("decrypt %s: %v", id, err)
		}
		if len(pt) == 0 {
			t.Fatalf("empty plaintext for %s", id)
		}
	}
}

func TestLazyDeleteAndCompaction(t *testing.T) {
	client, csp, err := Setup(map[FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := DeleteFile(client, "f1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search after delete: %v", err)
	}
	if len(result.FileIDs) != 1 || result.FileIDs[0] != "f2" {
		t.Fatalf("unexpected hits after delete: %+v", result.FileIDs)
	}
	stateKey := KeywordStateKey("alpha")
	if client.NoFiles[stateKey] != 1 {
		t.Fatalf("NoFiles was not compacted: got %d", client.NoFiles[stateKey])
	}
	pt, err := DecryptCiphertext(client, "f2", result.Ciphertexts["f2"])
	if err != nil {
		t.Fatalf("decrypt f2: %v", err)
	}
	if string(pt) != "alpha gamma" {
		t.Fatalf("bad plaintext: %q", pt)
	}
}

func TestAddAfterSearchUsesCurrentEpoch(t *testing.T) {
	client, csp, err := Setup(map[FileID]string{
		"f1": "alpha beta",
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, err := Search(client, csp, "alpha"); err != nil {
		t.Fatalf("initial search: %v", err)
	}
	if err := AddFileBytes(client, csp, "f2", []byte("alpha gamma"), []Keyword{"alpha", "gamma"}); err != nil {
		t.Fatalf("add: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search after add: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d alpha hits, want 2: %+v", len(result.FileIDs), result.FileIDs)
	}
}

func TestEmptySearchAdvancesEpoch(t *testing.T) {
	client, err := NewClientState()
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	csp := NewCSPState()
	if _, err := Search(client, csp, "missing"); err != nil {
		t.Fatalf("empty search: %v", err)
	}
	stateKey := KeywordStateKey("missing")
	if client.NoSearch[stateKey] != 1 {
		t.Fatalf("empty search did not advance epoch: %d", client.NoSearch[stateKey])
	}
	if err := AddFile(client, csp, "f1", "missing later"); err != nil {
		t.Fatalf("add after empty search: %v", err)
	}
	result, err := Search(client, csp, "missing")
	if err != nil {
		t.Fatalf("search after add: %v", err)
	}
	if len(result.FileIDs) != 1 || result.FileIDs[0] != "f1" {
		t.Fatalf("bad hits: %+v", result.FileIDs)
	}
}

func TestDictValueAADDetectsMovedEntry(t *testing.T) {
	client, csp, err := Setup(map[FileID]string{
		"f1": "alpha",
		"f2": "alpha",
	})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	stateKey := KeywordStateKey("alpha")
	hw, err := hex.DecodeString(stateKey)
	if err != nil {
		t.Fatalf("decode state key: %v", err)
	}
	kw := keywordKey(client.Keys.KG, hw, client.NoSearch[stateKey])
	addr1 := addressKey(addressFor(kw, 1))
	addr2 := addressKey(addressFor(kw, 2))
	csp.Dict[addr1], csp.Dict[addr2] = csp.Dict[addr2], csp.Dict[addr1]
	if _, err := Search(client, csp, "alpha"); err == nil {
		t.Fatal("search succeeded after moving Dict values")
	}
}

func TestAddWithExplicitKeywordsDeduplicates(t *testing.T) {
	keys, err := NewKeyMaterial()
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	client, err := NewClientStateFromKeys(keys)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	csp := NewCSPState()
	if err := AddFileBytes(client, csp, "f1", []byte("payload"), []Keyword{"Tag", "tag", "Other"}); err != nil {
		t.Fatalf("add: %v", err)
	}
	if client.NoFiles[KeywordStateKey("tag")] != 1 {
		t.Fatalf("keyword dedup failed")
	}
	if client.NoFiles[KeywordStateKey("other")] != 1 {
		t.Fatalf("missing other keyword")
	}
}

func TestHMACPRFIsNotInvertible(t *testing.T) {
	iprf, err := NewIPRF([]byte("test-key"))
	if err != nil {
		t.Fatalf("iprf: %v", err)
	}
	out := iprf.G([]byte("x"))
	if len(out) != 32 {
		t.Fatalf("bad PRF output length: %d", len(out))
	}
	if _, err := iprf.GInverse(out); err != ErrNotInvertible {
		t.Fatalf("GInverse error = %v, want ErrNotInvertible", err)
	}
}

type xorTestSKE struct{}

func (xorTestSKE) Gen() ([]byte, error) { return []byte{0xa7}, nil }

func (xorTestSKE) Enc(key []byte, plaintext []byte) ([]byte, error) {
	out := make([]byte, len(plaintext)+1)
	out[0] = 0x99
	for i, b := range plaintext {
		out[i+1] = b ^ key[i%len(key)]
	}
	return out, nil
}

func (xorTestSKE) Dec(key []byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || ciphertext[0] != 0x99 {
		return nil, ErrNotInvertible
	}
	out := make([]byte, len(ciphertext)-1)
	for i, b := range ciphertext[1:] {
		out[i] = b ^ key[i%len(key)]
	}
	return out, nil
}

func TestSetupWithSKEParallelSearchDecrypt(t *testing.T) {
	client, csp, err := SetupWithSKEParallel(map[FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "delta",
		"f4": "alpha beta gamma",
	}, xorTestSKE{}, 3)
	if err != nil {
		t.Fatalf("parallel setup with custom SKE: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search after parallel setup: %v", err)
	}
	if len(result.FileIDs) != 3 {
		t.Fatalf("got %d alpha hits, want 3: %+v", len(result.FileIDs), result.FileIDs)
	}
	for _, id := range result.FileIDs {
		pt, err := DecryptFile(client, id, result.Ciphertexts[id])
		if err != nil {
			t.Fatalf("decrypt %s after parallel setup: %v", id, err)
		}
		if len(pt) == 0 {
			t.Fatalf("empty plaintext for %s", id)
		}
	}
}

func TestAddFileParallelSearchDecrypt(t *testing.T) {
	client, csp, err := SetupWithSKE(map[FileID]string{
		"f1": "alpha beta",
	}, xorTestSKE{})
	if err != nil {
		t.Fatalf("setup with custom SKE: %v", err)
	}
	if err := AddFileParallel(client, csp, "f2", "alpha gamma", 2); err != nil {
		t.Fatalf("parallel add: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search after parallel add: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d alpha hits, want 2: %+v", len(result.FileIDs), result.FileIDs)
	}
	pt, err := DecryptFile(client, "f2", result.Ciphertexts["f2"])
	if err != nil {
		t.Fatalf("decrypt f2 after parallel add: %v", err)
	}
	if string(pt) != "alpha gamma" {
		t.Fatalf("bad plaintext after parallel add: %q", pt)
	}
}

func TestSearchParallelCompactsAndDecrypts(t *testing.T) {
	client, csp, err := SetupWithSKE(map[FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "alpha delta",
	}, xorTestSKE{})
	if err != nil {
		t.Fatalf("setup with custom SKE: %v", err)
	}
	if err := DeleteFile(client, "f2"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	result, err := SearchParallel(client, csp, "alpha", 2)
	if err != nil {
		t.Fatalf("parallel search: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d alpha hits, want 2: %+v", len(result.FileIDs), result.FileIDs)
	}
	stateKey := KeywordStateKey("alpha")
	if client.NoFiles[stateKey] != 2 {
		t.Fatalf("NoFiles was not compacted: got %d", client.NoFiles[stateKey])
	}
	for _, id := range result.FileIDs {
		if id == "f2" {
			t.Fatalf("deleted file returned in parallel search: %+v", result.FileIDs)
		}
		pt, err := DecryptFile(client, id, result.Ciphertexts[id])
		if err != nil {
			t.Fatalf("decrypt %s after parallel search: %v", id, err)
		}
		if len(pt) == 0 {
			t.Fatalf("empty plaintext for %s", id)
		}
	}
}

func TestCustomSKEWithOnlyGenEncDec(t *testing.T) {
	client, csp, err := SetupWithSKE(map[FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
	}, xorTestSKE{})
	if err != nil {
		t.Fatalf("setup with custom SKE: %v", err)
	}
	result, err := Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search with custom SKE: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d alpha hits, want 2", len(result.FileIDs))
	}
	pt, err := DecryptFile(client, "f1", result.Ciphertexts["f1"])
	if err != nil {
		t.Fatalf("decrypt with custom SKE: %v", err)
	}
	if string(pt) != "alpha beta" {
		t.Fatalf("bad plaintext: %q", pt)
	}
}
