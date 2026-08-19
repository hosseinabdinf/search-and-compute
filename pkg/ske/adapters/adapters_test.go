package adapters

import (
	"bytes"
	"github.com/hosseinabdinf/sac/pkg/ske/hera"
	"github.com/hosseinabdinf/sac/pkg/ske/pasta"
	"github.com/hosseinabdinf/sac/pkg/ske/pasta2"
	"github.com/hosseinabdinf/sac/pkg/ske/rasta"
	"github.com/hosseinabdinf/sac/pkg/ske/rubato"
	"testing"

	"github.com/hosseinabdinf/sac/pkg/ntl"
)

func TestRTFHeraSKERoundTrip(t *testing.T) {
	checkRoundTrip(t, RTFHeraSKE{Params: hera.Hera4Params2516})
}

func TestRTFPastaSKERoundTrip(t *testing.T) {
	checkRoundTrip(t, RTFPastaSKE{Params: pasta.Pasta4Param1614})
}

func TestRTFPasta2SKERoundTrip(t *testing.T) {
	checkRoundTrip(t, RTFPasta2SKE{Params: pasta2.Pasta4Param1614})
}

func TestRTFRubatoSKERoundTrip(t *testing.T) {
	checkRoundTrip(t, RTFRubatoSKE{Params: noNoiseRubatoParams()})
}

func TestRTFRastaSKERoundTrip(t *testing.T) {
	checkRoundTrip(t, RTFRastaSKE{Params: rasta.Rasta6Param351})
}

func TestRTFHeraSKEWithNTL(t *testing.T) {
	checkNTLFlow(t, RTFHeraSKE{Params: hera.Hera4Params2516})
}

func TestRTFPastaSKEWithNTL(t *testing.T) {
	checkNTLFlow(t, RTFPastaSKE{Params: pasta.Pasta4Param1614})
}

func TestRTFPasta2SKEWithNTL(t *testing.T) {
	checkNTLFlow(t, RTFPasta2SKE{Params: pasta2.Pasta4Param1614})
}

func TestRTFRubatoSKEWithNTL(t *testing.T) {
	checkNTLFlow(t, RTFRubatoSKE{Params: noNoiseRubatoParams()})
}

func TestRTFRastaSKEWithNTL(t *testing.T) {
	checkNTLFlow(t, RTFRastaSKE{Params: rasta.Rasta6Param351})
}

func TestRTFHeraSKEWithNTLParallelSearch(t *testing.T) {
	checkNTLParallelSearch(t, RTFHeraSKE{Params: hera.Hera4Params2516})
}

func TestRTFPastaSKEWithNTLParallelSearch(t *testing.T) {
	checkNTLParallelSearch(t, RTFPastaSKE{Params: pasta.Pasta4Param1614})
}

func TestRTFPasta2SKEWithNTLParallelSearch(t *testing.T) {
	checkNTLParallelSearch(t, RTFPasta2SKE{Params: pasta2.Pasta4Param1614})
}

func TestRTFRubatoSKEWithNTLParallelSearch(t *testing.T) {
	checkNTLParallelSearch(t, RTFRubatoSKE{Params: noNoiseRubatoParams()})
}

func TestRTFRastaSKEWithNTLParallelSearch(t *testing.T) {
	checkNTLParallelSearch(t, RTFRastaSKE{Params: rasta.Rasta6Param351})
}

func TestRTFRubatoSKERejectsNoisyParams(t *testing.T) {
	if _, err := (RTFRubatoSKE{Params: rubato.Rubato2Param2516}).Gen(); err == nil {
		t.Fatal("noisy Rubato params accepted")
	}
}

func checkRoundTrip(t *testing.T, scheme ntl.SKE) {
	t.Helper()
	key, err := scheme.Gen()
	if err != nil {
		t.Fatalf("Gen: %v", err)
	}
	plaintext := []byte("alpha beta gamma")
	ciphertext, err := scheme.Enc(key, plaintext)
	if err != nil {
		t.Fatalf("Enc: %v", err)
	}
	decrypted, err := scheme.Dec(key, ciphertext)
	if err != nil {
		t.Fatalf("Dec: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("bad plaintext: got %q, want %q", decrypted, plaintext)
	}
}

func checkNTLFlow(t *testing.T, scheme ntl.SKE) {
	t.Helper()
	client, csp, err := ntl.SetupWithSKE(map[ntl.FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "delta",
	}, scheme)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	result, err := ntl.Search(client, csp, "alpha")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d hits, want 2", len(result.FileIDs))
	}
	for _, fileID := range result.FileIDs {
		plaintext, err := ntl.DecryptFile(client, fileID, result.Ciphertexts[fileID])
		if err != nil {
			t.Fatalf("decrypt %s: %v", fileID, err)
		}
		if len(plaintext) == 0 {
			t.Fatalf("empty plaintext for %s", fileID)
		}
	}
}

func checkNTLParallelSearch(t *testing.T, scheme ntl.SKE) {
	t.Helper()
	client, csp, err := ntl.SetupWithSKEParallel(map[ntl.FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "alpha delta",
		"f4": "epsilon",
	}, scheme, 2)
	if err != nil {
		t.Fatalf("parallel setup: %v", err)
	}
	if err := ntl.DeleteFile(client, "f2"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	result, err := ntl.SearchParallel(client, csp, "alpha", 2)
	if err != nil {
		t.Fatalf("parallel search: %v", err)
	}
	if len(result.FileIDs) != 2 {
		t.Fatalf("got %d hits, want 2", len(result.FileIDs))
	}
	for _, fileID := range result.FileIDs {
		if fileID == "f2" {
			t.Fatalf("deleted file returned")
		}
		plaintext, err := ntl.DecryptFile(client, fileID, result.Ciphertexts[fileID])
		if err != nil {
			t.Fatalf("decrypt %s: %v", fileID, err)
		}
		if len(plaintext) == 0 {
			t.Fatalf("empty plaintext for %s", fileID)
		}
	}
}

func noNoiseRubatoParams() rubato.Parameter {
	params := rubato.Rubato2Param2516
	params.Sigma = 0
	return params
}
