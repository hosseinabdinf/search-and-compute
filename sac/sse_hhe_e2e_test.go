package sac

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	HeraHHE "github.com/hosseinabdinf/sac/pkg/hhe/hera"
	RubatoHHE "github.com/hosseinabdinf/sac/pkg/hhe/rubato"
	"github.com/hosseinabdinf/sac/pkg/ntl"
	"github.com/hosseinabdinf/sac/pkg/ske"
	searchaesctr "github.com/hosseinabdinf/sac/pkg/ske/aes_ctr"
	symhera "github.com/hosseinabdinf/sac/pkg/ske/hera"
	symrubato "github.com/hosseinabdinf/sac/pkg/ske/rubato"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
)

type storedHeraPayload struct {
	nonce      []byte
	ciphertext ske.Ciphertext
}

type storedRubatoPayload struct {
	nonce      []byte
	ciphertext []uint64
}

type sseHHEQueryTimings struct {
	search, keyEncrypt, transcipher, decrypt time.Duration
}

type sseHHEQueryTransfer struct {
	hheKeyBytes int
	resultBytes int
}

type sseHHEE2EResult struct {
	scheme                                         string
	dataset                                        string
	objects                                        int
	searchMs, keyEncryptMs, transcipherMs          float64
	decryptMs, totalMs, heapKB, matchedHandles     float64
	hheSelected                                    float64
	clientStorageKB, serverStorageKB, c2sKB, s2cKB float64
	totalCommKB                                    float64
}

type sseHHEE2EResultCollector struct {
	results map[string]sseHHEE2EResult
	order   []string
}

func newSSEHHEE2EResultCollector() *sseHHEE2EResultCollector {
	return &sseHHEE2EResultCollector{results: make(map[string]sseHHEE2EResult)}
}

func (c *sseHHEE2EResultCollector) add(result sseHHEE2EResult) {
	key := result.scheme + "/" + result.dataset
	if _, exists := c.results[key]; !exists {
		c.order = append(c.order, key)
	}
	c.results[key] = result
}

func (c *sseHHEE2EResultCollector) printLaTeX(b *testing.B, outputPath string) {
	b.Helper()
	var table strings.Builder
	table.WriteString("% Requires: \\usepackage{booktabs,siunitx,graphicx}\n")
	table.WriteString("% Timings cover the online query after AES-CTR SSE and HHE ingestion.\n")
	table.WriteString("% Communication: token + HHE key (c2s); index hits + selected payloads + HE result (s2c).\n\n")
	table.WriteString("\\begin{table}[htbp]\n  \\centering\n")
	table.WriteString("  \\caption{AES-CTR SSE and HHE end-to-end online-query benchmark}\\label{tab:sse-hhe-e2e}\n")
	table.WriteString("  \\resizebox{\\textwidth}{!}{%\n")
	table.WriteString("  \\begin{tabular}{llSSSSSSSSSSSSSS}\n  \\toprule\n")
	table.WriteString("  {HHE} & {Dataset} & {Objects} & {SSE Search (ms)} & {Key Enc. (ms)} & {Transcipher (ms)} & {Decrypt (ms)} & {Total (ms)} & {Heap (KB/op)} & {Matches/op} & {HHE Selected/op} & {Client Str. (KB)} & {Server Str. (KB)} & {c2s (KB)} & {s2c (KB)} & {Total Comm. (KB)} \\\\\n")
	table.WriteString("  \\midrule\n")
	for _, key := range c.order {
		result := c.results[key]
		table.WriteString(fmt.Sprintf("  %s & %s & %d & %.2f & %.2f & %.2f & %.2f & %.2f & %.2f & %.0f & %.0f & %.2f & %.2f & %.2f & %.2f & %.2f \\\\\n",
			escapeLaTeX(result.scheme), escapeLaTeX(result.dataset), result.objects, result.searchMs, result.keyEncryptMs, result.transcipherMs,
			result.decryptMs, result.totalMs, result.heapKB, result.matchedHandles, result.hheSelected,
			result.clientStorageKB, result.serverStorageKB, result.c2sKB, result.s2cKB, result.totalCommKB))
	}
	table.WriteString("  \\bottomrule\n  \\end{tabular}\n  }% end resizebox\n\\end{table}\n")

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		b.Fatalf("create LaTeX output directory: %v", err)
	}
	if err := os.WriteFile(outputPath, []byte(table.String()), 0o644); err != nil {
		b.Fatalf("write LaTeX table %s: %v", outputPath, err)
	}
	b.Log("\n" + table.String())
	b.Logf("wrote LaTeX table: %s", outputPath)
}

type sseHeraFixture struct {
	client   *ntl.ClientState
	server   *ntl.CSPState
	payloads map[ntl.FileID]storedHeraPayload
	selected ntl.FileID
	hhe      *HeraHHE.Hera
	hheKey   ske.Key
}

type sseRubatoFixture struct {
	client   *ntl.ClientState
	server   *ntl.CSPState
	payloads map[ntl.FileID]storedRubatoPayload
	selected ntl.FileID
	hhe      *RubatoHHE.Rubato
	hheKey   []uint64
}

type e2eRecord struct {
	handle   ntl.FileID
	payload  ske.Plaintext
	keywords []ntl.Keyword
	nonce    []byte
}

const e2eQueryKeyword ntl.Keyword = "common"

func newE2ERecords(objects int) []e2eRecord {
	records := make([]e2eRecord, objects)
	for i := range records {
		nonce := make([]byte, ske.NonceSize)
		binary.BigEndian.PutUint64(nonce, uint64(i+1))
		records[i] = e2eRecord{
			handle:   ntl.FileID(fmt.Sprintf("object-%06d", i)),
			payload:  ske.Plaintext{uint64(i + 1), uint64(i + 2), uint64(i + 3), uint64(i + 4)},
			keywords: []ntl.Keyword{e2eQueryKeyword, ntl.Keyword(fmt.Sprintf("tag-%06d", i))},
			nonce:    nonce,
		}
	}
	return records
}

// newAESCtrSSE creates the encrypted keyword index. Its key is independent of
// the HHE payload key held by each fixture.
func newAESCtrSSE(records []e2eRecord) (*ntl.ClientState, *ntl.CSPState, error) {
	indexSKE, err := searchaesctr.NewAESCTR(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create AES-CTR index SKE: %w", err)
	}
	client, err := ntl.NewClientStateWithSKE(indexSKE)
	if err != nil {
		return nil, nil, fmt.Errorf("create AES-CTR SSE client: %w", err)
	}
	server := ntl.NewCSPState()
	for _, record := range records {
		if err := ntl.AddHandle(client, server, record.handle, record.keywords); err != nil {
			return nil, nil, fmt.Errorf("index %q: %w", record.handle, err)
		}
	}
	return client, server, nil
}

func newSSEHeraFixture(objects int) (*sseHeraFixture, error) {
	records := newE2ERecords(objects)
	client, server, err := newAESCtrSSE(records)
	if err != nil {
		return nil, err
	}
	params := symhera.Hera5Params2816
	key := symhera.GenerateSymKey(params)
	encryptor := symhera.NewHera(key, params).NewEncryptor()
	payloads := make(map[ntl.FileID]storedHeraPayload, len(records))
	for _, record := range records {
		payloads[record.handle] = storedHeraPayload{record.nonce, encryptor.EncryptWithNonce(record.payload, record.nonce)}
	}
	hhe, err := HeraHHE.NewHera(HeraHHE.Config{Preset: HeraHHE.Hera128AF, BGVLogN: 15, SymmetricParams: params})
	if err != nil {
		return nil, fmt.Errorf("create Hera HHE runtime: %w", err)
	}
	return &sseHeraFixture{client, server, payloads, records[0].handle, hhe, key}, nil
}

func newSSERubatoFixture(objects int) (*sseRubatoFixture, error) {
	records := newE2ERecords(objects)
	client, server, err := newAESCtrSSE(records)
	if err != nil {
		return nil, err
	}
	params := symrubato.Parameter{
		//LogN:      symrubato.Rubato2Param2516.GetLogN(),
		LogN:      14,
		BlockSize: symrubato.Rubato2Param2516.GetBlockSize(),
		Modulus:   symrubato.Rubato2Param2516.GetModulus(),
		Rounds:    symrubato.Rubato2Param2516.GetRounds(),
		Sigma:     0.09168,
	}
	key := symrubato.GenerateSymKey(params)
	encryptor := symrubato.NewRubato(key, params).NewEncryptor()
	payloads := make(map[ntl.FileID]storedRubatoPayload, len(records))
	for _, record := range records {
		payloads[record.handle] = storedRubatoPayload{record.nonce, encryptor.EncryptWithNonce(record.payload, record.nonce)}
	}
	hhe, err := RubatoHHE.NewRubato(RubatoHHE.Config{Preset: RubatoHHE.Rubato128S, BGVLogN: 14, SymmetricParams: params})
	if err != nil {
		return nil, fmt.Errorf("create Rubato HHE runtime: %w", err)
	}
	return &sseRubatoFixture{client, server, payloads, records[0].handle, hhe, key}, nil
}

func (f *sseHeraFixture) runQuery() ([]uint64, int, sseHHEQueryTimings, sseHHEQueryTransfer, error) {
	var timings sseHHEQueryTimings
	var transfer sseHHEQueryTransfer
	started := time.Now()
	handles, err := ntl.SearchHandles(f.client, f.server, e2eQueryKeyword)
	timings.search = time.Since(started)
	if err != nil {
		return nil, 0, timings, transfer, fmt.Errorf("AES-CTR SSE search: %w", err)
	}
	if len(handles) == 0 {
		return nil, 0, timings, transfer, fmt.Errorf("AES-CTR SSE search returned no handles")
	}

	started = time.Now()
	if err := f.hhe.EncryptSymmetricKey(f.hheKey); err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("encrypt Hera key: %w", err)
	}
	timings.keyEncrypt = time.Since(started)
	transfer.hheKeyBytes = ciphertextSliceSize(f.hhe.KeyEncrypted())

	var aggregate []*rlwe.Ciphertext
	transcipherStarted := time.Now()
	selectedHandle := handles[0]
	payload, ok := f.payloads[selectedHandle]
	if !ok {
		return nil, len(handles), timings, transfer, fmt.Errorf("selected Hera payload %q missing", selectedHandle)
	}
	ciphertexts, err := f.hhe.TranscipherSymCiphertext(payload.ciphertext, payload.nonce)
	if err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("transcipher Hera payload %q: %w", selectedHandle, err)
	}
	aggregate = ciphertexts
	timings.transcipher = time.Since(transcipherStarted)

	started = time.Now()
	result, err := f.hhe.Decrypt(aggregate, 4)
	timings.decrypt = time.Since(started)
	if err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("decrypt Hera result: %w", err)
	}
	transfer.resultBytes = ciphertextSliceSize(aggregate)
	return result, len(handles), timings, transfer, nil
}

func (f *sseRubatoFixture) runQuery() ([]uint64, int, sseHHEQueryTimings, sseHHEQueryTransfer, error) {
	var timings sseHHEQueryTimings
	var transfer sseHHEQueryTransfer
	started := time.Now()
	handles, err := ntl.SearchHandles(f.client, f.server, e2eQueryKeyword)
	timings.search = time.Since(started)
	if err != nil {
		return nil, 0, timings, transfer, fmt.Errorf("AES-CTR SSE search: %w", err)
	}
	if len(handles) == 0 {
		return nil, 0, timings, transfer, fmt.Errorf("AES-CTR SSE search returned no handles")
	}

	started = time.Now()
	if err := f.hhe.EncryptSymmetricKey(f.hheKey); err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("encrypt Rubato key: %w", err)
	}
	timings.keyEncrypt = time.Since(started)
	transfer.hheKeyBytes = ciphertextSliceSize(f.hhe.KeyEncrypted())

	var aggregate []*rlwe.Ciphertext
	transcipherStarted := time.Now()
	selectedHandle := handles[0]
	payload, ok := f.payloads[selectedHandle]
	if !ok {
		return nil, len(handles), timings, transfer, fmt.Errorf("selected Rubato payload %q missing", selectedHandle)
	}
	ciphertexts, err := f.hhe.TranscipherSymCiphertext(payload.ciphertext, payload.nonce)
	if err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("transcipher Rubato payload %q: %w", selectedHandle, err)
	}
	aggregate = ciphertexts
	timings.transcipher = time.Since(transcipherStarted)

	started = time.Now()
	result, err := f.hhe.Decrypt(aggregate, 4)
	timings.decrypt = time.Since(started)
	if err != nil {
		return nil, len(handles), timings, transfer, fmt.Errorf("decrypt Rubato result: %w", err)
	}
	transfer.resultBytes = ciphertextSliceSize(aggregate)
	return result, len(handles), timings, transfer, nil
}

type sseHHEOverheads struct {
	clientStorageB  int
	serverStorageB  int
	clientToServerB int
	serverToClientB int
}

func searchTransferBytes(client *ntl.ClientState, server *ntl.CSPState) (int, int, error) {
	token, err := ntl.BuildSearchToken(client, e2eQueryKeyword)
	if err != nil {
		return 0, 0, fmt.Errorf("build SSE transfer token: %w", err)
	}
	values, err := ntl.ExecuteSearchToken(server, token)
	if err != nil {
		return 0, 0, fmt.Errorf("read SSE transfer results: %w", err)
	}
	return searchTokenBytes(token), encryptedDictValuesBytes(values), nil
}

func heraPayloadBytes(payloads map[ntl.FileID]storedHeraPayload, selected ntl.FileID, selectedOnly bool) int {
	total := 0
	for handle, payload := range payloads {
		if selectedOnly && handle != selected {
			continue
		}
		total += len(handle) + len(payload.nonce) + len(payload.ciphertext)*8
	}
	return total
}

func rubatoPayloadBytes(payloads map[ntl.FileID]storedRubatoPayload, selected ntl.FileID, selectedOnly bool) int {
	total := 0
	for handle, payload := range payloads {
		if selectedOnly && handle != selected {
			continue
		}
		total += len(handle) + len(payload.nonce) + len(payload.ciphertext)*8
	}
	return total
}

func (f *sseHeraFixture) overheads(transfer sseHHEQueryTransfer) (sseHHEOverheads, error) {
	searchC2S, searchS2C, err := searchTransferBytes(f.client, f.server)
	if err != nil {
		return sseHHEOverheads{}, err
	}
	return sseHHEOverheads{
		clientStorageB:  clientStorageBytes(f.client) + len(f.hheKey)*8 + f.hhe.Runtime().SecretKey().BinarySize(),
		serverStorageB:  cspStorageBytes(f.server) + heraPayloadBytes(f.payloads, f.selected, false) + f.hhe.Runtime().PublicKey().BinarySize() + f.hhe.Runtime().EvaluationKeys().BinarySize(),
		clientToServerB: searchC2S + transfer.hheKeyBytes,
		serverToClientB: searchS2C + heraPayloadBytes(f.payloads, f.selected, true) + transfer.resultBytes,
	}, nil
}

func (f *sseRubatoFixture) overheads(transfer sseHHEQueryTransfer) (sseHHEOverheads, error) {
	searchC2S, searchS2C, err := searchTransferBytes(f.client, f.server)
	if err != nil {
		return sseHHEOverheads{}, err
	}
	return sseHHEOverheads{
		clientStorageB:  clientStorageBytes(f.client) + len(f.hheKey)*8 + f.hhe.Runtime().SecretKey().BinarySize(),
		serverStorageB:  cspStorageBytes(f.server) + rubatoPayloadBytes(f.payloads, f.selected, false) + f.hhe.Runtime().PublicKey().BinarySize() + f.hhe.Runtime().EvaluationKeys().BinarySize(),
		clientToServerB: searchC2S + transfer.hheKeyBytes,
		serverToClientB: searchS2C + rubatoPayloadBytes(f.payloads, f.selected, true) + transfer.resultBytes,
	}, nil
}

func assertE2EResult(t testing.TB, result []uint64, matches, wantMatches int) {
	t.Helper()
	if matches != wantMatches {
		t.Fatalf("SSE matches = %d, want %d", matches, wantMatches)
	}
	want := []uint64{1, 2, 3, 4}
	if len(result) != len(want) {
		t.Fatalf("result length = %d, want %d", len(result), len(want))
	}
	for i := range want {
		if result[i] != want[i] {
			t.Fatalf("result[%d] = %d, want %d", i, result[i], want[i])
		}
	}
}

func TestAESCtrSSEHeraEndToEnd(t *testing.T) {
	fixture, err := newSSEHeraFixture(3)
	if err != nil {
		t.Fatal(err)
	}
	result, matches, _, transfer, err := fixture.runQuery()
	if err != nil {
		t.Fatal(err)
	}
	assertE2EResult(t, result, matches, 3)
	assertE2EOverheads(t, fixture.overheads, transfer)
}

func TestAESCtrSSERubatoEndToEnd(t *testing.T) {
	fixture, err := newSSERubatoFixture(3)
	if err != nil {
		t.Fatal(err)
	}
	result, matches, _, transfer, err := fixture.runQuery()
	if err != nil {
		t.Fatal(err)
	}
	assertE2EResult(t, result, matches, 3)
	assertE2EOverheads(t, fixture.overheads, transfer)
}

func assertE2EOverheads(t testing.TB, measure func(sseHHEQueryTransfer) (sseHHEOverheads, error), transfer sseHHEQueryTransfer) {
	t.Helper()
	overheads, err := measure(transfer)
	if err != nil {
		t.Fatal(err)
	}
	if overheads.clientStorageB <= 0 || overheads.serverStorageB <= 0 {
		t.Fatalf("storage overheads must be positive: client=%d server=%d", overheads.clientStorageB, overheads.serverStorageB)
	}
	if overheads.clientToServerB <= 0 || overheads.serverToClientB <= 0 {
		t.Fatalf("communication overheads must be positive: c2s=%d s2c=%d", overheads.clientToServerB, overheads.serverToClientB)
	}
}

// BenchmarkAESCtrSSEHHEEndToEnd measures one shared-keyword SSE query over
// DSSE-sized datasets. HHE always processes exactly the first returned handle.
func BenchmarkAESCtrSSEHHEEndToEnd(b *testing.B) {
	collector := newSSEHHEE2EResultCollector()
	for _, size := range ntlBenchSizes {
		size := size
		b.Run("Hera/"+size.name, func(b *testing.B) { benchmarkSSEHera(b, size.name, size.files, collector) })
		b.Run("Rubato/"+size.name, func(b *testing.B) { benchmarkSSERubato(b, size.name, size.files, collector) })
	}
	collector.printLaTeX(b, "bench_tables/sse_hhe_e2e_benchmarks.tex")
}

func benchmarkSSEHera(b *testing.B, dataset string, objects int, collector *sseHHEE2EResultCollector) {
	fixture, err := newSSEHeraFixture(objects)
	if err != nil {
		b.Fatal(err)
	}
	benchmarkQuery(b, "Hera", dataset, objects, fixture.runQuery, fixture.overheads, collector)
}

func benchmarkSSERubato(b *testing.B, dataset string, objects int, collector *sseHHEE2EResultCollector) {
	fixture, err := newSSERubatoFixture(objects)
	if err != nil {
		b.Fatal(err)
	}
	benchmarkQuery(b, "Rubato", dataset, objects, fixture.runQuery, fixture.overheads, collector)
}

func benchmarkQuery(
	b *testing.B,
	scheme string,
	dataset string,
	objects int,
	query func() ([]uint64, int, sseHHEQueryTimings, sseHHEQueryTransfer, error),
	overheads func(sseHHEQueryTransfer) (sseHHEOverheads, error),
	collector *sseHHEE2EResultCollector,
) {
	var total sseHHEQueryTimings
	var transfer sseHHEQueryTransfer
	lastMatches := 0
	var memStart, memEnd runtime.MemStats
	b.ReportAllocs()
	runtime.GC()
	runtime.ReadMemStats(&memStart)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result, matches, timings, queryTransfer, err := query()
		if err != nil {
			b.Fatal(err)
		}
		assertE2EResult(b, result, matches, objects)
		total.search += timings.search
		total.keyEncrypt += timings.keyEncrypt
		total.transcipher += timings.transcipher
		total.decrypt += timings.decrypt
		transfer = queryTransfer
		lastMatches = matches
		runtime.KeepAlive(result)
	}
	b.StopTimer()
	runtime.ReadMemStats(&memEnd)
	b.ReportMetric(float64(total.search.Nanoseconds())/float64(b.N), "sse-search-ns/op")
	b.ReportMetric(float64(total.keyEncrypt.Nanoseconds())/float64(b.N), "hhe-key-ns/op")
	b.ReportMetric(float64(total.transcipher.Nanoseconds())/float64(b.N), "transcipher-ns/op")
	b.ReportMetric(float64(total.decrypt.Nanoseconds())/float64(b.N), "hhe-decrypt-ns/op")
	b.ReportMetric(float64(lastMatches), "matched-handles/op")
	b.ReportMetric(1, "hhe-selected-handles/op")
	b.ReportMetric(float64(objects), "dataset-objects")
	measuredOverheads, err := overheads(transfer)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportMetric(float64(measuredOverheads.clientStorageB), "client_storage_B")
	b.ReportMetric(float64(measuredOverheads.serverStorageB), "server_storage_B")
	b.ReportMetric(float64(measuredOverheads.clientStorageB+measuredOverheads.serverStorageB), "total_storage_B")
	b.ReportMetric(float64(measuredOverheads.clientToServerB), "c2s_B/op")
	b.ReportMetric(float64(measuredOverheads.serverToClientB), "s2c_B/op")
	b.ReportMetric(float64(measuredOverheads.clientToServerB+measuredOverheads.serverToClientB), "total_comm_B/op")
	collector.add(sseHHEE2EResult{
		scheme:          scheme,
		dataset:         dataset,
		objects:         objects,
		searchMs:        float64(total.search.Nanoseconds()) / float64(b.N) / 1e6,
		keyEncryptMs:    float64(total.keyEncrypt.Nanoseconds()) / float64(b.N) / 1e6,
		transcipherMs:   float64(total.transcipher.Nanoseconds()) / float64(b.N) / 1e6,
		decryptMs:       float64(total.decrypt.Nanoseconds()) / float64(b.N) / 1e6,
		totalMs:         float64(b.Elapsed().Nanoseconds()) / float64(b.N) / 1e6,
		heapKB:          float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N) / 1024,
		matchedHandles:  float64(lastMatches),
		hheSelected:     1,
		clientStorageKB: float64(measuredOverheads.clientStorageB) / 1024,
		serverStorageKB: float64(measuredOverheads.serverStorageB) / 1024,
		c2sKB:           float64(measuredOverheads.clientToServerB) / 1024,
		s2cKB:           float64(measuredOverheads.serverToClientB) / 1024,
		totalCommKB:     float64(measuredOverheads.clientToServerB+measuredOverheads.serverToClientB) / 1024,
	})
}
