package rnq

import (
	"fmt"
	"reveal-no-query/pkg/ske/pasta"
	"runtime"
	"sort"
	"testing"

	"reveal-no-query/pkg/ntl"
	"reveal-no-query/pkg/ske/aes_ctr"
	"reveal-no-query/pkg/ske/hera"
	"reveal-no-query/pkg/ske/rasta"
)

const benchKeyword = "common"

type ntlBenchSize struct {
	name  string
	files int
}

type ntlBenchSKE struct {
	name string
	new  func(*testing.B) ntl.SKE
}

type ntlBenchMetrics struct {
	clientStorage    int
	serverStorage    int
	clientToServer   int
	serverToClient   int
	filePlaintext    int
	datasetPlaintext int
}

var ntlBenchSizes = []ntlBenchSize{
	{name: "Small_100", files: 100},
	{name: "Medium_10000", files: 10_000},
	{name: "Large_100000", files: 100_000},
}

var ntlBenchSKEs = []ntlBenchSKE{
	{
		name: "AES_GCM",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			return ntl.DefaultSKE()
		},
	},
	{
		name: "AES_CTR",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			s, err := aes_ctr.NewAESCTR(nil)
			if err != nil {
				b.Fatalf("new AES-CTR: %v", err)
			}
			return s
		},
	},
	{
		name: "Hera",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			s, err := hera.NewHera(hera.Hera5Params2816)
			if err != nil {
				b.Fatalf("new Hera: %v", err)
			}
			return s
		},
	},
	{
		name: "Rasta",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			s, err := rasta.NewRasta(rasta.Rasta6Param351, nil)
			if err != nil {
				b.Fatalf("new Rasta: %v", err)
			}
			return s
		},
	},
	{
		name: "Pasta",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			s, err := pasta.NewPasta(pasta.Pasta4Param3215)
			if err != nil {
				b.Fatalf("new Pasta: %v", err)
			}
			return s
		},
	},
}

func BenchmarkNTLSetupParallel(b *testing.B) {
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				files := makeDummyFiles(size.files)
				metrics := setupParallelMetrics(b, files, scheme, workers)
				runtime.GC()

				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					client, csp, err := ntl.SetupWithSKEParallel(files, scheme.new(b), workers)
					if err != nil {
						b.Fatalf("parallel setup: %v", err)
					}
					runtime.KeepAlive(client)
					runtime.KeepAlive(csp)
				}
				b.StopTimer()
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")
			})
		}
	}
}

// func BenchmarkNTLSetup(b *testing.B) {
// 	for _, scheme := range ntlBenchSKEs {
// 		for _, size := range ntlBenchSizes {
// 			b.Run(benchName(scheme.name, size), func(b *testing.B) {
// 				b.ReportAllocs()
// 				files := makeDummyFiles(size.files)
// 				metrics := setupMetrics(b, files, scheme)
// 				runtime.GC()

// 				b.ResetTimer()
// 				for i := 0; i < b.N; i++ {
// 					client, csp, err := ntl.SetupWithSKE(files, scheme.new(b))
// 					if err != nil {
// 						b.Fatalf("setup: %v", err)
// 					}
// 					runtime.KeepAlive(client)
// 					runtime.KeepAlive(csp)
// 				}
// 				b.StopTimer()
// 				reportBenchMetrics(b, metrics)
// 			})
// 		}
// 	}
// }

func BenchmarkNTLSearchParallel(b *testing.B) {
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				metrics := storageMetrics(client, csp)
				metrics.filePlaintext = len(dummyFileContent(1))
				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.clientToServer, metrics.serverToClient = searchCommunicationBytes(b, client, csp)
				runtime.GC()

				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					result, err := ntl.SearchParallel(client, csp, ntl.Keyword(benchKeyword), workers)
					if err != nil {
						b.Fatalf("parallel search: %v", err)
					}
					runtime.KeepAlive(result)
				}
				b.StopTimer()
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")
			})
		}
	}
}

// func BenchmarkNTLSearch(b *testing.B) {
// 	for _, scheme := range ntlBenchSKEs {
// 		for _, size := range ntlBenchSizes {
// 			b.Run(benchName(scheme.name, size), func(b *testing.B) {
// 				b.ReportAllocs()
// 				client, csp := setupBenchState(b, scheme, size.files)
// 				metrics := storageMetrics(client, csp)
// 				metrics.filePlaintext = len(dummyFileContent(1))
// 				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
// 				metrics.clientToServer, metrics.serverToClient = searchCommunicationBytes(b, client, csp)
// 				runtime.GC()

// 				b.ResetTimer()
// 				for i := 0; i < b.N; i++ {
// 					result, err := ntl.Search(client, csp, ntl.Keyword(benchKeyword))
// 					if err != nil {
// 						b.Fatalf("search: %v", err)
// 					}
// 					runtime.KeepAlive(result)
// 				}
// 				b.StopTimer()
// 				reportBenchMetrics(b, metrics)
// 			})
// 		}
// 	}
// }

func BenchmarkNTLAddFileParallel(b *testing.B) {
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				content := dummyFileContent(size.files + 1)
				fileIDs := makeAddFileIDs(size.files, b.N)
				metrics := storageMetrics(client, csp)
				metrics.filePlaintext = len(content)
				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.clientToServer = addParallelCommunicationBytes(b, client, fileIDs[0], content, workers)
				runtime.GC()

				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := ntl.AddFileParallel(client, csp, fileIDs[i], content, workers); err != nil {
						b.Fatalf("parallel add file: %v", err)
					}
				}
				b.StopTimer()
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")
			})
		}
	}
}

// func BenchmarkNTLAddFile(b *testing.B) {
// 	for _, scheme := range ntlBenchSKEs {
// 		for _, size := range ntlBenchSizes {
// 			b.Run(benchName(scheme.name, size), func(b *testing.B) {
// 				b.ReportAllocs()
// 				client, csp := setupBenchState(b, scheme, size.files)
// 				content := dummyFileContent(size.files + 1)
// 				fileIDs := makeAddFileIDs(size.files, b.N)
// 				metrics := storageMetrics(client, csp)
// 				metrics.filePlaintext = len(content)
// 				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
// 				metrics.clientToServer = addCommunicationBytes(b, client, fileIDs[0], content)
// 				runtime.GC()

// 				b.ResetTimer()
// 				for i := 0; i < b.N; i++ {
// 					if err := ntl.AddFile(client, csp, fileIDs[i], content); err != nil {
// 						b.Fatalf("add file: %v", err)
// 					}
// 				}
// 				b.StopTimer()
// 				reportBenchMetrics(b, metrics)
// 			})
// 		}
// 	}
// }

func BenchmarkNTLDeleteFile(b *testing.B) {
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				fileIDs := makeExistingFileIDs(size.files, b.N)
				metrics := storageMetrics(client, csp)
				metrics.filePlaintext = len(dummyFileContent(1))
				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.clientToServer = updateTokenBytes(ntl.CreateDeleteToken(fileIDs[0]))
				runtime.GC()

				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := ntl.DeleteFile(client, fileIDs[i]); err != nil {
						b.Fatalf("delete file: %v", err)
					}
				}
				b.StopTimer()
				reportBenchMetrics(b, metrics)
			})
		}
	}
}

func BenchmarkNTLDecryptFile(b *testing.B) {
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				fileID := ntl.FileID("f1")
				ciphertext := csp.Ciphertexts[fileID]
				if len(ciphertext) == 0 {
					b.Fatalf("missing ciphertext for %s", fileID)
				}
				metrics := storageMetrics(client, csp)
				metrics.filePlaintext = len(dummyFileContent(1))
				metrics.datasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.clientToServer = len(fileID)
				metrics.serverToClient = len(fileID) + len(ciphertext)
				runtime.GC()

				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					plaintext, err := ntl.DecryptFile(client, fileID, ciphertext)
					if err != nil {
						b.Fatalf("decrypt file: %v", err)
					}
					runtime.KeepAlive(plaintext)
				}
				b.StopTimer()
				reportBenchMetrics(b, metrics)
			})
		}
	}
}

func setupBenchState(b *testing.B, scheme ntlBenchSKE, files int) (*ntl.ClientState, *ntl.CSPState) {
	b.Helper()
	client, csp, err := ntl.SetupWithSKE(makeDummyFiles(files), scheme.new(b))
	if err != nil {
		b.Fatalf("setup %s/%d: %v", scheme.name, files, err)
	}
	return client, csp
}

func setupMetrics(b *testing.B, files map[ntl.FileID]string, scheme ntlBenchSKE) ntlBenchMetrics {
	b.Helper()
	client, csp, err := ntl.SetupWithSKE(files, scheme.new(b))
	if err != nil {
		b.Fatalf("setup metrics: %v", err)
	}
	metrics := storageMetrics(client, csp)
	metrics.clientToServer = cspStorageBytes(csp)
	metrics.filePlaintext = firstPlaintextFileBytes(files)
	metrics.datasetPlaintext = plaintextDatasetBytes(files)
	runtime.KeepAlive(client)
	runtime.KeepAlive(csp)
	return metrics
}

func setupParallelMetrics(b *testing.B, files map[ntl.FileID]string, scheme ntlBenchSKE, workers int) ntlBenchMetrics {
	b.Helper()
	client, csp, err := ntl.SetupWithSKEParallel(files, scheme.new(b), workers)
	if err != nil {
		b.Fatalf("parallel setup metrics: %v", err)
	}
	metrics := storageMetrics(client, csp)
	metrics.clientToServer = cspStorageBytes(csp)
	metrics.filePlaintext = firstPlaintextFileBytes(files)
	metrics.datasetPlaintext = plaintextDatasetBytes(files)
	runtime.KeepAlive(client)
	runtime.KeepAlive(csp)
	return metrics
}

func storageMetrics(client *ntl.ClientState, csp *ntl.CSPState) ntlBenchMetrics {
	return ntlBenchMetrics{
		clientStorage: clientStorageBytes(client),
		serverStorage: cspStorageBytes(csp),
	}
}

func reportBenchMetrics(b *testing.B, metrics ntlBenchMetrics) {
	b.Helper()
	b.ReportMetric(float64(metrics.clientStorage), "client_storage_B")
	b.ReportMetric(float64(metrics.serverStorage), "server_storage_B")
	b.ReportMetric(float64(metrics.clientStorage+metrics.serverStorage), "total_storage_B")
	b.ReportMetric(float64(metrics.clientToServer), "c2s_B/op")
	b.ReportMetric(float64(metrics.serverToClient), "s2c_B/op")
	b.ReportMetric(float64(metrics.filePlaintext), "file_plaintext_B")
	b.ReportMetric(float64(metrics.datasetPlaintext), "dataset_plaintext_B")
}

func searchCommunicationBytes(b *testing.B, client *ntl.ClientState, csp *ntl.CSPState) (int, int) {
	b.Helper()
	token, err := ntl.BuildSearchToken(client, ntl.Keyword(benchKeyword))
	if err != nil {
		b.Fatalf("build search token metrics: %v", err)
	}
	values, err := ntl.ExecuteSearchToken(csp, token)
	if err != nil {
		b.Fatalf("execute search token metrics: %v", err)
	}

	serverToClient := encryptedDictValuesBytes(values)
	for fileID, ciphertext := range csp.Ciphertexts {
		serverToClient += len(fileID) + len(ciphertext)
	}
	return searchTokenBytes(token), serverToClient
}

func addCommunicationBytes(b *testing.B, client *ntl.ClientState, fileID ntl.FileID, content string) int {
	b.Helper()
	noFiles := cloneUint64Map(client.NoFiles)
	noSearch := cloneUint64Map(client.NoSearch)
	toDelete := cloneBoolMap(client.ToDelete)
	defer func() {
		client.NoFiles = noFiles
		client.NoSearch = noSearch
		client.ToDelete = toDelete
	}()

	token, err := ntl.CreateAddToken(client, fileID, []byte(content), ntl.StringKeywords(ntl.ExtractKeywordsFromFile(content)))
	if err != nil {
		b.Fatalf("create add token metrics: %v", err)
	}
	return updateTokenBytes(token)
}

func addParallelCommunicationBytes(b *testing.B, client *ntl.ClientState, fileID ntl.FileID, content string, workers int) int {
	b.Helper()
	noFiles := cloneUint64Map(client.NoFiles)
	noSearch := cloneUint64Map(client.NoSearch)
	toDelete := cloneBoolMap(client.ToDelete)
	defer func() {
		client.NoFiles = noFiles
		client.NoSearch = noSearch
		client.ToDelete = toDelete
	}()

	csp := ntl.NewCSPState()
	if err := ntl.AddFileParallel(client, csp, fileID, content, workers); err != nil {
		b.Fatalf("parallel add metrics: %v", err)
	}
	return len(ntl.OpAdd) + len(fileID) + cspStorageBytes(csp)
}

func clientStorageBytes(client *ntl.ClientState) int {
	if client == nil {
		return 0
	}
	total := 0
	if client.Keys != nil {
		total += len(client.Keys.KG)
		total += len(client.Keys.KSKE)
		total += len(client.Keys.SKEScheme)
	}
	for key := range client.NoFiles {
		total += len(key) + 8
	}
	for key := range client.NoSearch {
		total += len(key) + 8
	}
	for fileID := range client.ToDelete {
		total += len(fileID) + 1
	}
	return total
}

func cspStorageBytes(csp *ntl.CSPState) int {
	if csp == nil {
		return 0
	}
	total := 0
	for address, value := range csp.Dict {
		total += len(address) + len(value)
	}
	for fileID, ciphertext := range csp.Ciphertexts {
		total += len(fileID) + len(ciphertext)
	}
	return total
}

func searchTokenBytes(token *ntl.SearchToken) int {
	if token == nil {
		return 0
	}
	total := len(token.Kw) + 8
	for _, update := range token.Updates {
		total += len(update)
	}
	return total
}

func updateTokenBytes(token *ntl.UpdateToken) int {
	if token == nil {
		return 0
	}
	total := len(token.Op) + len(token.FileID) + len(token.CipherFile)
	for _, entry := range token.Entries {
		total += len(entry.Address) + len(entry.Value)
	}
	return total
}

func encryptedDictValuesBytes(values [][]byte) int {
	total := 0
	for _, value := range values {
		total += len(value)
	}
	return total
}

func cloneUint64Map(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func cloneBoolMap(in map[ntl.FileID]bool) map[ntl.FileID]bool {
	out := make(map[ntl.FileID]bool, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func firstPlaintextFileBytes(files map[ntl.FileID]string) int {
	if len(files) == 0 {
		return 0
	}
	fileIDs := make([]string, 0, len(files))
	for fileID := range files {
		fileIDs = append(fileIDs, string(fileID))
	}
	sort.Strings(fileIDs)
	return len(files[ntl.FileID(fileIDs[0])])
}

func plaintextDatasetBytes(files map[ntl.FileID]string) int {
	total := 0
	for _, content := range files {
		total += len(content)
	}
	return total
}

func dummyDatasetPlaintextBytes(count int) int {
	total := 0
	for i := 1; i <= count; i++ {
		total += len(dummyFileContent(i))
	}
	return total
}

func makeDummyFiles(count int) map[ntl.FileID]string {
	files := make(map[ntl.FileID]string, count)
	for i := 1; i <= count; i++ {
		files[ntl.FileID(fmt.Sprintf("f%d", i))] = dummyFileContent(i)
	}
	return files
}

func makeAddFileIDs(existingFiles, count int) []ntl.FileID {
	ids := make([]ntl.FileID, count)
	for i := range ids {
		ids[i] = ntl.FileID(fmt.Sprintf("bench-add-%d-%d", existingFiles, i))
	}
	return ids
}

func makeExistingFileIDs(existingFiles, count int) []ntl.FileID {
	ids := make([]ntl.FileID, count)
	for i := range ids {
		ids[i] = ntl.FileID(fmt.Sprintf("f%d", (i%existingFiles)+1))
	}
	return ids
}

func dummyFileContent(i int) string {
	return fmt.Sprintf("%s file%d payload", benchKeyword, i)
}

func benchName(scheme string, size ntlBenchSize) string {
	return fmt.Sprintf("%s/%s", scheme, size.name)
}
