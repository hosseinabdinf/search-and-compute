package sac

import (
	"fmt"
	"github.com/hosseinabdinf/sac/pkg/ske/hera"
	"github.com/hosseinabdinf/sac/pkg/ske/pasta"
	"github.com/hosseinabdinf/sac/pkg/ske/pasta2"
	"github.com/hosseinabdinf/sac/pkg/ske/rasta"
	"github.com/hosseinabdinf/sac/pkg/ske/rubato"
	"runtime"
	"sort"
	"testing"

	"github.com/hosseinabdinf/sac/pkg/ntl"
	"github.com/hosseinabdinf/sac/pkg/ske/adapters"
	"github.com/hosseinabdinf/sac/pkg/ske/aes_ctr"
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

var ntlBenchSizes = []ntlBenchSize{
	{name: "Small_100", files: 100},
	{name: "Medium_1000", files: 1000},
	{name: "Large_10000", files: 10_000},
}

var ntlBenchSKEs = []ntlBenchSKE{
	//{
	//	name: "AES_GCM",
	//	new: func(b *testing.B) ntl.SKE {
	//		b.Helper()
	//		return ntl.DefaultSKE()
	//	},
	//},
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
		name: "Rasta_RTF_Adapter",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			return adapters.NewRTFRastaSKE(rasta.Rasta6Param351)
		},
	},
	{
		name: "Pasta_RTF_Adapter",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			return adapters.NewRTFPastaSKE(pasta.Pasta4Param1614)
		},
	},
	{
		name: "Pasta2_RTF_Adapter",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			return adapters.NewRTFPasta2SKE(pasta2.Pasta4Param1614)
		},
	},
	{
		name: "Hera_RTF_Adapter",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			return adapters.NewRTFHeraSKE(hera.Hera5Params2816)
		},
	},
	{
		name: "Rubato_RTF_Adapter",
		new: func(b *testing.B) ntl.SKE {
			b.Helper()
			params := rubato.Rubato2Param2516
			params.Sigma = 0
			return adapters.NewRTFRubatoSKE(params)
		},
	},
}

func BenchmarkDSSESetupParallel(b *testing.B) {
	var latexCollector BenchResultCollector
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				files := makeDummyFiles(size.files)
				metrics := setupParallelMetrics(b, files, scheme, workers)
				runtime.GC()

				var memStart, memEnd runtime.MemStats
				runtime.ReadMemStats(&memStart)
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
				runtime.ReadMemStats(&memEnd)
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")

				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
				latexCollector.Add(CollectResult(b, "Setup Parallel", scheme.name, size.name, metrics, nsPerOp, bytesOp))
			})
		}
	}
	latexCollector.PrintLaTeX(b, LaTeXConfig{
		Columns:    CompactColumns(),
		ByteUnit:   UnitKB,
		LogBase:    LogBaseNone,
		Caption:    "Setup Parallel Benchmark Results",
		Label:      "tab:ntl-setup-parallel",
		OutputPath: "bench_tables/ntl_setup_parallel.tex",
	})
}

// func BenchmarkDSSESetup(b *testing.B) {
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

func BenchmarkDSSESearchParallel(b *testing.B) {
	var latexCollector BenchResultCollector
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				metrics := storageMetrics(client, csp)
				metrics.FilePlaintext = len(dummyFileContent(1))
				metrics.DatasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.ClientToServer, metrics.ServerToClient = searchCommunicationBytes(b, client, csp)
				runtime.GC()

				var memStart, memEnd runtime.MemStats
				runtime.ReadMemStats(&memStart)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					result, err := ntl.SearchParallel(client, csp, ntl.Keyword(benchKeyword), workers)
					if err != nil {
						b.Fatalf("parallel search: %v", err)
					}
					runtime.KeepAlive(result)
				}
				b.StopTimer()
				runtime.ReadMemStats(&memEnd)
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")

				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
				latexCollector.Add(CollectResult(b, "Search Parallel", scheme.name, size.name, metrics, nsPerOp, bytesOp))
			})
		}
	}
	latexCollector.PrintLaTeX(b, LaTeXConfig{
		Columns:    CompactColumns(),
		ByteUnit:   UnitKB,
		LogBase:    LogBaseNone,
		Caption:    "Search Parallel Benchmark Results",
		Label:      "tab:ntl-search-parallel",
		OutputPath: "bench_tables/ntl_search_parallel.tex",
	})
}

// func BenchmarkDSSESearch(b *testing.B) {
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

func BenchmarkDSSEAddFileParallel(b *testing.B) {
	var latexCollector BenchResultCollector
	workers := runtime.GOMAXPROCS(0)
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				content := dummyFileContent(size.files + 1)
				fileIDs := makeAddFileIDs(size.files, b.N)
				metrics := storageMetrics(client, csp)
				metrics.FilePlaintext = len(content)
				metrics.DatasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.ClientToServer = addParallelCommunicationBytes(b, client, fileIDs[0], content, workers)
				runtime.GC()

				var memStart, memEnd runtime.MemStats
				runtime.ReadMemStats(&memStart)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := ntl.AddFileParallel(client, csp, fileIDs[i], content, workers); err != nil {
						b.Fatalf("parallel add file: %v", err)
					}
				}
				b.StopTimer()
				runtime.ReadMemStats(&memEnd)
				reportBenchMetrics(b, metrics)
				b.ReportMetric(float64(workers), "workers")

				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
				latexCollector.Add(CollectResult(b, "Add File Parallel", scheme.name, size.name, metrics, nsPerOp, bytesOp))
			})
		}
	}
	latexCollector.PrintLaTeX(b, LaTeXConfig{
		Columns:    CompactColumns(),
		ByteUnit:   UnitKB,
		LogBase:    LogBaseNone,
		Caption:    "Add File Parallel Benchmark Results",
		Label:      "tab:ntl-addfile-parallel",
		OutputPath: "bench_tables/ntl_addfile_parallel.tex",
	})
}

// func BenchmarkDSSEAddFile(b *testing.B) {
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

func BenchmarkDSSEDeleteFile(b *testing.B) {
	var latexCollector BenchResultCollector
	for _, scheme := range ntlBenchSKEs {
		for _, size := range ntlBenchSizes {
			b.Run(benchName(scheme.name, size), func(b *testing.B) {
				b.ReportAllocs()
				client, csp := setupBenchState(b, scheme, size.files)
				fileIDs := makeExistingFileIDs(size.files, b.N)
				metrics := storageMetrics(client, csp)
				metrics.FilePlaintext = len(dummyFileContent(1))
				metrics.DatasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.ClientToServer = updateTokenBytes(ntl.CreateDeleteToken(fileIDs[0]))
				runtime.GC()

				var memStart, memEnd runtime.MemStats
				runtime.ReadMemStats(&memStart)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := ntl.DeleteFile(client, fileIDs[i]); err != nil {
						b.Fatalf("delete file: %v", err)
					}
				}
				b.StopTimer()
				runtime.ReadMemStats(&memEnd)
				reportBenchMetrics(b, metrics)

				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
				latexCollector.Add(CollectResult(b, "Delete File", scheme.name, size.name, metrics, nsPerOp, bytesOp))
			})
		}
	}
	latexCollector.PrintLaTeX(b, LaTeXConfig{
		Columns:    CompactColumns(),
		ByteUnit:   UnitKB,
		LogBase:    LogBaseNone,
		Caption:    "Delete File Benchmark Results",
		Label:      "tab:ntl-deletefile",
		OutputPath: "bench_tables/ntl_deletefile.tex",
	})
}

func BenchmarkDSSEDecryptFile(b *testing.B) {
	var latexCollector BenchResultCollector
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
				metrics.FilePlaintext = len(dummyFileContent(1))
				metrics.DatasetPlaintext = dummyDatasetPlaintextBytes(size.files)
				metrics.ClientToServer = len(fileID)
				metrics.ServerToClient = len(fileID) + len(ciphertext)
				runtime.GC()

				var memStart, memEnd runtime.MemStats
				runtime.ReadMemStats(&memStart)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					plaintext, err := ntl.DecryptFile(client, fileID, ciphertext)
					if err != nil {
						b.Fatalf("decrypt file: %v", err)
					}
					runtime.KeepAlive(plaintext)
				}
				b.StopTimer()
				runtime.ReadMemStats(&memEnd)
				reportBenchMetrics(b, metrics)

				nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
				bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
				latexCollector.Add(CollectResult(b, "Decrypt File", scheme.name, size.name, metrics, nsPerOp, bytesOp))
			})
		}
	}
	latexCollector.PrintLaTeX(b, LaTeXConfig{
		Columns:    CompactColumns(),
		ByteUnit:   UnitKB,
		LogBase:    LogBaseNone,
		Caption:    "Decrypt File Benchmark Results",
		Label:      "tab:ntl-decryptfile",
		OutputPath: "bench_tables/ntl_decryptfile.tex",
	})
}

func setupBenchState(b *testing.B, scheme ntlBenchSKE, files int) (*ntl.ClientState, *ntl.CSPState) {
	b.Helper()
	client, csp, err := ntl.SetupWithSKE(makeDummyFiles(files), scheme.new(b))
	if err != nil {
		b.Fatalf("setup %s/%d: %v", scheme.name, files, err)
	}
	return client, csp
}

func setupBenchStateParallel(b *testing.B, scheme ntlBenchSKE, files int) (*ntl.ClientState, *ntl.CSPState) {
	b.Helper()
	workers := runtime.GOMAXPROCS(0)
	client, csp, err := ntl.SetupWithSKEParallel(makeDummyFiles(files), scheme.new(b), workers)
	if err != nil {
		b.Fatalf("setup %s/%d: %v", scheme.name, files, err)
	}
	return client, csp
}

func setupMetrics(b *testing.B, files map[ntl.FileID]string, scheme ntlBenchSKE) NtlBenchMetrics {
	b.Helper()
	client, csp, err := ntl.SetupWithSKE(files, scheme.new(b))
	if err != nil {
		b.Fatalf("setup metrics: %v", err)
	}
	metrics := storageMetrics(client, csp)
	metrics.ClientToServer = cspStorageBytes(csp)
	metrics.FilePlaintext = firstPlaintextFileBytes(files)
	metrics.DatasetPlaintext = plaintextDatasetBytes(files)
	runtime.KeepAlive(client)
	runtime.KeepAlive(csp)
	return metrics
}

func setupParallelMetrics(b *testing.B, files map[ntl.FileID]string, scheme ntlBenchSKE, workers int) NtlBenchMetrics {
	b.Helper()
	client, csp, err := ntl.SetupWithSKEParallel(files, scheme.new(b), workers)
	if err != nil {
		b.Fatalf("parallel setup metrics: %v", err)
	}
	metrics := storageMetrics(client, csp)
	metrics.ClientToServer = cspStorageBytes(csp)
	metrics.FilePlaintext = firstPlaintextFileBytes(files)
	metrics.DatasetPlaintext = plaintextDatasetBytes(files)
	runtime.KeepAlive(client)
	runtime.KeepAlive(csp)
	return metrics
}

func storageMetrics(client *ntl.ClientState, csp *ntl.CSPState) NtlBenchMetrics {
	return NtlBenchMetrics{
		ClientStorage: clientStorageBytes(client),
		ServerStorage: cspStorageBytes(csp),
	}
}

func reportBenchMetrics(b *testing.B, metrics NtlBenchMetrics) {
	b.Helper()
	b.ReportMetric(float64(metrics.ClientStorage), "client_storage_B")
	b.ReportMetric(float64(metrics.ServerStorage), "server_storage_B")
	b.ReportMetric(float64(metrics.ClientStorage+metrics.ServerStorage), "total_storage_B")
	b.ReportMetric(float64(metrics.ClientToServer), "c2s_B/op")
	b.ReportMetric(float64(metrics.ServerToClient), "s2c_B/op")
	b.ReportMetric(float64(metrics.FilePlaintext), "file_plaintext_B")
	b.ReportMetric(float64(metrics.DatasetPlaintext), "dataset_plaintext_B")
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
