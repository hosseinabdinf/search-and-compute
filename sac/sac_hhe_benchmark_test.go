package sac

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hosseinabdinf/sac/pkg/hhe/aes_ctr"
	HeraHHE "github.com/hosseinabdinf/sac/pkg/hhe/hera"
	PastaHHE "github.com/hosseinabdinf/sac/pkg/hhe/pasta"
	Pasta2HHE "github.com/hosseinabdinf/sac/pkg/hhe/pasta2"
	"github.com/hosseinabdinf/sac/pkg/hhe/rtb_ciphers"
	RubatoHHE "github.com/hosseinabdinf/sac/pkg/hhe/rubato"
	"github.com/hosseinabdinf/sac/pkg/hhe/utils/bootstrapping"
	"github.com/hosseinabdinf/sac/pkg/hhe/utils/mod1"
	"github.com/hosseinabdinf/sac/pkg/ske/adapters"
	symaes "github.com/hosseinabdinf/sac/pkg/ske/aes_ctr"
	symhera "github.com/hosseinabdinf/sac/pkg/ske/hera"
	sympasta "github.com/hosseinabdinf/sac/pkg/ske/pasta"
	sympasta2 "github.com/hosseinabdinf/sac/pkg/ske/pasta2"
	"github.com/hosseinabdinf/sac/pkg/ske/rasta"
	symrubato "github.com/hosseinabdinf/sac/pkg/ske/rubato"

	"github.com/tuneinsight/lattigo/v6/circuits/ckks/dft"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

type countWriter struct {
	count int64
}

func (cw *countWriter) Write(p []byte) (n int, err error) {
	cw.count += int64(len(p))
	return len(p), nil
}

func ciphertextSliceSize(cts []*rlwe.Ciphertext) int {
	var total int64
	for _, ct := range cts {
		if ct == nil {
			continue
		}
		var cw countWriter
		if _, err := ct.WriteTo(&cw); err == nil {
			total += cw.count
		}
	}
	return int(total)
}

type HheStepResult struct {
	TimeMs float64
	HeapKB float64
	CommKB float64
}

type HheSchemeResult struct {
	Scheme    string
	SkeEnc    HheStepResult
	HheEncKey HheStepResult
	Trans     HheStepResult
	Dec       HheStepResult
}

type HheResultCollector struct {
	results map[string]*HheSchemeResult
	order   []string
}

func NewHheResultCollector() *HheResultCollector {
	return &HheResultCollector{
		results: make(map[string]*HheSchemeResult),
	}
}

func (c *HheResultCollector) Add(scheme, suite string, timeMs, heapKB, commKB float64) {
	res, ok := c.results[scheme]
	if !ok {
		res = &HheSchemeResult{Scheme: scheme}
		c.results[scheme] = res
		c.order = append(c.order, scheme)
	}
	step := HheStepResult{
		TimeMs: timeMs,
		HeapKB: heapKB,
		CommKB: commKB,
	}
	switch suite {
	case "SKE EncData":
		res.SkeEnc = step
	case "HHE EncKey":
		res.HheEncKey = step
	case "HHE Transcipher":
		res.Trans = step
	case "HHE Decrypt":
		res.Dec = step
	}
}

func (c *HheResultCollector) PrintLaTeX(b *testing.B, caption, label, outputPath string) {
	b.Helper()

	var sb strings.Builder
	sb.WriteString("% Requires: \\usepackage{booktabs,siunitx,multirow,graphicx}\n")
	sb.WriteString("% siunitx S columns: ALL non-numeric cells must be wrapped in {…}.\n\n")

	// 13 columns: Scheme + 4 steps * 3 metrics
	sb.WriteString("\\begin{table}[htbp]\n")
	sb.WriteString("  \\centering\n")
	sb.WriteString("  \\caption{" + caption + "}\\label{" + label + "}\n")
	sb.WriteString("  \\resizebox{\\textwidth}{!}{%\n")
	sb.WriteString("  \\begin{tabular}{lS[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]S[table-format=10.2]}\n")
	sb.WriteString("  \\toprule\n")

	sb.WriteString("  \\multirow{2}{*}{Scheme} & \\multicolumn{3}{c}{SKE EncData} & \\multicolumn{3}{c}{HHE EncKey} & \\multicolumn{3}{c}{HHE Transcipher} & \\multicolumn{3}{c}{HHE Decrypt} \\\\\n")
	sb.WriteString("  \\cmidrule(lr){2-4} \\cmidrule(lr){5-7} \\cmidrule(lr){8-10} \\cmidrule(lr){11-13}\n")
	sb.WriteString("   & {Time (ms)} & {Heap (KB)} & {Comm (KB)} & {Time (ms)} & {Heap (KB)} & {Comm (KB)} & {Time (ms)} & {Heap (KB)} & {Comm (KB)} & {Time (ms)} & {Heap (KB)} & {Comm (KB)} \\\\\n")
	sb.WriteString("  \\midrule\n")

	for _, schemeName := range c.order {
		res := c.results[schemeName]

		fmtVal := func(val float64) string {
			return fmt.Sprintf("%.2f", val)
		}

		cells := []string{
			escapeLaTeX(res.Scheme),
			fmtVal(res.SkeEnc.TimeMs), fmtVal(res.SkeEnc.HeapKB), fmtVal(res.SkeEnc.CommKB),
			fmtVal(res.HheEncKey.TimeMs), fmtVal(res.HheEncKey.HeapKB), fmtVal(res.HheEncKey.CommKB),
			fmtVal(res.Trans.TimeMs), fmtVal(res.Trans.HeapKB), fmtVal(res.Trans.CommKB),
			fmtVal(res.Dec.TimeMs), fmtVal(res.Dec.HeapKB), fmtVal(res.Dec.CommKB),
		}
		sb.WriteString("  " + strings.Join(cells, " & ") + " \\\\\n")
	}

	sb.WriteString("  \\bottomrule\n")
	sb.WriteString("  \\end{tabular}\n")
	sb.WriteString("  }% end resizebox\n")
	sb.WriteString("\\end{table}\n")

	latexTable := sb.String()
	b.Log("\n" + latexTable)

	if outputPath != "" {
		os.MkdirAll(filepath.Dir(outputPath), 0755)
		if err := os.WriteFile(outputPath, []byte(latexTable), 0644); err != nil {
			b.Errorf("Failed to write LaTeX table to %s: %v", outputPath, err)
		} else {
			b.Logf("Successfully saved HHE LaTeX table to %s", outputPath)
		}
	}
}

func getAESCtrParams() (ckks.Parameters, bootstrapping.Parameters) {
	LogN := 15
	LogDefaultScale := 35

	q0 := []int{36}                                // 3) ScaleDown & 4) ModUp
	qiSlotsToCoeffs := []int{32, 32}               // 1) SlotsToCoeffs
	qiCircuitSlots := []int{35, 35, 35}            // 0) Circuit in the slot domain
	qiEvalMod := []int{36, 36, 36, 36, 36, 36, 36} // 6) EvalMod
	qiCoeffsToSlots := []int{34, 34, 34, 34}       // 5) CoeffsToSlots

	LogQ := append(q0, qiSlotsToCoeffs...)
	LogQ = append(LogQ, qiCircuitSlots...)
	LogQ = append(LogQ, qiEvalMod...)
	LogQ = append(LogQ, qiCoeffsToSlots...)

	params, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN:            LogN,
		LogQ:            LogQ,
		LogP:            []int{36, 36, 36, 36, 36},
		LogDefaultScale: LogDefaultScale,
		Xs:              ring.Ternary{H: 256},
	})
	if err != nil {
		panic(err)
	}

	CoeffsToSlotsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicEncode,
		Format:       dft.RepackImagAsReal,
		LogSlots:     params.LogMaxSlots(),
		LevelQ:       params.MaxLevelQ(),
		LevelP:       params.MaxLevelP(),
		LogBSGSRatio: 1,
		Levels:       []int{1, 1, 1, 1},
	}

	Mod1ParametersLiteral := mod1.ParametersLiteral{
		LevelQ:          params.MaxLevel() - CoeffsToSlotsParameters.Depth(true),
		LogScale:        36,
		Mod1Type:        mod1.CosDiscrete,
		Mod1Degree:      120,
		DoubleAngle:     0,
		K:               12,
		LogMessageRatio: 1,
		Mod1InvDegree:   0,
	}

	SlotsToCoeffsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicDecode,
		LogSlots:     params.LogMaxSlots(),
		LogBSGSRatio: 2,
		LevelP:       params.MaxLevelP(),
		Levels:       []int{1, 1},
	}
	SlotsToCoeffsParameters.LevelQ = len(SlotsToCoeffsParameters.Levels)

	btpParams := bootstrapping.Parameters{
		ResidualParameters:      params,
		BootstrappingParameters: params,
		SlotsToCoeffsParameters: SlotsToCoeffsParameters,
		Mod1ParametersLiteral:   Mod1ParametersLiteral,
		CoeffsToSlotsParameters: CoeffsToSlotsParameters,
		EphemeralSecretWeight:   16,
		CircuitOrder:            bootstrapping.DecodeThenModUp,
	}
	return params, btpParams
}

func getRastaCtrParams() (ckks.Parameters, bootstrapping.Parameters) {
	LogN := 15
	LogDefaultScale := 41

	q0 := []int{42}                                // 3) ScaleDown & 4) ModUp
	qiSlotsToCoeffs := []int{41, 41}               // 1) SlotsToCoeffs
	qiCircuitSlots := []int{41, 41}                // 0) Circuit in the slot domain
	qiEvalMod := []int{42, 42, 42, 42, 42, 42, 42} // 6) EvalMod
	qiCoeffsToSlots := []int{40, 40, 40}           // 5) CoeffsToSlots

	LogQ := append(q0, qiSlotsToCoeffs...)
	LogQ = append(LogQ, qiCircuitSlots...)
	LogQ = append(LogQ, qiEvalMod...)
	LogQ = append(LogQ, qiCoeffsToSlots...)

	params, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN:            LogN,
		LogQ:            LogQ,
		LogP:            []int{42, 42, 42, 42, 42},
		LogDefaultScale: LogDefaultScale,
		Xs:              ring.Ternary{H: 256},
	})
	if err != nil {
		panic(err)
	}

	CoeffsToSlotsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicEncode,
		Format:       dft.RepackImagAsReal,
		LogSlots:     params.LogMaxSlots(),
		LevelQ:       params.MaxLevelQ(),
		LevelP:       params.MaxLevelP(),
		LogBSGSRatio: 1,
		Levels:       []int{1, 1, 1},
	}

	Mod1ParametersLiteral := mod1.ParametersLiteral{
		LevelQ:          params.MaxLevel() - CoeffsToSlotsParameters.Depth(true),
		LogScale:        42,
		Mod1Type:        mod1.CosDiscrete,
		Mod1Degree:      124,
		DoubleAngle:     0,
		K:               12,
		LogMessageRatio: 1,
		Mod1InvDegree:   0,
	}

	SlotsToCoeffsParameters := dft.MatrixLiteral{
		Type:         dft.HomomorphicDecode,
		LogSlots:     params.LogMaxSlots(),
		LogBSGSRatio: 1,
		LevelP:       params.MaxLevelP(),
		Levels:       []int{1, 1},
	}

	SlotsToCoeffsParameters.LevelQ = len(SlotsToCoeffsParameters.Levels)

	btpParams := bootstrapping.Parameters{
		ResidualParameters:      params,
		BootstrappingParameters: params,
		SlotsToCoeffsParameters: SlotsToCoeffsParameters,
		Mod1ParametersLiteral:   Mod1ParametersLiteral,
		CoeffsToSlotsParameters: CoeffsToSlotsParameters,
		EphemeralSecretWeight:   32,
		CircuitOrder:            bootstrapping.DecodeThenModUp,
	}
	return params, btpParams
}

func BenchmarkHHE(b *testing.B) {
	collector := NewHheResultCollector()

	b.Log("Running Hera HHE Benchmarks...")
	runHeraBench(b, collector)

	b.Log("Running Rubato HHE Benchmarks...")
	runRubatoBench(b, collector)

	b.Log("Running Pasta HHE Benchmarks...")
	runPastaBench(b, collector)

	b.Log("Running Pasta2 HHE Benchmarks...")
	runPasta2Bench(b, collector)

	b.Log("Running AES-CTR HHE Benchmarks...")
	runAESCTRBench(b, collector)

	b.Log("Running Rasta-CTR HHE Benchmarks...")
	runRastaCTRBench(b, collector)

	collector.PrintLaTeX(b, "HHE Benchmark Results", "tab:hhe-benchmarks", "bench_tables/hhe_benchmarks.tex")
}

func runHeraBench(b *testing.B, collector *HheResultCollector) {
	skeParams := symhera.Hera5Params2816
	cfg := HeraHHE.Config{
		Preset:          HeraHHE.Hera128AF,
		BGVLogN:         15,
		SymmetricParams: skeParams,
	}

	hheHera, err := HeraHHE.NewHera(cfg)
	if err != nil {
		b.Fatalf("NewHera: %v", err)
	}

	slots := hheHera.Runtime().Slots()
	key := symhera.GenerateSymKey(skeParams)
	symHera := symhera.NewHera(key, skeParams).NewEncryptor()

	data := make([]uint64, slots)
	for i := range data {
		data[i] = uint64(i % int(skeParams.Modulus))
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dataSymEnc := symHera.EncryptWithNonce(data, nonce)
	var cachedCts []*rlwe.Ciphertext

	b.Run("Hera/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := symHera.EncryptWithNonce(data, nonce)
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
		symSize := len(dataSymEnc) * 8

		collector.Add("Hera", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("Hera/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := hheHera.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := hheHera.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("Hera", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("Hera/Transcipher", func(b *testing.B) {
		_ = hheHera.EncryptSymmetricKey(key)

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts, err = hheHera.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("Hera", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("Hera/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			if err := hheHera.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
			cachedCts, err = hheHera.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			plain, err := hheHera.Decrypt(cachedCts, len(data))
			if err != nil {
				b.Fatalf("Decrypt: %v", err)
			}
			runtime.KeepAlive(plain)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("Hera", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}

func runPastaBench(b *testing.B, collector *HheResultCollector) {
	skeParams := sympasta.Pasta4Param1614
	cfg := PastaHHE.Config{
		Preset:          PastaHHE.Pasta4_1614,
		BGVLogN:         15,
		SymmetricParams: skeParams,
	}

	hhePasta, err := PastaHHE.NewPasta(cfg)
	if err != nil {
		b.Fatalf("NewPasta: %v", err)
	}

	slots := hhePasta.Runtime().Slots()
	key := make([]uint64, skeParams.KeySize)
	for i := range key {
		key[i] = uint64(i + 1)
	}
	symPasta := sympasta.NewPasta(key, skeParams).NewEncryptor()

	data := make([]uint64, slots)
	for i := range data {
		data[i] = uint64(i % int(skeParams.Modulus))
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dataSymEnc := symPasta.EncryptWithNonce(data, nonce)
	var cachedCts []*rlwe.Ciphertext

	b.Run("Pasta/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := symPasta.EncryptWithNonce(data, nonce)
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
		symSize := len(dataSymEnc) * 8

		collector.Add("Pasta", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("Pasta/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := hhePasta.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := hhePasta.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("Pasta", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("Pasta/Transcipher", func(b *testing.B) {
		_ = hhePasta.EncryptSymmetricKey(key)

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts, err = hhePasta.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("Pasta", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("Pasta/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			if err := hhePasta.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
			cachedCts, err = hhePasta.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			plain, err := hhePasta.Decrypt(cachedCts, len(data))
			if err != nil {
				b.Fatalf("Decrypt: %v", err)
			}
			runtime.KeepAlive(plain)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("Pasta", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}

func runPasta2Bench(b *testing.B, collector *HheResultCollector) {
	skeParams := sympasta2.Pasta4Param1614
	cfg := Pasta2HHE.Config{
		Preset:          Pasta2HHE.Pasta2_4_1614,
		BGVLogN:         15,
		SymmetricParams: skeParams,
	}

	hhePasta2, err := Pasta2HHE.NewPasta2(cfg)
	if err != nil {
		b.Fatalf("NewPasta2: %v", err)
	}

	slots := hhePasta2.Runtime().Slots()
	key := make([]uint64, skeParams.KeySize)
	for i := range key {
		key[i] = uint64(i + 1)
	}
	symPasta2 := sympasta2.NewPasta2(key, skeParams).NewEncryptor()

	data := make([]uint64, slots)
	for i := range data {
		data[i] = uint64(i % int(skeParams.Modulus))
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dataSymEnc := symPasta2.EncryptWithNonce(data, nonce)
	var cachedCts []*rlwe.Ciphertext

	b.Run("Pasta2/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := symPasta2.EncryptWithNonce(data, nonce)
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
		symSize := len(dataSymEnc) * 8

		collector.Add("Pasta2", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("Pasta2/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := hhePasta2.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := hhePasta2.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("Pasta2", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("Pasta2/Transcipher", func(b *testing.B) {
		_ = hhePasta2.EncryptSymmetricKey(key)

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts, err = hhePasta2.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("Pasta2", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("Pasta2/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			if err := hhePasta2.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
			cachedCts, err = hhePasta2.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			plain, err := hhePasta2.Decrypt(cachedCts, len(data))
			if err != nil {
				b.Fatalf("Decrypt: %v", err)
			}
			runtime.KeepAlive(plain)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("Pasta2", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}

func runRubatoBench(b *testing.B, collector *HheResultCollector) {
	skeParams := symrubato.Parameter{
		LogN:      15,
		BlockSize: 16,
		Modulus:   symrubato.Rubato2Param2516.Modulus,
		Rounds:    symrubato.Rubato2Param2516.Rounds,
		Sigma:     symrubato.Rubato2Param2516.Sigma,
	}
	cfg := RubatoHHE.Config{
		Preset:          RubatoHHE.Rubato128M,
		BGVLogN:         15,
		SymmetricParams: skeParams,
	}

	hheRubato, err := RubatoHHE.NewRubato(cfg)
	if err != nil {
		b.Fatalf("NewRubato: %v", err)
	}

	slots := hheRubato.Runtime().Slots()
	key := make([]uint64, skeParams.BlockSize)
	for i := range key {
		key[i] = uint64(i + 1)
	}
	symRubato := symrubato.NewRubato(key, skeParams).NewEncryptor()

	data := make([]uint64, slots)
	for i := range data {
		data[i] = uint64(i % int(skeParams.Modulus))
	}
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dataSymEnc := symRubato.EncryptWithNonce(data, nonce)
	var cachedCts []*rlwe.Ciphertext

	b.Run("Rubato/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := symRubato.EncryptWithNonce(data, nonce)
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)
		symSize := len(dataSymEnc) * 8

		collector.Add("Rubato", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("Rubato/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := hheRubato.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := hheRubato.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("Rubato", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("Rubato/Transcipher", func(b *testing.B) {
		_ = hheRubato.EncryptSymmetricKey(key)

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts, err = hheRubato.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("Rubato", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("Rubato/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			if err := hheRubato.EncryptSymmetricKey(key); err != nil {
				b.Fatalf("EncryptSymmetricKey: %v", err)
			}
			cachedCts, err = hheRubato.TranscipherSymCiphertext(dataSymEnc, nonce)
			if err != nil {
				b.Fatalf("TranscipherSymCiphertext: %v", err)
			}
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			plain, err := hheRubato.Decrypt(cachedCts, len(data))
			if err != nil {
				b.Fatalf("Decrypt: %v", err)
			}
			runtime.KeepAlive(plain)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("Rubato", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}

func runAESCTRBench(b *testing.B, collector *HheResultCollector) {
	params, btpParams := getAESCtrParams()
	kgen := rlwe.NewKeyGenerator(params)
	sk, pk := kgen.GenKeyPairNew()
	encoder := ckks.NewEncoder(params)
	decryptor := rlwe.NewDecryptor(params, sk)
	encryptor := rlwe.NewEncryptor(params, pk)

	evk, _, err := btpParams.GenEvaluationKeys(sk)
	if err != nil {
		b.Fatalf("GenEvaluationKeys: %v", err)
	}

	key := make([]uint8, 16)
	for i := range key {
		key[i] = uint8(i + 1)
	}
	iv := make([]uint8, 16)

	aes, err := aes_ctr.NewAESCtr(key, params, btpParams, evk, encoder, encryptor, decryptor, iv)
	if err != nil {
		b.Fatalf("NewAESCtr: %v", err)
	}

	bits := params.MaxSlots() * 128
	data := make([]uint8, bits/8)
	for i := range data {
		data[i] = uint8(i % 256)
	}

	symSKE, err := symaes.NewAESCTR(nil)
	if err != nil {
		b.Fatalf("NewAESCTR: %v", err)
	}
	var cachedCts []*rlwe.Ciphertext

	b.Run("AES-CTR/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, err := symSKE.Enc(key, data)
			if err != nil {
				b.Fatalf("Encrypt: %v", err)
			}
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		res, _ := symSKE.Enc(key, data)
		symSize := len(res)

		collector.Add("AES-CTR", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("AES-CTR/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			aes.EncryptKey()
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := aes.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("AES-CTR", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("AES-CTR/Transcipher", func(b *testing.B) {
		aes.EncryptKey()

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts = aes.HEDecrypt(data, bits)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("AES-CTR", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("AES-CTR/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			aes.EncryptKey()
			cachedCts = aes.HEDecrypt(data, bits)
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := 0; j < len(cachedCts); j++ {
				plain := decryptor.DecryptNew(cachedCts[j])
				runtime.KeepAlive(plain)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("AES-CTR", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}

func runRastaCTRBench(b *testing.B, collector *HheResultCollector) {
	params, btpParams := getRastaCtrParams()
	kgen := rlwe.NewKeyGenerator(params)
	sk, pk := kgen.GenKeyPairNew()
	encoder := ckks.NewEncoder(params)
	decryptor := rlwe.NewDecryptor(params, sk)
	encryptor := rlwe.NewEncryptor(params, pk)

	evk, _, err := btpParams.GenEvaluationKeys(sk)
	if err != nil {
		b.Fatalf("GenEvaluationKeys: %v", err)
	}

	key := make([]uint8, 44)
	for i := range key {
		key[i] = uint8(i + 1)
	}
	iv := make([]uint8, 44)

	rastaCtr, err := rtb_ciphers.NewRastaCTR(key, params, btpParams, evk, encoder, encryptor, decryptor, iv)
	if err != nil {
		b.Fatalf("NewRastaCTR: %v", err)
	}

	bits := params.MaxSlots() * 351
	data := make([]uint8, bits/8)
	for i := range data {
		data[i] = uint8(i % 256)
	}

	symSKE := adapters.NewRTFRastaSKE(rasta.Rasta6Param351)
	skeKey, err := symSKE.Gen()
	if err != nil {
		b.Fatalf("Gen: %v", err)
	}
	var cachedCts []*rlwe.Ciphertext

	b.Run("Rasta-CTR/SKEEncData", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, err := symSKE.Enc(skeKey, data)
			if err != nil {
				b.Fatalf("Encrypt: %v", err)
			}
			runtime.KeepAlive(res)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		res, _ := symSKE.Enc(skeKey, data)
		symSize := len(res)

		collector.Add("Rasta-CTR", "SKE EncData", nsPerOp/1e6, bytesOp/1024.0, float64(symSize)/1024.0)
	})

	b.Run("Rasta-CTR/KeyEncryption", func(b *testing.B) {
		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			rastaCtr.EncryptKey()
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		keyCts := rastaCtr.KeyEncrypted()
		keySize := ciphertextSliceSize(keyCts)

		collector.Add("Rasta-CTR", "HHE EncKey", nsPerOp/1e6, bytesOp/1024.0, float64(keySize)/1024.0)
	})

	b.Run("Rasta-CTR/Transcipher", func(b *testing.B) {
		rastaCtr.EncryptKey()

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		var cts []*rlwe.Ciphertext
		for i := 0; i < b.N; i++ {
			cts = rastaCtr.HEDecrypt(data, bits)
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		outSize := ciphertextSliceSize(cts)
		cachedCts = cts

		collector.Add("Rasta-CTR", "HHE Transcipher", nsPerOp/1e6, bytesOp/1024.0, float64(outSize)/1024.0)
	})

	b.Run("Rasta-CTR/Decryption", func(b *testing.B) {
		if cachedCts == nil {
			rastaCtr.EncryptKey()
			cachedCts = rastaCtr.HEDecrypt(data, bits)
		}

		var memStart, memEnd runtime.MemStats
		runtime.ReadMemStats(&memStart)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := 0; j < len(cachedCts); j++ {
				plain := decryptor.DecryptNew(cachedCts[j])
				runtime.KeepAlive(plain)
			}
		}
		b.StopTimer()
		runtime.ReadMemStats(&memEnd)

		nsPerOp := float64(b.Elapsed().Nanoseconds()) / float64(b.N)
		bytesOp := float64(memEnd.TotalAlloc-memStart.TotalAlloc) / float64(b.N)

		collector.Add("Rasta-CTR", "HHE Decrypt", nsPerOp/1e6, bytesOp/1024.0, 0.0)
	})
}
