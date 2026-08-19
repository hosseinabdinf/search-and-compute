package sac

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ─────────────────────────────────────────────────────────────────────────────
// Unit choices
// ─────────────────────────────────────────────────────────────────────────────

type ByteUnit int

const (
	UnitKB ByteUnit = iota
	UnitMB
	UnitGB
)

func (u ByteUnit) divisor() float64 {
	switch u {
	case UnitMB:
		return 1 << 20
	case UnitGB:
		return 1 << 30
	default:
		return 1 << 10
	}
}

func (u ByteUnit) String() string {
	switch u {
	case UnitMB:
		return "MB"
	case UnitGB:
		return "GB"
	default:
		return "KB"
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Column identifiers
// ─────────────────────────────────────────────────────────────────────────────

type Column int

const (
	ColTimeMs        Column = iota // Time/op in ms (log₁₀)
	ColThroughputKBs               // Throughput in KB/s (or MB/s, GB/s)
	ColTotalComm                   // c→s + s→c total communication
	ColTotalStorage                // Total storage (client + server)
	ColClientStorage               // Client-side storage
	ColServerStorage               // Server-side storage
	ColHeapPerOp                   // Heap bytes allocated per op
)

type LogBase int

const (
	LogBase10 LogBase = iota
	LogBaseE
	LogBaseNone
)

// LaTeXConfig controls which columns appear and what units are used.
type LaTeXConfig struct {
	// Columns to include, in the order they will appear in the table.
	// Default (nil) includes all columns.
	Columns []Column

	// ByteUnit applied to every byte-valued column.
	ByteUnit ByteUnit

	// LogBase determines the logarithm base used for displaying time.
	LogBase LogBase

	// Caption and label for the LaTeX table.
	Caption string
	Label   string

	// OutputPath writes the generated table to disk when non-empty.
	OutputPath string
}

func defaultColumns() []Column {
	return []Column{
		ColTimeMs,
		ColThroughputKBs,
		ColTotalComm,
		ColTotalStorage,
		ColClientStorage,
		ColServerStorage,
		ColHeapPerOp,
	}
}

func CompactColumns() []Column {
	return []Column{
		ColTimeMs,
		ColThroughputKBs,
		ColTotalComm,
		//ColTotalStorage,
		ColClientStorage,
		ColServerStorage,
		ColHeapPerOp,
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Raw result – filled from testing.B custom metrics
// ─────────────────────────────────────────────────────────────────────────────

// BenchResult holds the custom metrics emitted by reportBenchMetrics plus the
// standard ns/op and B/op values.  Populate one of these inside your
// benchmark loop right after b.StopTimer(), then pass it to the printer.
type BenchResult struct {
	// Benchmark identification
	Suite  string // "Setup" | "Search" | "AddFile"
	Scheme string // "AES", "Hera", …
	Size   string // "Small_100", "Medium_10000", "Large_100000"

	// Standard Go metrics
	NsPerOp float64 // ns/op
	BytesOp float64 // B/op (heap)

	// Custom metrics from reportBenchMetrics (all in bytes)
	ClientStorageB  float64
	ServerStorageB  float64
	ClientToServerB float64
	ServerToClientB float64

	// Helpers (set automatically by CollectResult)
	FileCount int

	PlainDatasetSize int
	PlainFileSize    int
}

// fileCount parses the file count from the size label.
func fileCountFromSize(size string) int {
	switch {
	case strings.Contains(size, "10000"):
		return 10_000
	case strings.Contains(size, "1000"):
		return 1000
	default:
		return 100
	}
}

type NtlBenchMetrics struct {
	ClientStorage    int
	ServerStorage    int
	ClientToServer   int
	ServerToClient   int
	FilePlaintext    int
	DatasetPlaintext int
}

// ─────────────────────────────────────────────────────────────────────────────
// Collector – wraps testing.B to capture metrics at StopTimer
// ─────────────────────────────────────────────────────────────────────────────

// CollectResult reads the named custom metrics out of a *testing.B after the
// timed loop and returns a BenchResult ready for the printer.
//
// Usage (inside your benchmark, after b.StopTimer()):
//
//	result := sac.CollectResult(b, "Setup", scheme.name, size.name, metrics)
//	sac.AppendResult(&allResults, result)
func CollectResult(
	b *testing.B,
	suite, scheme, size string,
	m NtlBenchMetrics,
	nsPerOp float64,
	bytesOp float64,
) BenchResult {
	b.Helper()
	return BenchResult{
		Suite:            suite,
		Scheme:           cleanSchemeName(scheme),
		Size:             size,
		NsPerOp:          nsPerOp,
		BytesOp:          bytesOp,
		ClientStorageB:   float64(m.ClientStorage),
		ServerStorageB:   float64(m.ServerStorage),
		ClientToServerB:  float64(m.ClientToServer),
		ServerToClientB:  float64(m.ServerToClient),
		FileCount:        fileCountFromSize(size),
		PlainDatasetSize: m.DatasetPlaintext,
		PlainFileSize:    m.FilePlaintext,
	}
}

func cleanSchemeName(raw string) string {
	r := strings.NewReplacer(
		"_RTF_Adapter", "",
		"_", "-",
	)
	return r.Replace(raw)
}

func (r BenchResult) PlaintextBytes() float64 {
	// Setup and Search operate on the entire dataset.
	// Add, Delete, Decrypt operate on a single file.
	if strings.Contains(r.Suite, "Setup") || strings.Contains(r.Suite, "Search") {
		if r.PlainDatasetSize > 0 {
			return float64(r.PlainDatasetSize)
		}
		// Fallback to FileCount * PlainFileSize if PlainDatasetSize is not set
		if r.PlainFileSize > 0 {
			return float64(r.FileCount) * float64(r.PlainFileSize)
		}
	} else {
		if r.PlainFileSize > 0 {
			return float64(r.PlainFileSize)
		}
	}
	// Fallback to ClientToServerB if no plain size is available
	return r.ClientToServerB
}

// ─────────────────────────────────────────────────────────────────────────────
// Formatting helpers
// ─────────────────────────────────────────────────────────────────────────────

// fmtLogMs formats nanoseconds as a log base of milliseconds.
// LogBase10 uses log10(ms). LogBaseE uses ln(ms). LogBaseNone reports raw ms.
func fmtLogMs(ns float64, base LogBase) string {
	ms := ns / 1e6
	if ms <= 0 {
		if base == LogBaseNone {
			return "0.00"
		}
		return `{$-\infty$}` // braces: siunitx must not parse this as a number
	}
	if base == LogBaseE {
		return fmt.Sprintf("%.2f", math.Log(ms))
	}
	if base == LogBaseNone {
		return fmt.Sprintf("%.2f", ms)
	}
	return fmt.Sprintf("%.2f", math.Log10(ms))
}

// fmtBytes converts a byte count to the chosen unit.
func fmtBytes(b float64, u ByteUnit) string {
	return fmt.Sprintf("%.2f", b/u.divisor())
}

// fmtThroughput computes bytes-per-second = (bytes * 1e9 / ns) then formats in
// the requested unit.  Here "bytes" is the plaintext size of the operation.
func fmtThroughputKBs(plainBytes, nsPerOp float64, u ByteUnit) string {
	if nsPerOp <= 0 {
		return `{---}` // braces: siunitx must not parse this as a number
	}
	// bytes/s = plainBytes / (nsPerOp / 1e9)
	bps := plainBytes * 1e9 / nsPerOp
	return fmt.Sprintf("%.2f", bps/u.divisor())
}

// escapeLaTeX escapes the handful of LaTeX special chars that appear in our
// scheme names and size strings.
func escapeLaTeX(s string) string {
	s = strings.ReplaceAll(s, "_", `\_`)
	s = strings.ReplaceAll(s, "&", `\&`)
	s = strings.ReplaceAll(s, "%", `\%`)
	s = strings.ReplaceAll(s, "#", `\#`)
	return s
}

// shortSize maps "Small_100" → "100", "Medium_10000" → "10K", etc.
func shortSize(size string) string {
	switch {
	case strings.Contains(size, "10000"):
		return "Large"
	case strings.Contains(size, "1000"):
		return "Medium"
	default:
		return "Small"
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Column metadata
// ─────────────────────────────────────────────────────────────────────────────

func colHeader(c Column, u ByteUnit, logBase LogBase) string {
	// siunitx S columns parse every cell as a number, including headers.
	// Wrapping in {…} tells siunitx to treat the content as plain text.
	wrap := func(s string) string { return "{" + s + "}" }
	switch c {
	case ColTimeMs:
		if logBase == LogBaseE {
			return wrap(`$\ln(\mathrm{ms})$`)
		}
		if logBase == LogBaseNone {
			return wrap(`Time (ms)`)
		}
		return wrap(`$\log_{10}(\mathrm{ms})$`)
	case ColThroughputKBs:
		return wrap(fmt.Sprintf("Throughput (%s/s)", u))
	case ColTotalComm:
		return wrap(fmt.Sprintf("Comm (%s)", u))
	case ColTotalStorage:
		return wrap(fmt.Sprintf("Storage (%s)", u))
	case ColClientStorage:
		return wrap(fmt.Sprintf("Client Str. (%s)", u))
	case ColServerStorage:
		return wrap(fmt.Sprintf("Server Str.(%s)", u))
	case ColHeapPerOp:
		return wrap(fmt.Sprintf("Heap (%s)", u))
	}
	return "{?}"
}

func colValue(c Column, r BenchResult, u ByteUnit, logBase LogBase) string {
	switch c {
	case ColTimeMs:
		return fmtLogMs(r.NsPerOp, logBase)
	case ColThroughputKBs:
		return fmtThroughputKBs(r.PlaintextBytes(), r.NsPerOp, u)
	case ColTotalComm:
		return fmtBytes(r.ClientToServerB+r.ServerToClientB, u)
	case ColTotalStorage:
		return fmtBytes(r.ClientStorageB+r.ServerStorageB, u)
	case ColClientStorage:
		return fmtBytes(r.ClientStorageB, u)
	case ColServerStorage:
		return fmtBytes(r.ServerStorageB, u)
	case ColHeapPerOp:
		return fmtBytes(r.BytesOp, u)
	}
	return `{---}` // braces required: siunitx must not parse this as a number
}

// ─────────────────────────────────────────────────────────────────────────────
// LaTeX table printer
// ─────────────────────────────────────────────────────────────────────────────

// PrintLaTeXTable writes a complete LaTeX longtable for the given results to
// the provided strings.Builder, or returns a string directly via
// LaTeXTable().
func PrintLaTeXTable(results []BenchResult, cfg LaTeXConfig) string {
	cols := cfg.Columns
	if len(cols) == 0 {
		cols = defaultColumns()
	}
	u := cfg.ByteUnit
	caption := cfg.Caption
	if caption == "" {
		caption = "NTL benchmark results"
	}
	label := cfg.Label
	if label == "" {
		label = "tab:ntl-bench"
	}

	var sb strings.Builder

	// ── preamble ──────────────────────────────────────────────────────────────
	// Note: longtable is incompatible with \resizebox (longtable manages its own
	// page geometry). We use table+tabular so \resizebox{\textwidth}{!} works.
	sb.WriteString("% Requires: \\usepackage{booktabs,siunitx,multirow,graphicx}\n")
	sb.WriteString("% siunitx S columns: ALL non-numeric cells must be wrapped in {…}.\n\n")

	// Number of data columns: Scheme + Size + selected metrics
	numDataCols := 2 + len(cols)
	colSpec := "ll" + strings.Repeat("S[table-format=10.2]", len(cols))

	sb.WriteString("\\begin{table}[htbp]\n")
	sb.WriteString("  \\centering\n")
	sb.WriteString("  \\caption{" + caption + "}\\label{" + label + "}\n")
	sb.WriteString("  \\resizebox{\\textwidth}{!}{%\n")
	sb.WriteString("  \\begin{tabular}{" + colSpec + "}\n")
	sb.WriteString("  \\toprule\n")

	// ── header row ────────────────────────────────────────────────────────────
	headers := []string{"{Scheme}", "{Size}"}
	for _, c := range cols {
		headers = append(headers, colHeader(c, u, cfg.LogBase))
	}
	sb.WriteString("  " + strings.Join(headers, " & ") + " \\\\\n")
	sb.WriteString("  \\midrule\n")

	// ── group results by suite then scheme ────────────────────────────────────
	// Build ordered suite list preserving first-seen order
	suiteOrder := []string{}
	seenSuite := map[string]bool{}
	for _, r := range results {
		if !seenSuite[r.Suite] {
			suiteOrder = append(suiteOrder, r.Suite)
			seenSuite[r.Suite] = true
		}
	}

	for si, suite := range suiteOrder {
		// Suite section header
		if si > 0 {
			sb.WriteString("  \\midrule\n")
		}
		sb.WriteString(fmt.Sprintf(
			"  \\multicolumn{%d}{l}{\\textbf{%s}} \\\\\n",
			numDataCols, escapeLaTeX(suite),
		))
		sb.WriteString("  \\midrule\n")

		// Collect scheme order for this suite
		schemeOrder := []string{}
		seenScheme := map[string]bool{}
		for _, r := range results {
			if r.Suite == suite && !seenScheme[r.Scheme] {
				schemeOrder = append(schemeOrder, r.Scheme)
				seenScheme[r.Scheme] = true
			}
		}

		for _, scheme := range schemeOrder {
			firstRow := true
			for _, r := range results {
				if r.Suite != suite || r.Scheme != scheme {
					continue
				}
				schemeCell := ""
				if firstRow {
					// Count how many rows this scheme has in this suite
					rowCount := 0
					for _, rr := range results {
						if rr.Suite == suite && rr.Scheme == scheme {
							rowCount++
						}
					}
					if rowCount > 1 {
						schemeCell = fmt.Sprintf("\\multirow{%d}{*}{%s}", rowCount, escapeLaTeX(scheme))
					} else {
						schemeCell = escapeLaTeX(scheme)
					}
					firstRow = false
				}

				cells := []string{schemeCell, shortSize(r.Size)}
				for _, c := range cols {
					cells = append(cells, colValue(c, r, u, cfg.LogBase))
				}
				sb.WriteString("  " + strings.Join(cells, " & ") + " \\\\\n")
			}
		}
	}

	sb.WriteString("  \\bottomrule\n")
	sb.WriteString("  \\end{tabular}\n")
	sb.WriteString("  }% end resizebox\n")
	sb.WriteString("\\end{table}\n")
	return sb.String()
}

// ─────────────────────────────────────────────────────────────────────────────
// Drop-in benchmark helpers
// ─────────────────────────────────────────────────────────────────────────────

// BenchResultCollector accumulates results across all sub-benchmarks so you
// can print the full table at the end of a top-level benchmark.
type BenchResultCollector struct {
	results []BenchResult
}

// Add records a result. Go may invoke a sub-benchmark body multiple times while
// calibrating b.N, so repeated Suite/Scheme/Size results replace earlier runs.
func (c *BenchResultCollector) Add(r BenchResult) {
	for i, existing := range c.results {
		if existing.Suite == r.Suite && existing.Scheme == r.Scheme && existing.Size == r.Size {
			c.results[i] = r
			return
		}
	}
	c.results = append(c.results, r)
}

// Results returns all collected results (read-only copy).
func (c *BenchResultCollector) Results() []BenchResult {
	out := make([]BenchResult, len(c.results))
	copy(out, c.results)
	return out
}

// PrintLaTeX prints the accumulated table to b.Log and writes it to
// cfg.OutputPath when that path is set.
func (c *BenchResultCollector) PrintLaTeX(b *testing.B, cfg LaTeXConfig) {
	b.Helper()
	table := PrintLaTeXTable(c.results, cfg)
	b.Log("\n" + table)
	if cfg.OutputPath == "" {
		return
	}
	dir := filepath.Dir(cfg.OutputPath)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatalf("create LaTeX output dir: %v", err)
		}
	}
	if err := os.WriteFile(cfg.OutputPath, []byte(table), 0o644); err != nil {
		b.Fatalf("write LaTeX table %s: %v", cfg.OutputPath, err)
	}
	b.Logf("wrote LaTeX table: %s", cfg.OutputPath)
}

// ─────────────────────────────────────────────────────────────────────────────
// Integration shim – shows how to wire into the existing benchmarks
// ─────────────────────────────────────────────────────────────────────────────

// Example: replace BenchmarkNTLSetupParallel's inner body with this pattern.
//
//	var collector sac.BenchResultCollector
//
//	func BenchmarkNTLSetupParallel(b *testing.B) {
//	    workers := runtime.GOMAXPROCS(0)
//	    for _, scheme := range ntlBenchSKEs {
//	        for _, size := range ntlBenchSizes {
//	            b.Run(benchName(scheme.name, size), func(b *testing.B) {
//	                b.ReportAllocs()
//	                files   := makeDummyFiles(size.files)
//	                metrics := setupParallelMetrics(b, files, scheme, workers)
//	                runtime.GC()
//
//	                b.ResetTimer()
//	                for i := 0; i < b.N; i++ {
//	                    client, csp, err := ntl.SetupWithSKEParallel(files, scheme.new(b), workers)
//	                    if err != nil { b.Fatalf("parallel setup: %v", err) }
//	                    runtime.KeepAlive(client)
//	                    runtime.KeepAlive(csp)
//	                }
//	                b.StopTimer()
//	                reportBenchMetrics(b, metrics)
//	                b.ReportMetric(float64(workers), "workers")
//
//	                // ── NEW: collect for LaTeX ──────────────────────────────
//	                result := sac.CollectResult(b, "Setup", scheme.name, size.name,
//	                    metrics,
//	                    float64(b.Elapsed().Nanoseconds())/float64(b.N),
//	                    float64(testing.AllocsPerRun(0, func(){})), // heap via B/op below
//	                )
//	                collector.Add(result)
//	            })
//	        }
//	    }
//	    // Print full LaTeX table once after all sub-benchmarks finish.
//	    cfg := sac.LaTeXConfig{
//	        Columns:  []sac.Column{sac.ColTimeMs, sac.ColThroughputKBs, sac.ColTotalComm, sac.ColTotalStorage},
//	        ByteUnit: sac.UnitMB,
//	        Caption:  "NTL Setup benchmark (parallel, 12 workers)",
//	        Label:    "tab:ntl-setup",
//	    }
//	    collector.PrintLaTeX(b, cfg)
//	}

// ─────────────────────────────────────────────────────────────────────────────
// Standalone printer (parse from raw Go benchmark output lines)
// ─────────────────────────────────────────────────────────────────────────────

// ParseAndPrint parses the raw text output of `go test -bench=. -benchmem`
// (one line per benchmark) and prints a LaTeX table.  Pass the full stdout
// as a single string.
func ParseAndPrint(raw string, cfg LaTeXConfig) string {
	results := parseBenchmarkOutput(raw)
	return PrintLaTeXTable(results, cfg)
}

// parseBenchmarkOutput parses lines like:
//
//	BenchmarkNTLSetupParallel/AES_GCM/Small_100-12   739   1638127 ns/op   52352 c2s_B/op ...
func parseBenchmarkOutput(raw string) []BenchResult {
	var results []BenchResult
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Benchmark") {
			continue
		}
		r, ok := parseLine(line)
		if ok {
			results = append(results, r)
		}
	}
	return results
}

func parseLine(line string) (BenchResult, bool) {
	// Split on whitespace runs to get tokens
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return BenchResult{}, false
	}

	// fields[0] = BenchmarkNTLSetupParallel/AES_GCM/Small_100-12
	name := fields[0]
	// Strip -N CPU suffix
	if idx := strings.LastIndex(name, "-"); idx >= 0 {
		name = name[:idx]
	}

	// Parse suite / scheme / size from name
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 3 {
		return BenchResult{}, false
	}
	benchFunc := parts[0] // BenchmarkNTLSetupParallel
	scheme := parts[1]
	size := parts[2]

	suite := suiteFromFunc(benchFunc)

	r := BenchResult{
		Suite:     suite,
		Scheme:    cleanSchemeName(scheme),
		Size:      size,
		FileCount: fileCountFromSize(size),
	}

	// Parse key-value metric pairs: "value unit" pairs starting at fields[2]
	// fields[1] = iterations (skip), fields[2..] = value unit pairs
	i := 2
	for i+1 < len(fields) {
		valStr := fields[i]
		unit := fields[i+1]
		var val float64
		fmt.Sscanf(valStr, "%f", &val)
		switch unit {
		case "ns/op":
			r.NsPerOp = val
		case "B/op":
			r.BytesOp = val
		case "c2s_B/op":
			r.ClientToServerB = val
		case "s2c_B/op":
			r.ServerToClientB = val
		case "client_storage_B":
			r.ClientStorageB = val
		case "server_storage_B":
			r.ServerStorageB = val
		case "dataset_plaintext_B":
			r.PlainDatasetSize = int(val)
		case "file_plaintext_B":
			r.PlainFileSize = int(val)
		}
		i += 2
	}
	return r, r.NsPerOp > 0
}

func suiteFromFunc(funcName string) string {
	switch {
	case strings.Contains(funcName, "Setup"):
		return "Setup"
	case strings.Contains(funcName, "Search"):
		return "Search"
	case strings.Contains(funcName, "AddFile"):
		return "Add File"
	case strings.Contains(funcName, "DeleteFile"):
		return "Delete File"
	case strings.Contains(funcName, "DecryptFile"):
		return "Decrypt File"
	}
	return funcName
}
