package rnq

import (
	"fmt"
	"os"
	"testing"
)

// TestGenerateLatexTable reads raw benchmark results from "bench.log"
// and outputs a LaTeX table to "table.tex" and console.
//
// To run:
// 1. Run your benchmarks: go test ./rnq -run ^$ -bench . -benchmem > bench.log
// 2. Generate LaTeX table: go test ./rnq -run TestGenerateLatexTable -v
func TestGenerateLatexTable(t *testing.T) {
	data, err := os.ReadFile("./bench.txt")
	if err != nil {
		t.Skip("bench.log not found, skipping standalone LaTeX generation. Please run your benchmarks first.")
	}

	cfg := LaTeXConfig{
		Columns:  CompactColumns(),
		ByteUnit: UnitKB,
		LogBase:  LogBaseNone,
		Caption:  "Nowhere to Leak Benchmark Results",
		Label:    "tab:ntl-benchmarks",
	}

	latexTable := ParseAndPrint(string(data), cfg)
	fmt.Println("\n--- Generated LaTeX Table ---")
	fmt.Println(latexTable)

	err = os.WriteFile("table.tex", []byte(latexTable), 0644)
	if err != nil {
		t.Fatalf("Failed to write table.tex: %v", err)
	}
	t.Log("Successfully generated table.tex!")
}
