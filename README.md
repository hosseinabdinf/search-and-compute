# reveal-no-query


## How to run benchmarks

    go test ./rnq -run ^$ -bench '^BenchmarkNTL' -benchmem

    go test ./rnq -run ^$
    
    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Small_100$' -benchtime=1x -benchmem

    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Medium_10000$' -benchtime=1x -benchmem

    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Large_100000$' -benchtime=1x -benchmem


# Run the NTL benchmarks (with memory stats enabled) and pipe the log to bench.txt
    go test -bench . -run ^$ -benchmem ./rnq > bench.txt

    # (Optional) Generate/export the LaTeX table to table.tex using the test driver
    go test -v ./rnq -run TestGenerateLatexTable