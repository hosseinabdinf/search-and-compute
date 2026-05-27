# reveal-no-query


## How to run benchmarks

    go test ./rnq -run ^$ -bench '^BenchmarkNTL' -benchmem

    go test ./rnq -run ^$
    
    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Small_100$' -benchtime=1x -benchmem

    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Medium_10000$' -benchtime=1x -benchmem

    go test ./rnq -run ^$ -bench '^BenchmarkNTL(Setup|Search|AddFile|DeleteFile|DecryptFile)/.*/Large_1000000$' -benchtime=1x -benchmem