# SaC (Search and Compute)
This repository contains the implementation and benchmark suite for *Search and Compute*, 
a framework that combines Dynamic Symmetric Searchable Encryption (DSSE) with 
Hybrid Homomorphic Encryption (HHE). The system allows data to be encrypted with 
a selected symmetric-key encryption scheme, indexed through a DSSE encrypted dictionary
for secure keyword search, and later converted into homomorphic ciphertexts through transciphering 
for encrypted computation. The implementation is written in Go and follows a layered design that separates 
the supported SKE schemes, including AES-CTR, Rasta, Pasta, Pasta2, Hera, and Rubato, from the higher-level 
DSSE and HHE components. The benchmarks evaluate runtime, communication, and memory costs across both the DSSE 
and HHE workflows, highlighting the trade-offs between efficient encrypted search and HHE-compatible computation.


## Requirements
- Go 1.26

1. Download and Install Go from [here](https://golang.org/doc/install) 
2. Set the GOPATH environment variable to the path of the Go installation directory.
3. Add the Go installation directory to the PATH environment variable.
4. Run `go version` to verify the installation.
5. Run `go env` to verify the GOPATH and PATH environment variables.
6. Get the repository by running `git clone git@github.com:hosseinabdinf/sac.git`
6. Run `go mod tidy` to download and install the required dependencies.

# How to run benchmarks

To run the DSSE layer benchmarks, run the following command:
    
    go test ./sac -bench BenchmarkDSSE -run '^$' -timeout 0

To get verbose output, run the following command:

    go test -v ./sac -bench BenchmarkDSSE -run '^$' -timeout 0


To run the HHE layer benchmarks, run the following command:

    go test ./sac -bench BenchmarkHHE -run '^$' -benchtime=1x -timeout 0

To get verbose output, run the following command:

    go test -v ./sac -bench BenchmarkHHE -run '^$' -benchtime=1x -timeout 0

after running the above command, you can find the results in the `bench_tables` folder in Latex format.
