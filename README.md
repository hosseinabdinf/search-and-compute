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

```bash
go test ./sac -bench BenchmarkDSSE -run '^$' -timeout 0
```

To get verbose output, run the following command:

```bash
go test -v ./sac -bench BenchmarkDSSE -run '^$' -timeout 0
```

To run the HHE layer benchmarks, run the following command:

```bash
go test ./sac -bench BenchmarkHHE -run '^$' -benchtime=1x -timeout 0
```

To get verbose output, run the following command:

```bash
go test -v ./sac -bench BenchmarkHHE -run '^$' -benchtime=1x -timeout 0
```

after running the above command, you can find the results in the `bench_tables` folder in Latex format.

To run the AES-CTR SSE-to-HHE E2E benchmark for both Hera and Rubato, run:

```bash
go test ./sac -bench '^BenchmarkAESCtrSSEHHEEndToEnd$' -run '^$' -benchtime=1x -timeout 0 -v
```

The AES-CTR SSE-to-HHE benchmark writes
`sac/bench_tables/sse_hhe_e2e_benchmarks.tex`. DSSE and HHE benchmarks also
write their LaTeX tables under `sac/bench_tables/`. The E2E table reports
client/server storage plus client-to-server and server-to-client query traffic.
For each DSSE-sized dataset (100, 1,000, and 10,000 objects), its `common`
query returns every handle while only the first returned handle is processed by
HHE; this keeps the HHE work constant across dataset sizes.

## Benchmark cipher parameters

The values below are the parameters selected by the benchmark sources. Sizes
for field ciphers are field elements; AES and Rasta sizes are bits unless noted.

### 1. DSSE benchmarks

| Cipher | Parameter set | Key size | Block size | Rounds | Modulus / noise |
| --- | --- | ---: | ---: | ---: | --- |
| AES-CTR | AES-128 CTR | 128 | 128 | 10 AES rounds | Default 128-bit IV |
| Rasta | `Rasta6Param351` | 351 | 351 | 6 | GF(2) |
| Pasta | `Pasta4Param1614` | 64 | 32 | 4 | 65,537 |
| Pasta2 | `Pasta4Param1614` | 64 | 32 | 4 | 65,537 |
| Hera | `Hera5Params2816` | 16 | 16 | 5 | 268,042,241 |
| Rubato | `Rubato2Param2516` | 64 | 64 | 2 | 0x1fc0001; `Sigma = 0` |

### 2. HHE benchmarks

| Cipher | Symmetric parameters | HHE preset / HE parameters |
| --- | --- | --- |
| Hera | `Hera5Params2816`: block 16, 5 rounds, modulus 268,042,241 | `Hera128AF`, BGV `LogN = 15` |
| Rubato | block 16, 2 rounds, modulus `Rubato2Param2516.Modulus`, `Sigma = Rubato2Param2516.Sigma` | `Rubato128M`, BGV `LogN = 15` |
| Pasta | `Pasta4Param1614`: key 64, block 32, 4 rounds, modulus 65,537 | `Pasta4_1614`, BGV `LogN = 15` |
| Pasta2 | `Pasta4Param1614`: key 64, block 32, 4 rounds, modulus 65,537 | `Pasta2_4_1614`, BGV `LogN = 15` |
| AES-CTR | AES-128 key and 128-bit IV | CKKS `LogN = 15`, bootstrapping parameters from `getAESCtrParams` |
| Rasta-CTR | 351-bit key and 351-bit counter (44-byte representations) | CKKS `LogN = 15`, bootstrapping parameters from `getRastaCtrParams` |

### 3. E2E benchmarks

| E2E workflow | SSE / metadata cipher | Payload cipher and HHE parameters |
| --- | --- | --- |
| AES-CTR SSE + Hera HHE | AES-128 CTR index encryption; `common` matches all objects, then one handle is selected | `Hera5Params2816`: block 16, 5 rounds, modulus 268,042,241; `Hera128AF`, BGV `LogN = 15` |
| AES-CTR SSE + Rubato HHE | AES-128 CTR index encryption; `common` matches all objects, then one handle is selected | block 64, 2 rounds, modulus `Rubato2Param2516.Modulus`, `Sigma = 0.09168`; `Rubato128S`, BGV `LogN = 14` |
