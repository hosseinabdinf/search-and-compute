# ckks_cipher Optimization Plan

This plan is scoped only to the files in `ckks_cipher/`. The goal is to improve code quality, maintainability, and runtime characteristics in a Go-idiomatic way without changing AES/Rasta cipher logic or homomorphic computation semantics.

## 1. Add a Baseline Before Optimizing

Create focused Go benchmarks for the main stages:

- AES/Rasta key encryption
- input packing/encryption
- AES S-box evaluation
- AES MixColumn
- Rasta round function
- bootstrapping batches
- full `HEDecrypt` runs

The current `test_benchmark.go` behaves more like runnable parameter examples than Go benchmark tests. A benchmark baseline should come first so every later optimization can be measured.

## 2. Replace Manual Goroutine/Channel Patterns

AES and Rasta repeatedly use patterns like:

- create `chan bool`
- launch N goroutines
- send `true`
- receive N times

Examples appear in `aes_ctr.go` around S-box evaluation, bootstrapping, MixColumn, AddRoundKey, and in `rasta_ctr.go` around round functions and bootstrapping.

Plan:

- Add small internal parallel helpers based on `sync.WaitGroup`.
- Capture and propagate errors where Lattigo calls return errors.
- Consider a concurrency limit for expensive operations to avoid oversubscribing CPU/memory.
- Keep the same computation order and data dependencies.

## 3. Gate Debug Output in Hot Paths

Several compute paths call `fmt.Printf`, `DebugPrint`, and precision-printing helpers directly inside rounds.

Plan:

- Add a package-local debug flag, logger, or optional callback.
- Keep all diagnostics available for development.
- Disable debug output by default for benchmark and production-style runs.
- Avoid decrypt/decode debug calls unless explicitly requested.

## 4. Preallocate Slices

Several loops append into nil slices or repeatedly allocate slices where final sizes are known.

Targets include:

- AES S-box monomial setup
- AES/Rasta ciphertext encoding buffers
- polynomial combination helpers in `sbox_poly.go`
- MixColumn temporary slices

Plan:

- Use `make(type, 0, knownCapacity)` for append-heavy code.
- Use `make(type, knownLength)` and index assignment when all positions are known.
- Avoid repeated `append` in tight loops when direct indexing is clearer and cheaper.

## 5. Reduce AES/Rasta Packing Duplication

`EncryptKey`, `EncryptInput`, and `EncodeCiphertext` are largely duplicated between AES and Rasta.

Plan:

- Move shared packing/encryption helpers into `RtBCipher`.
- Parameterize by block size, key size, and all-zero mode.
- Preserve AES/Rasta-specific behavior through small wrapper methods.
- Keep public behavior unchanged.

## 6. Cache Reusable Buffers

Hot loops allocate `[]float64` and plaintexts repeatedly for each bit position.

Plan:

- Reuse scratch `[]float64` buffers within a method call when aliasing is safe.
- For parallel sections, use per-worker scratch buffers or `sync.Pool`.
- Avoid sharing mutable buffers between goroutines.
- Benchmark before and after, because CKKS operations may dominate allocation costs.

## 7. Clean Up In-Place Helper Semantics

Some helpers look in-place by signature but assign only to local parameters. This is risky and confusing in Go because assigning to a pointer parameter does not update the caller's pointer.

Targets include:

- `FXOR`
- `AND`
- related `Foo` vs `FooNew` helper pairs in `rtb_cipher.go`

Plan:

- Audit each helper.
- Make in-place helpers truly write into `ctOut`.
- Keep `FooNew` helpers as allocation-returning functions.
- Add focused tests around helper behavior before changing implementations.

## 8. Use Constants for Cipher Sizes

Values such as `128`, `351`, `64`, `175`, `350`, and round counts are repeated throughout the package.

Plan:

- Define package constants such as:
  - `aesBlockSize`
  - `aesKeySize`
  - `aesRounds`
  - `rastaBlockSize`
  - `rastaKeySize`
  - `rastaRounds`
- Replace magic numbers where doing so improves clarity.
- Keep cryptographic parameters and formulas unchanged.

## 9. Optimize Rotation Helpers

`vectorLeftRotationInplace` and `vectorRightRotationInplace` rotate one position at a time and call `copy` repeatedly.

Plan:

- Normalize rotation count with `rotNum %= len(vector)`.
- Rotate using one temporary slice and two `copy` operations.
- Preserve in-place semantics.

## 10. Tighten Random Matrix and Vector Generation

Random generation currently ignores errors from `io.ReadFull` and SHAKE reads.

Plan:

- Return errors from generation helpers or panic with clear context during construction.
- Consider generating float matrices/vectors directly for Rasta to avoid temporary bool-to-float conversions.
- Keep generated values and rank-check logic behaviorally equivalent.

## 11. Clarify Rasta Rank Check Mutability

`rankOfMatrix` shallow-copies only the outer slice, so row mutations affect the original matrix rows.

Plan:

- Decide whether destructive rank checking is intended.
- If intended, document it clearly.
- If not intended, deep-copy rows before elimination.
- Benchmark both approaches if matrix generation time is significant.

## 12. Separate Examples From Package Logic

`test_benchmark.go` contains large runnable examples, parameter setup, and global flags.

Plan:

- Move benchmark-style code into `_test.go` benchmark files.
- Move runnable examples into examples or a command package.
- Keep `ckks_cipher` focused on reusable cipher implementation.

## 13. Improve Package Organization

The package currently keeps bitset utilities, cipher implementations, polynomial data, CKKS boolean operations, examples, and benchmark-style code in one package directory.

Plan:

- Keep behavior-preserving changes inside `ckks_cipher/`.
- Consider splitting responsibilities once tests exist:
  - bitset operations
  - AES/Rasta cipher implementations
  - CKKS boolean operations
  - S-box polynomial data and helpers
  - examples and benchmarks
- Avoid a large package split as the first change, because moving symbols can create churn before correctness coverage is in place.

## 14. Normalize Naming Conventions

Several exported and internal names use inconsistent abbreviations or mixed naming styles.

Plan:

- Prefer clear Go names over unclear abbreviations where API churn is acceptable.
- Keep common cryptographic abbreviations like AES and CKKS uppercase.
- Consider names such as:
  - `RtBCipher` -> `RealToBooleanCipher`
  - `btpParams` -> `bootstrapParams`
  - `ecd` -> `encoder`
  - `HEDecrypt` -> `HomomorphicDecrypt`
  - `ctOut` -> `ciphertextOut` or `out`
- Use consistent receiver names such as `aes`, `rasta`, `rtb`, or short type-derived names.
- Rename exported APIs only after deciding whether downstream callers depend on the current names.

## 15. Strengthen Error Handling

Some operations ignore errors or use `panic` where returning an error would be more idiomatic.

Plan:

- Replace ignored errors with checked errors, especially encryption, encoding, bootstrapping, random generation, and rescale operations.
- Add context with `fmt.Errorf("...: %w", err)`.
- Introduce package-level sentinel errors where useful, such as invalid key size, invalid bitset size, or uninitialized cipher components.
- Keep panics only for impossible internal invariants or debug-only checks.
- Change public method signatures gradually, because returning errors from currently panic-based methods affects callers.

## 16. Add Documentation

Exported types and functions currently have limited godoc coverage, and several files contain large commented-out code blocks.

Plan:

- Add package documentation describing the CKKS AES/Rasta transciphering purpose.
- Add godoc comments for exported types, constructors, and helpers.
- Document whether methods mutate inputs, allocate new ciphertexts, or require initialized encoder/encryptor/decryptor fields.
- Remove obsolete commented-out code or move useful snippets into examples/tests.

## 17. Decompose Long Functions

Some methods combine block counting, initialization, level adjustment, cipher rounds, timing, debug output, and final output adjustment.

Plan:

- Split long methods into behavior-preserving helpers:
  - calculate block count
  - initialize encrypted input/key state
  - adjust ciphertext levels
  - run AES/Rasta rounds
  - finalize output bits
- Keep helper names local and narrow until the public API is stable.
- Add tests before extracting helpers from sensitive cryptographic paths.

## 18. Add Unit Tests and Table-Driven Tests

The current plan already calls for benchmarks, but correctness tests should come before larger refactors.

Plan:

- Add table-driven tests for `BitSet`, `Xor`, rotations, counter construction, and random matrix rank helpers.
- Add small tests for boolean helper allocation/in-place semantics.
- Add golden checks for AES/Rasta setup paths where practical.
- Keep heavy CKKS integration tests behind short-mode flags or separate benchmark/integration test targets.

## 19. Add Formatting and Linting Passes

The code has inconsistent spacing, indentation, comment style, and some ignored errors.

Plan:

- Run `gofmt` and `gofmt -s` after behavior-preserving edits.
- Use `goimports` if imports become noisy after refactors.
- Add linting with `go vet`, `staticcheck`, `errcheck`, and optionally `golangci-lint`.
- Treat lint output as guidance, not a reason for broad unrelated rewrites.

## 20. Introduce Configuration Carefully

Cipher sizes, worker counts, round counts, and debug flags are currently embedded directly in constructors or methods.

Plan:

- Start with constants for fixed cipher parameters.
- Consider a small config struct for runtime choices such as debug mode and worker count.
- Keep cryptographic constants separate from operational settings.
- Preserve current constructor behavior by providing defaults.

## 21. Improve Interface Boundaries for Testing

Direct dependency on concrete Lattigo evaluators makes lightweight unit tests difficult.

Plan:

- Use interfaces only where they reduce test complexity or isolate expensive CKKS operations.
- Avoid abstracting every operation prematurely.
- Consider small internal interfaces for boolean operations or logging once tests reveal a need.

## 22. Normalize Logging

The debug-output plan can be extended into structured logging if this package is used as a library.

Plan:

- Replace direct `fmt.Print*` calls in library paths with a logger or debug callback.
- Consider `log/slog` for structured output.
- Keep examples free to print progress.
- Ensure logging remains disabled or quiet by default.

## 23. Review Method Receivers

Receiver names and pointer/value receiver choices should be consistent.

Plan:

- Use pointer receivers for methods that mutate state or avoid expensive copies.
- Use value receivers only for small immutable data where copying is intentional.
- Rename receivers consistently during nearby edits rather than as a standalone churn-heavy pass.

## Suggested Implementation Order

1. Add unit tests, benchmarks, and small golden correctness checks.
2. Run formatting/linting and fix low-risk issues such as ignored errors.
3. Gate debug printing and normalize logging hooks.
4. Add constants and obvious slice preallocation.
5. Consolidate AES/Rasta shared packing code.
6. Refactor parallel helpers and benchmark concurrency limits.
7. Audit in-place helper semantics.
8. Decompose long functions where tests cover the behavior.
9. Optimize Rasta matrix/vector generation and rotation helpers.
10. Consider package organization, naming changes, and interfaces once the core behavior is covered.

## Highest Expected Payoff

The optimizations most likely to matter first are:

- disabling debug/decrypt/print work in hot paths,
- reducing allocations during packing and encoding,
- using controlled parallelism around S-box, MixColumn, Rasta rounds, and bootstrapping,
- clarifying in-place helper semantics to prevent subtle future bugs.
