# AES-CTR SKE Implementation Plan

## Goal

Add a standard AES-CTR symmetric cipher package under `pkg/ske/aes_ctr` with the same public shape used by `pkg/ske/hera` and `pkg/ske/rubato`:

- `SchemeID() string`
- `Gen() ([]byte, error)`
- `ValidateKey(key []byte) error`
- `Enc(key []byte, plaintext []byte) ([]byte, error)`
- `Dec(key []byte, ciphertext []byte) ([]byte, error)`

The package should be the non-homomorphic counterpart for the AES-CTR logic used by `pkg/he/rtb_ciphers.AESCtr`, but implemented with Go's standard AES primitives.

## Existing Context

- `pkg/he/rtb_ciphers/aes_ctr.go` homomorphically evaluates AES over a counter input:
  - AES block size is 128 bits / 16 bytes.
  - The implementation encrypts counter blocks with AES-like round functions and XORs the keystream with data.
  - The current HE path uses an all-zero IV in its high-level decrypt methods.
- `pkg/ske/hera` and `pkg/ske/rubato` define the SKE-facing API style:
  - Constructor validates parameters.
  - `SchemeID` returns a package constant.
  - `Gen` creates a fresh secret key.
  - `ValidateKey` performs package-specific key validation.
  - `Enc` and `Dec` reject empty inputs and return errors rather than panicking.
- Hera and Rubato encode ciphertexts as field-element envelopes because their plaintext space is a finite field. AES-CTR should stay byte-native because AES-CTR is naturally a byte stream cipher.

## Proposed API

Create `pkg/ske/aes_ctr/aes_ctr.go`:

```go
package aes_ctr

const AESCTRSchemeID = "AES-CTR"

type AESCTR struct {
	nonce []byte
}

func NewAESCTR(nonce []byte) (*AESCTR, error)
func (a AESCTR) SchemeID() string
func (a AESCTR) Gen() ([]byte, error)
func (a AESCTR) ValidateKey(key []byte) error
func (a AESCTR) Enc(key []byte, plaintext []byte) ([]byte, error)
func (a AESCTR) Dec(key []byte, ciphertext []byte) ([]byte, error)
```

Recommended defaults:

- Accept only AES-128 keys initially: `16` bytes.
- Use a 16-byte CTR IV/counter block because `cipher.NewCTR` requires a block-sized IV.
- If `NewAESCTR(nil)` is called, use the deterministic project nonce seed from `pkg/ske` expanded to a 16-byte IV:
  - first 8 bytes: `ske.DefaultNonce()` or `ske.FillNonce(..., DefaultNonceSeed, 0)`
  - last 8 bytes: zero counter suffix
- If a nonce is provided, require exactly 16 bytes and clone it into the struct.

This keeps the package easy to align with the HE AES implementation while leaving room for later AES-192/AES-256 support.

## Encryption Semantics

Use standard library packages:

- `crypto/aes`
- `crypto/cipher`
- `crypto/rand`
- `errors` / `fmt`

Implementation outline:

1. `Gen`
   - Allocate `16` bytes.
   - Fill with `rand.Read`.
   - Return the raw key bytes.
2. `ValidateKey`
   - Check `len(key) == 16`.
   - Return an error such as `aes_ctr: invalid key length: got %d, want 16`.
3. `Enc`
   - Validate the key.
   - Reject empty plaintext with `aes_ctr: empty plaintext`.
   - Build `aes.NewCipher(key)`.
   - Create `cipher.NewCTR(block, clone(a.nonce))`.
   - Allocate ciphertext with the same length as plaintext.
   - Call `stream.XORKeyStream(ciphertext, plaintext)`.
   - Return raw ciphertext bytes.
4. `Dec`
   - Validate the key.
   - Reject empty ciphertext with `aes_ctr: empty ciphertext`.
   - Repeat the same CTR stream setup.
   - XOR ciphertext to plaintext.
   - Return raw plaintext bytes.

CTR mode encryption and decryption are identical; keep separate `Enc` and `Dec` methods anyway to match Hera/Rubato and provide distinct validation messages.

## Counter/Nonce Alignment Notes

The homomorphic `AESCtr` code currently encrypts an IV/counter-like input and uses an all-zero IV in `HEDecrypt`. For the first SKE implementation:

- Use a deterministic default IV so tests are reproducible and the result can be compared against HE AES-CTR later.
- Keep IV ownership in the `AESCTR` instance, not in each ciphertext envelope, to match Hera's current deterministic nonce behavior.
- Document that reusing a key and IV for multiple plaintexts is not secure for production CTR usage.

If production-safe randomized encryption is needed later, add a ciphertext envelope:

- prefix the 16-byte IV to the ciphertext in `Enc`
- read and validate that prefix in `Dec`
- keep deterministic mode only for HE comparison tests

## Tests

Create `pkg/ske/aes_ctr/aes_ctr_test.go` with focused coverage:

1. `TestAESCTRRoundTrip`
   - Construct with `NewAESCTR(nil)`.
   - Generate a key.
   - Encrypt and decrypt arbitrary bytes including zeroes and non-ASCII byte values.
   - Assert byte-for-byte equality.
2. `TestAESCTRKnownVector`
   - Use a NIST SP 800-38A AES-128 CTR test vector:
     - key `2b7e151628aed2a6abf7158809cf4f3c`
     - IV `f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`
     - plaintext block `6bc1bee22e409f96e93d7e117393172a`
     - ciphertext block `874d6191b620e3261bef6864990db6ce`
   - This confirms the implementation uses standard CTR counter ordering.
3. `TestAESCTRValidateKey`
   - Reject nil, short, and long keys.
   - Accept exactly 16 bytes.
4. `TestAESCTRErrors`
   - Reject empty plaintext in `Enc`.
   - Reject empty ciphertext in `Dec`.
   - Reject invalid IV length in `NewAESCTR`.
5. Optional compatibility test
   - If a plain AES keystream comparison hook is added to `pkg/he/rtb_ciphers`, compare one default-IV block against the SKE AES-CTR keystream.

## File Layout

```text
pkg/ske/aes_ctr/
  aes_ctr.go
  aes_ctr_test.go
  plan.md
```

No parameter file is necessary for the initial AES-128-only version. If AES-192/AES-256 support becomes useful, add a small `Parameter` type later with `KeySize` and `BlockSize`, mirroring the constructor style of Hera and Rubato.

## Implementation Order

1. Add `aes_ctr.go` with constants, struct, constructor, key generation, validation, and CTR stream helper.
2. Add round-trip and validation tests.
3. Add the NIST known-vector test.
4. Run `go test ./pkg/ske/aes_ctr`.
5. Run broader `go test ./pkg/ske/...` if dependency state allows it.
6. Revisit HE compatibility once the plain AES package is stable.

