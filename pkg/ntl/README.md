# ntl Go research prototype

This package implements a local-TA/local-DA Go prototype of the searchable-encryption workflow from **Nowhere to Leak**.

The SKE layer is deliberately generic. The NTL code depends only on this interface:

```go
type SKE interface {
    Gen() ([]byte, error)
    Enc(key []byte, plaintext []byte) ([]byte, error)
    Dec(key []byte, ciphertext []byte) ([]byte, error)
}
```

That mirrors the paper notation `SKE = (Gen, Enc, Dec)`. Any scheme that implements those three methods can be used by `SetupWithSKE`, `NewClientStateWithSKE`, and `NewKeyMaterialForSKE`.

The default SKE is AES-GCM from Go's standard library:

```go
client, csp, err := ntl.Setup(map[ntl.FileID]string{
    "f1": "alpha beta",
    "f2": "alpha gamma",
})
```

A custom SKE is passed explicitly:

```go
type MySKE struct{}

func (MySKE) Gen() ([]byte, error) { /* generate KSKE */ }
func (MySKE) Enc(k, m []byte) ([]byte, error) { /* encrypt */ }
func (MySKE) Dec(k, c []byte) ([]byte, error) { /* decrypt */ }

client, csp, err := ntl.SetupWithSKE(files, MySKE{})
```

Because the SKE interface intentionally has no associated-data parameter, NTL binds its own metadata into the encrypted plaintext envelopes. In particular, encrypted Dict values include the expected Dict address, and encrypted file values include the expected file ID. This keeps the package SKE-agnostic while still detecting accidental/malicious swapping of dictionary values after decryption.

Run tests:

```bash
go test ./...
```

Note: because HMAC-SHA256 is not invertible, this implementation is a stateful PRF variant rather than a literal IPRF implementation. TA and DA state stays on the user side.
