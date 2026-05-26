// Package ntl implements a research prototype of the "Nowhere to Leak"
// dynamic searchable symmetric encryption workflow.
//
// This package intentionally keeps the Trusted Authority (TA) and Deletion
// Authority (DA) on the user side.  It uses only Go standard-library
// primitives: HMAC-SHA256 as a PRF, SHA-256 as the hash function, and AES-GCM
// as the symmetric encryption scheme.
//
// Important: HMAC-SHA256 is a PRF, not an invertible PRF.  The paper's
// DelAuth inversion step is therefore replaced by local state kept in
// ClientState.  This is suitable for the local-TA/local-DA research setting,
// but it should be described as a stateful PRF variant rather than a literal
// IPRF implementation.
package ntl
