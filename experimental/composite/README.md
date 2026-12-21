# Draft composite signatures

This optional module adapts the RFC 10073 implementation in
[jwx-go/compsig](https://github.com/jwx-go/compsig) to the go-cose Signer and
Verifier interfaces. It supports `ML-DSA-65-ES384` and `ML-DSA-87-ES384`
with the provisional `-56` and `-57` values from
[draft-ietf-jose-pq-composite-sigs-07](https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07).
Use these values for revision-pinned interoperability testing while allocation
is pending.

Pass decoded AKP `priv` or `pub` byte strings to `NewSigner` or
`NewVerifier`, respectively. Use the corresponding algorithm in the
protected COSE header, and pass the returned signer or verifier to the
usual go-cose API. The caller is responsible for decoding and checking
the key container and matching its algorithm to the selected suite.

This module keeps the Go toolchain and cryptographic dependencies separate
from the main go-cose module. On Go 1.26.10, run the tests from this directory
with `GOEXPERIMENT=jsonv2 go test ./...`.
