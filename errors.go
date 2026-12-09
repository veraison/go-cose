package cose

import "errors"

// Common errors
var (
	ErrAlgorithmMismatch     = errors.New("algorithm mismatch")
	ErrAlgorithmNotFound     = errors.New("algorithm not found")
	ErrAlgorithmNotSupported = errors.New("algorithm not supported")
	ErrEmptySignature        = errors.New("empty signature")
	ErrInvalidAlgorithm      = errors.New("invalid algorithm")
	ErrMissingPayload        = errors.New("missing payload")
	ErrNoSignatures          = errors.New("no signatures attached")
	ErrUnavailableHashFunc   = errors.New("hash function is not available")
	ErrVerification          = errors.New("verification error")
	ErrInvalidKey            = errors.New("invalid key")
	ErrInvalidPubKey         = errors.New("invalid public key")
	ErrInvalidPrivKey        = errors.New("invalid private key")
	ErrNotPrivKey            = errors.New("not a private key")
	ErrNotSigningKey         = errors.New("key is not for signing")
	ErrOpNotSupported        = errors.New("key_op not supported by key")
	ErrEC2NoPub              = errors.New("cannot create PublicKey from EC2 key: missing x or y")
	ErrOKPNoPub              = errors.New("cannot create PublicKey from OKP key: missing x")
	ErrAKPNoPub              = errors.New("cannot create PublicKey from AKP key")

	// x5chain verification errors. Callers may use errors.Is to branch on policy.
	ErrX5ChainNoTrust    = errors.New("x5chain: no trust anchors")
	ErrX5ChainCRLMissing = errors.New("x5chain: certificate CRL missing")
	ErrX5ChainRevoked    = errors.New("x5chain: certificate revoked")
	ErrX5ChainSignature  = errors.New("x5chain: COSE signature verification failed")
)
