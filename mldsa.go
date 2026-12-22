package cose

import (
	"crypto"
	"crypto/mldsa"
	"io"
)

// ML-DSA based signer with a generic [crypto.Signer].
type mldsaSigner struct {
	alg Algorithm
	key crypto.Signer
}

// Algorithm returns the signing algorithm associated with the private key.
func (ms *mldsaSigner) Algorithm() Algorithm {
	return ms.alg
}

// Sign signs message content with the private key.
// The resulting signature should follow RFC 9964.
//
// [*mldsa.PrivateKey] ignores rand and always uses internal randomness,
// therefore signatures are non-deterministic.
func (ms *mldsaSigner) Sign(rand io.Reader, content []byte) ([]byte, error) {
	return ms.key.Sign(rand, content, crypto.Hash(0))
}

// mldsaVerifier is a ML-DSA based verifier with golang built-in keys.
type mldsaVerifier struct {
	alg Algorithm
	key *mldsa.PublicKey
}

// Algorithm returns the signing algorithm associated with the public key.
func (mv *mldsaVerifier) Algorithm() Algorithm {
	return mv.alg
}

// Verify verifies message content with the public key, returning nil for
// success.
func (mv *mldsaVerifier) Verify(content []byte, signature []byte) error {
	if parameters, ok := algToMLDSAParameters(mv.alg); !ok || mv.key.Parameters() != parameters {
		return ErrVerification
	}
	if err := mldsa.Verify(mv.key, content, signature, nil); err != nil {
		return ErrVerification
	}
	return nil
}

func algToMLDSAParameters(alg Algorithm) (parameters mldsa.Parameters, ok bool) {
	ok = true
	switch alg {
	case AlgorithmMLDSA44:
		parameters = mldsa.MLDSA44()
	case AlgorithmMLDSA65:
		parameters = mldsa.MLDSA65()
	case AlgorithmMLDSA87:
		parameters = mldsa.MLDSA87()
	default:
		parameters = mldsa.Parameters{}
		ok = false
	}
	return
}
