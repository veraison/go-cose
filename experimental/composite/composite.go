// Package composite provides opt-in support for two COSE signature
// algorithms from draft-ietf-jose-pq-composite-sigs-07.
package composite

import (
	"fmt"
	"io"

	compsig "github.com/jwx-go/compsig/v4"
	"github.com/lestrrat-go/dsig"
	"github.com/lestrrat-go/jwx/v4/jwa"
	cose "github.com/veraison/go-cose"
)

const (
	// AlgorithmMLDSA65ES384 is the provisional draft-07 codepoint.
	AlgorithmMLDSA65ES384 cose.Algorithm = -56
	// AlgorithmMLDSA87ES384 is the provisional draft-07 codepoint.
	AlgorithmMLDSA87ES384 cose.Algorithm = -57
)

func signatureAlgorithm(alg cose.Algorithm) (jwa.SignatureAlgorithm, error) {
	switch alg {
	case AlgorithmMLDSA65ES384:
		return compsig.MLDSA65ES384(), nil
	case AlgorithmMLDSA87ES384:
		return compsig.MLDSA87ES384(), nil
	default:
		return jwa.SignatureAlgorithm{}, fmt.Errorf("composite: unsupported draft-07 algorithm %d", alg)
	}
}

type signer struct {
	alg cose.Algorithm
	key *compsig.PrivateKey
}

// NewSigner imports the draft-07 AKP priv bytes for the selected algorithm.
// The key is a 32-byte ML-DSA seed followed by the 64-byte DER ECPrivateKey.
func NewSigner(alg cose.Algorithm, privateKey []byte) (cose.Signer, error) {
	suite, err := signatureAlgorithm(alg)
	if err != nil {
		return nil, err
	}
	if len(privateKey) != 96 {
		return nil, fmt.Errorf("composite: expected a 96-byte draft-07 private key, got %d", len(privateKey))
	}
	key, err := compsig.NewPrivateKey(suite, privateKey)
	if err != nil {
		return nil, err
	}
	return &signer{alg: alg, key: key}, nil
}

func (s *signer) Algorithm() cose.Algorithm { return s.alg }

func (s *signer) Sign(random io.Reader, content []byte) ([]byte, error) {
	return dsig.Sign(s.key, s.key.Algorithm().String(), content, random)
}

type verifier struct {
	alg cose.Algorithm
	key *compsig.PublicKey
}

// NewVerifier imports the draft-07 AKP pub bytes for the selected algorithm.
// The key is the ML-DSA public key followed by the uncompressed P-384 point.
func NewVerifier(alg cose.Algorithm, publicKey []byte) (cose.Verifier, error) {
	suite, err := signatureAlgorithm(alg)
	if err != nil {
		return nil, err
	}
	key, err := compsig.NewPublicKey(suite, publicKey)
	if err != nil {
		return nil, err
	}
	return &verifier{alg: alg, key: key}, nil
}

func (v *verifier) Algorithm() cose.Algorithm { return v.alg }

func (v *verifier) Verify(content, signature []byte) error {
	return dsig.Verify(v.key, v.key.Algorithm().String(), content, signature)
}
