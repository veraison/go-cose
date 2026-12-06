package cose

import (
	"crypto"
	"slices"
	"strconv"
)

// Signature algorithms supported by this library.
//
// When using an algorithm which requires hashing,
// make sure the associated hash function is linked to the binary.
const (
	// RSASSA-PSS w/ SHA-256 by RFC 8230.
	// Requires an available crypto.SHA256.
	AlgorithmPS256 Algorithm = -37

	// RSASSA-PSS w/ SHA-384 by RFC 8230.
	// Requires an available crypto.SHA384.
	AlgorithmPS384 Algorithm = -38

	// RSASSA-PSS w/ SHA-512 by RFC 8230.
	// Requires an available crypto.SHA512.
	AlgorithmPS512 Algorithm = -39

	// ECDSA w/ SHA-256 by RFC 8152.
	// Requires an available crypto.SHA256.
	AlgorithmES256 Algorithm = -7

	// ECDSA w/ SHA-384 by RFC 8152.
	// Requires an available crypto.SHA384.
	AlgorithmES384 Algorithm = -35

	// ECDSA w/ SHA-512 by RFC 8152.
	// Requires an available crypto.SHA512.
	AlgorithmES512 Algorithm = -36

	// PureEdDSA by RFC 8152.
	//
	// Deprecated: use [AlgorithmEdDSA] instead, which has
	// the same value but with a more accurate name.
	AlgorithmEd25519 Algorithm = -8

	// PureEdDSA by RFC 8152.
	AlgorithmEdDSA Algorithm = -8

	// ML-DSA-44 by RFC 9964.
	AlgorithmMLDSA44 Algorithm = -48

	// ML-DSA-65 by RFC 9964.
	AlgorithmMLDSA65 Algorithm = -49

	// ML-DSA-87 by RFC 9964.
	AlgorithmMLDSA87 Algorithm = -50
)

var supportedSignatureAlgorithms = []Algorithm{
	AlgorithmPS256, AlgorithmPS384, AlgorithmPS512,
	AlgorithmES256, AlgorithmES384, AlgorithmES512,
	AlgorithmEd25519, AlgorithmEdDSA,
	AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87,
}

// Signature algorithms known, but not supported by this library.
//
// Signers and Verifiers requiring the algorithms below are not
// directly supported by this library. They need to be provided
// as an external [Signer] or [Verifier] implementation.
//
// An example use case where RS256 is allowed and used is in
// WebAuthn: https://www.w3.org/TR/webauthn-2/#sctn-sample-registration.
const (
	// RSASSA-PKCS1-v1_5 using SHA-256 by RFC 8812.
	AlgorithmRS256 Algorithm = -257

	// RSASSA-PKCS1-v1_5 using SHA-384 by RFC 8812.
	AlgorithmRS384 Algorithm = -258

	// RSASSA-PKCS1-v1_5 using SHA-512 by RFC 8812.
	AlgorithmRS512 Algorithm = -259
)

var knownSignatureAlgorithms = []Algorithm{
	AlgorithmRS256, AlgorithmRS384, AlgorithmRS512,
}

// Hash algorithms by RFC 9054.
const (
	// SHA-256 by RFC 9054.
	AlgorithmSHA256 Algorithm = -16

	// SHA-384 by RFC 9054.
	AlgorithmSHA384 Algorithm = -43

	// SHA-512 by RFC 9054.
	AlgorithmSHA512 Algorithm = -44
)

var supportedHashAlgorithms = []Algorithm{
	AlgorithmSHA256, AlgorithmSHA384, AlgorithmSHA512,
}

// ECDH key agreement algorithms by RFC 9053.
//
// These algorithms are not used by this library. They are defined to
// validate and describe COSE_Key objects for key agreement.
const (
	// ECDH ES w/ HKDF - generate key directly by RFC 9053.
	AlgorithmECDHESHKDF256 Algorithm = -25

	// ECDH ES w/ HKDF - generate key directly by RFC 9053.
	AlgorithmECDHESHKDF512 Algorithm = -26

	// ECDH SS w/ HKDF - generate key directly by RFC 9053.
	AlgorithmECDHSSHKDF256 Algorithm = -27

	// ECDH SS w/ HKDF - generate key directly by RFC 9053.
	AlgorithmECDHSSHKDF512 Algorithm = -28

	// ECDH ES w/ Concat KDF and AES Key Wrap w/ 128-bit key by RFC 9053.
	AlgorithmECDHESA128KW Algorithm = -29

	// ECDH ES w/ Concat KDF and AES Key Wrap w/ 192-bit key by RFC 9053.
	AlgorithmECDHESA192KW Algorithm = -30

	// ECDH ES w/ Concat KDF and AES Key Wrap w/ 256-bit key by RFC 9053.
	AlgorithmECDHESA256KW Algorithm = -31

	// ECDH SS w/ Concat KDF and AES Key Wrap w/ 128-bit key by RFC 9053.
	AlgorithmECDHSSA128KW Algorithm = -32

	// ECDH SS w/ Concat KDF and AES Key Wrap w/ 192-bit key by RFC 9053.
	AlgorithmECDHSSA192KW Algorithm = -33

	// ECDH SS w/ Concat KDF and AES Key Wrap w/ 256-bit key by RFC 9053.
	AlgorithmECDHSSA256KW Algorithm = -34
)

var supportedKeyAgreementAlgorithms = []Algorithm{
	AlgorithmECDHESHKDF256, AlgorithmECDHESHKDF512,
	AlgorithmECDHSSHKDF256, AlgorithmECDHSSHKDF512,
	AlgorithmECDHESA128KW, AlgorithmECDHESA192KW, AlgorithmECDHESA256KW,
	AlgorithmECDHSSA128KW, AlgorithmECDHSSA192KW, AlgorithmECDHSSA256KW,
}

// AlgorithmReserved represents a reserved algorithm value by RFC 9053.
const AlgorithmReserved Algorithm = 0

var allAlgorithms = slices.Concat(
	supportedSignatureAlgorithms, knownSignatureAlgorithms,
	supportedHashAlgorithms, supportedKeyAgreementAlgorithms,
)

// Algorithm represents an IANA algorithm entry in the COSE Algorithms registry.
//
// # See Also
//
// COSE Algorithms: https://www.iana.org/assignments/cose/cose.xhtml#algorithms
//
// RFC 8152 section 16.4: https://datatracker.ietf.org/doc/html/rfc8152#section-16.4
type Algorithm int64

// reservedName is the name of the reserved value of the COSE registries.
const reservedName = "Reserved"

// String returns the name of the algorithm
func (a Algorithm) String() string {
	switch a {
	case AlgorithmPS256:
		return "PS256"
	case AlgorithmPS384:
		return "PS384"
	case AlgorithmPS512:
		return "PS512"
	case AlgorithmRS256:
		return "RS256"
	case AlgorithmRS384:
		return "RS384"
	case AlgorithmRS512:
		return "RS512"
	case AlgorithmES256:
		return "ES256"
	case AlgorithmES384:
		return "ES384"
	case AlgorithmES512:
		return "ES512"
	case AlgorithmEdDSA:
		// As stated in RFC 8152 section 8.2, only the pure EdDSA version is
		// used for COSE.
		return "EdDSA"
	case AlgorithmMLDSA44:
		return "ML-DSA-44"
	case AlgorithmMLDSA65:
		return "ML-DSA-65"
	case AlgorithmMLDSA87:
		return "ML-DSA-87"
	case AlgorithmECDHESHKDF256:
		return "ECDH-ES + HKDF-256"
	case AlgorithmECDHESHKDF512:
		return "ECDH-ES + HKDF-512"
	case AlgorithmECDHSSHKDF256:
		return "ECDH-SS + HKDF-256"
	case AlgorithmECDHSSHKDF512:
		return "ECDH-SS + HKDF-512"
	case AlgorithmECDHESA128KW:
		return "ECDH-ES + A128KW"
	case AlgorithmECDHESA192KW:
		return "ECDH-ES + A192KW"
	case AlgorithmECDHESA256KW:
		return "ECDH-ES + A256KW"
	case AlgorithmECDHSSA128KW:
		return "ECDH-SS + A128KW"
	case AlgorithmECDHSSA192KW:
		return "ECDH-SS + A192KW"
	case AlgorithmECDHSSA256KW:
		return "ECDH-SS + A256KW"
	case AlgorithmReserved:
		return reservedName
	case AlgorithmSHA256:
		return "SHA-256"
	case AlgorithmSHA384:
		return "SHA-384"
	case AlgorithmSHA512:
		return "SHA-512"
	default:
		return "Algorithm(" + strconv.FormatInt(int64(a), 10) + ")"
	}
}

// hashFunc returns the hash associated with the algorithm supported by this
// library.
func (a Algorithm) hashFunc() crypto.Hash {
	switch a {
	case AlgorithmPS256, AlgorithmES256, AlgorithmSHA256:
		return crypto.SHA256
	case AlgorithmPS384, AlgorithmES384, AlgorithmSHA384:
		return crypto.SHA384
	case AlgorithmPS512, AlgorithmES512, AlgorithmSHA512:
		return crypto.SHA512
	default:
		return 0
	}
}

// computeHash computes the digest using the hash specified in the algorithm.
func (a Algorithm) computeHash(data []byte) ([]byte, error) {
	return computeHash(a.hashFunc(), data)
}

// computeHash computes the digest using the given hash.
func computeHash(h crypto.Hash, data []byte) ([]byte, error) {
	if !h.Available() {
		return nil, ErrUnavailableHashFunc
	}
	hh := h.New()
	if _, err := hh.Write(data); err != nil {
		return nil, err
	}
	return hh.Sum(nil), nil
}
