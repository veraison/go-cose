package cose_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

type TestCase struct {
	UUID        string   `json:"uuid"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Key         Key      `json:"key"`
	Alg         string   `json:"alg"`
	Sign1       *Sign1   `json:"sign1::sign"`
	Verify1     *Verify1 `json:"sign1::verify"`
}

type Key map[string]string

type Sign1 struct {
	Payload            string `json:"payload"`
	ProtectedHeaders   *CBOR  `json:"protectedHeaders"`
	UnprotectedHeaders *CBOR  `json:"unprotectedHeaders"`
	External           string `json:"external"`
	Detached           bool   `json:"detached"`
	TBS                CBOR   `json:"tbsHex"`
	Output             CBOR   `json:"expectedOutput"`
	OutputLength       int    `json:"fixedOutputLength"`
}

type Verify1 struct {
	TaggedCOSESign1 CBOR   `json:"taggedCOSESign1"`
	External        string `json:"external"`
	Verify          bool   `json:"shouldVerify"`
}

type CBOR struct {
	CBORHex  string `json:"cborHex"`
	CBORDiag string `json:"cborDiag"`
}

// Conformance samples are taken from
// https://github.com/gluecose/test-vectors.
var testCases = []struct {
	name          string
	deterministic bool
	err           string
	skip          bool
}{
	{name: "sign1-sign-0000"},
	{name: "sign1-sign-0001"},
	{name: "sign1-sign-0002"},
	{name: "sign1-sign-0003"},
	{name: "sign1-sign-0004", deterministic: true},
	{name: "sign1-sign-0005", deterministic: true},
	{name: "sign1-sign-0006", deterministic: true},
	{name: "sign1-sign-0007", deterministic: true}, // EdDSA Ed25519
	{name: "sign1-verify-0000"},
	{name: "sign1-verify-0001"},
	{name: "sign1-verify-0002"},
	{name: "sign1-verify-0003"},
	{name: "sign1-verify-0004"},
	{name: "sign1-verify-0005"},
	{name: "sign1-verify-0006"},
	{name: "sign1-verify-0007"},                      // EdDSA Ed25519
	{name: "sign1-verify-0008", deterministic: true}, // ML-DSA-44
	{name: "sign1-verify-0009"},                      // ML-DSA-65, external implementation A
	{name: "sign1-verify-0010"},                      // ML-DSA-65, external implementation B
	{name: "sign1-verify-0011"},                      // ML-DSA-65, external implementation C
	{name: "sign1-verify-negative-0000", err: "cbor: invalid protected header: cbor: require bstr type"},
	{name: "sign1-verify-negative-0001", err: "cbor: invalid protected header: cbor: protected header: require map type"},
	{name: "sign1-verify-negative-0002", err: "cbor: invalid protected header: cbor: found duplicate map key cose.headerLabelValidator{value:1} at map element index 1"},
	{name: "sign1-verify-negative-0003", err: "cbor: invalid unprotected header: cbor: found duplicate map key cose.headerLabelValidator{value:4} at map element index 1"},
	{name: "sign1-verify-negative-0004"}, // EdDSA Ed25519 invalid signature
	{name: "sign1-verify-negative-0005"}, // ML-DSA-65 wrong public key
	{name: "sign1-verify-negative-0006"}, // ML-DSA-65 signature bit flipped
	{name: "sign1-verify-negative-0007"}, // ML-DSA-65 payload bit flipped
}

func TestConformance(t *testing.T) {
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skip {
				t.SkipNow()
			}
			data, err := os.ReadFile(filepath.Join("testdata", tt.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var tc TestCase
			err = json.Unmarshal(data, &tc)
			if err != nil {
				t.Fatal(err)
			}
			if tc.Sign1 != nil {
				testSign1(t, &tc, tt.deterministic)
			} else if tc.Verify1 != nil {
				testVerify1(t, &tc, tt.err)
			} else {
				t.Fatal("test case not supported")
			}
		})
	}
}

func testVerify1(t *testing.T, tc *TestCase, wantErr string) {
	var err error
	defer func() {
		if tc.Verify1.Verify && err != nil {
			t.Fatal(err)
		} else if !tc.Verify1.Verify {
			if err == nil {
				t.Fatal("Verify1 should have failed")
			}
			if wantErr != "" {
				if got := err.Error(); !strings.Contains(got, wantErr) {
					t.Fatalf("error mismatch; want %q, got %q", wantErr, got)
				}
			}
		}
	}()
	var verifier cose.Verifier
	_, verifier, err = getSignerVerifier(tc, false, false)
	if err != nil {
		return
	}
	var sigMsg cose.Sign1Message
	err = sigMsg.UnmarshalCBOR(mustHexToBytes(tc.Verify1.TaggedCOSESign1.CBORHex))
	if err != nil {
		return
	}
	var external []byte
	if tc.Verify1.External != "" {
		external = mustHexToBytes(tc.Verify1.External)
	}
	err = sigMsg.Verify(external, verifier)
	if tc.Verify1.Verify && err != nil {
		t.Fatal(err)
	} else if !tc.Verify1.Verify && err == nil {
		t.Fatal("Verify1 should have failed")
	}
}

func testSign1(t *testing.T, tc *TestCase, deterministic bool) {
	signer, verifier, err := getSignerVerifier(tc, true, deterministic)
	if err != nil {
		t.Fatal(err)
	}
	sig := tc.Sign1
	sigMsg := cose.NewSign1Message()
	sigMsg.Payload = mustHexToBytes(sig.Payload)
	sigMsg.Headers, err = decodeHeaders(mustHexToBytes(sig.ProtectedHeaders.CBORHex), mustHexToBytes(sig.UnprotectedHeaders.CBORHex))
	if err != nil {
		t.Fatal(err)
	}
	var external []byte
	if sig.External != "" {
		external = mustHexToBytes(sig.External)
	}
	// Ed25519 signatures are deterministic and should use nil for rand
	// Other algorithms use zeroSource for reproducible test results
	var rand io.Reader = new(zeroSource)
	if tc.Alg == "EdDSA" {
		rand = nil
	}
	err = sigMsg.Sign(rand, external, signer)
	if err != nil {
		t.Fatal(err)
	}
	err = sigMsg.Verify(external, verifier)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sigMsg.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	want := mustHexToBytes(sig.Output.CBORHex)
	if !deterministic {
		got = got[:sig.OutputLength]
		want = want[:sig.OutputLength]
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("unexpected output:\nwant: %x\n got: %x", want, got)
	}
}

func getSignerVerifier(tc *TestCase, private, deterministic bool) (cose.Signer, cose.Verifier, error) {
	alg := mustNameToAlg(tc.Alg)

	switch tc.Key["kty"] {
	case "OKP":
		switch tc.Key["crv"] {
		case "Ed25519":
			// Note: Ed448 would require different key size validation (57 bytes)
			verifierKey, privateKeySigner, err := createEd25519Key(tc.Key, private)
			if err != nil {
				return nil, nil, err
			}

			var signer cose.Signer
			if private {
				signer, err = cose.NewSigner(alg, privateKeySigner)
				if err != nil {
					return nil, nil, err
				}
			}

			verifier, err := cose.NewVerifier(alg, verifierKey)
			if err != nil {
				return nil, nil, err
			}
			return signer, verifier, nil
		case "Ed448":
			// Ed448 support would go here - requires golang.org/x/crypto/ed448
			return nil, nil, errors.New("Ed448 not yet implemented")
		default:
			return nil, nil, errors.New("unsupported OKP curve: " + tc.Key["crv"])
		}
	case "AKP":
		var params mldsa.Parameters
		switch alg {
		case cose.AlgorithmMLDSA44:
			params = mldsa.MLDSA44()
		case cose.AlgorithmMLDSA65:
			params = mldsa.MLDSA65()
		case cose.AlgorithmMLDSA87:
			params = mldsa.MLDSA87()
		default:
			return nil, nil, errors.New("unsupported AKP algorithm: " + tc.Alg)
		}

		var signer cose.Signer
		if private {
			privKey, err := mldsa.NewPrivateKey(params, mustHexToBytes(tc.Key["priv"]))
			if err != nil {
				return nil, nil, err
			}
			// We only expose hedged signer in public APIs.
			// For reproducibility for the RFC we implement our own deterministic one here
			if deterministic {
				signer = &deterministicMldsaSigner{
					alg: alg,
					key: privKey,
				}
			} else {
				signer, err = cose.NewSigner(alg, privKey)
				if err != nil {
					return nil, nil, err
				}
			}
		}

		pubKey, err := mldsa.NewPublicKey(params, mustHexToBytes(tc.Key["pub"]))
		if err != nil {
			return nil, nil, err
		}
		verifier, err := cose.NewVerifier(alg, pubKey)
		if err != nil {
			return nil, nil, err
		}

		return signer, verifier, nil
	default:
		// Original implementation for RSA and EC keys
		pkey, err := getKey(tc.Key, private)
		if err != nil {
			return nil, nil, err
		}
		signer, err := cose.NewSigner(alg, pkey)
		if err != nil {
			return nil, nil, err
		}
		verifier, err := cose.NewVerifier(alg, pkey.Public())
		if err != nil {
			return nil, nil, err
		}
		return signer, verifier, nil
	}
}

var errECPublicKeyMismatch = errors.New("EC public coordinates do not match d")

func getKey(key Key, private bool) (crypto.Signer, error) {
	switch key["kty"] {
	case "RSA":
		pkey := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{
				N: mustBase64ToBigInt(key["n"]),
				E: mustBase64ToInt(key["e"]),
			},
		}
		if private {
			pkey.D = mustBase64ToBigInt(key["d"])
			pkey.Primes = []*big.Int{mustBase64ToBigInt(key["p"]), mustBase64ToBigInt(key["q"])}
			pkey.Precomputed = rsa.PrecomputedValues{
				Dp:   mustBase64ToBigInt(key["dp"]),
				Dq:   mustBase64ToBigInt(key["dq"]),
				Qinv: mustBase64ToBigInt(key["qi"]),
			}
		}
		return pkey, nil
	case "EC":
		var c elliptic.Curve
		switch key["crv"] {
		case "P-224":
			c = elliptic.P224()
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, errors.New("unsupported EC curve: " + key["crv"])
		}
		point := append([]byte{0x04}, mustBase64ToBytes(key["x"])...)
		point = append(point, mustBase64ToBytes(key["y"])...)
		pub, err := ecdsa.ParseUncompressedPublicKey(c, point)
		if err != nil {
			return nil, err
		}
		if !private {
			// only the public part is used when private is false
			return &ecdsa.PrivateKey{PublicKey: *pub}, nil
		}
		priv, err := ecdsa.ParseRawPrivateKey(c, mustBase64ToBytes(key["d"]))
		if err != nil {
			return nil, err
		}
		if !priv.PublicKey.Equal(pub) {
			return nil, errECPublicKeyMismatch
		}
		return priv, nil
	case "OKP":
		// Only Ed25519 is supported for now
		switch key["crv"] {
		case "Ed25519":
			_, privateKeySigner, err := createEd25519Key(key, private)
			if err != nil {
				return nil, err
			}
			if !private {
				// For public key only operations, we need to return a type that satisfies crypto.Signer
				// but this won't work for verify-only operations. We'll handle this in getSigner.
				return nil, errors.New("OKP public-only key not supported in this context")
			}
			return privateKeySigner, nil
		case "Ed448":
			// Ed448 support would require golang.org/x/crypto/ed448
			return nil, errors.New("Ed448 not yet implemented")
		default:
			return nil, errors.New("unsupported OKP curve: " + key["crv"])
		}
	}
	return nil, errors.New("unsupported key type: " + key["kty"])
}

func TestGetKey_ECPublicCoordinates(t *testing.T) {
	// P-256 key of sign1-sign-0000
	const (
		x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
		y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
		d = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
	)
	if _, err := getKey(Key{"kty": "EC", "crv": "P-256", "x": x, "y": y, "d": d}, true); err != nil {
		t.Fatalf("matching coordinates: unexpected error: %v", err)
	}

	// valid point belonging to a different private key (sign1-sign-0001)
	const (
		otherX = "usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8"
		otherY = "IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4"
	)
	if _, err := getKey(Key{"kty": "EC", "crv": "P-256", "x": otherX, "y": otherY, "d": d}, true); !errors.Is(err, errECPublicKeyMismatch) {
		t.Errorf("mismatched coordinates: got error %v, want %v", err, errECPublicKeyMismatch)
	}

	if _, err := getKey(Key{"kty": "EC", "crv": "P-256", "x": "", "y": "", "d": d}, true); err == nil {
		t.Error("empty coordinates: expected an error")
	}
}

// zeroSource is an io.Reader that returns an unlimited number of zero bytes.
type zeroSource struct{}

func (zeroSource) Read(b []byte) (n int, err error) {
	for i := range b {
		b[i] = 0
	}

	return len(b), nil
}

var encMode, _ = cbor.CanonicalEncOptions().EncMode()

func decodeHeaders(protected, unprotected []byte) (hdr cose.Headers, err error) {
	// test-vectors encodes the protected header as a map instead of a map wrapped in a bstr.
	// UnmarshalFromRaw expects the former, so wrap the map here before passing it to UnmarshalFromRaw.
	hdr.RawProtected, err = encMode.Marshal(protected)
	if err != nil {
		return
	}
	hdr.RawUnprotected = unprotected
	err = hdr.UnmarshalFromRaw()
	return hdr, err
}

func mustBase64ToInt(s string) int {
	return int(mustBase64ToBigInt(s).Int64())
}

func mustHexToBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustBase64ToBigInt(s string) *big.Int {
	val, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return new(big.Int).SetBytes(val)
}

func mustBase64ToBytes(s string) []byte {
	val, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return val
}

// createEd25519Key creates an Ed25519 key from test case data
func createEd25519Key(key Key, private bool) (ed25519.PublicKey, crypto.Signer, error) {
	publicKey := mustBase64ToBytes(key["x"])
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid Ed25519 public key size")
	}

	if !private {
		return ed25519.PublicKey(publicKey), nil, nil
	}

	privateKey := mustBase64ToBytes(key["d"])
	if len(privateKey) != ed25519.SeedSize {
		return nil, nil, errors.New("invalid Ed25519 private key size")
	}

	fullPrivateKey := ed25519.NewKeyFromSeed(privateKey)
	publicKeyFromPrivate := fullPrivateKey.Public().(ed25519.PublicKey)
	return publicKeyFromPrivate, fullPrivateKey, nil
}

// mustNameToAlg returns the algorithm associated to name.
// The content of name is not defined in any RFC,
// but it's what the test cases use to identify algorithms.
func mustNameToAlg(name string) cose.Algorithm {
	switch name {
	case "PS256":
		return cose.AlgorithmPS256
	case "PS384":
		return cose.AlgorithmPS384
	case "PS512":
		return cose.AlgorithmPS512
	case "RS256":
		return cose.AlgorithmRS256
	case "RS384":
		return cose.AlgorithmRS384
	case "RS512":
		return cose.AlgorithmRS512
	case "ES256":
		return cose.AlgorithmES256
	case "ES384":
		return cose.AlgorithmES384
	case "ES512":
		return cose.AlgorithmES512
	case "EdDSA":
		return cose.AlgorithmEdDSA
	case "ML-DSA-44":
		return cose.AlgorithmMLDSA44
	case "ML-DSA-65":
		return cose.AlgorithmMLDSA65
	case "ML-DSA-87":
		return cose.AlgorithmMLDSA87
	}
	panic("algorithm name not found: " + name)
}

// Test only deterministic ML-DSA based signer with a generic [crypto.Signer].
type deterministicMldsaSigner struct {
	alg cose.Algorithm
	key *mldsa.PrivateKey
}

// Algorithm returns the signing algorithm associated with the private key.
func (ms *deterministicMldsaSigner) Algorithm() cose.Algorithm {
	return ms.alg
}

func (ms *deterministicMldsaSigner) Sign(rand io.Reader, content []byte) ([]byte, error) {
	return ms.key.SignDeterministic(content, nil)
}
