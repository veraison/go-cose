package cose

import (
	"crypto/mldsa"
	"crypto/rand"
	"reflect"
	"testing"
)

func generateTestMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mlsda.GenerateKey() error = %v", err)
	}
	return key
}

func Test_MLDSASigner(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// set up signer
	signer, err := NewSigner(alg, key)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}
	if _, ok := signer.(*mldsaSigner); !ok {
		t.Fatalf("NewSigner() type = %v, want *mldsaSigner", reflect.TypeOf(signer))
	}
	if got := signer.Algorithm(); got != alg {
		t.Fatalf("Algorithm() = %v, want %v", got, alg)
	}

	// sign / verify round trip
	// see also conformance_test.go for strict tests.
	content := []byte("hello world, مرحبا بالعالم")
	sig, err := signer.Sign(rand.Reader, content)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	verifier, err := NewVerifier(alg, key.Public())
	if err != nil {
		t.Fatalf("NewVerifier() error = %v", err)
	}
	if err := verifier.Verify(content, sig); err != nil {
		t.Fatalf("Verifier.Verify() error = %v", err)
	}

	// Digest signing is not supported by ML-DSA signer
	_, ok := signer.(DigestSigner)
	if ok {
		t.Fatalf("signer should not support DigestSigner")
	}
}

func Test_MLDSAVerifier_Verify_Success(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// generate a valid signature
	content, sig := signTestData(t, alg, key)

	// set up verifier
	verifier, err := NewVerifier(alg, key.Public())
	if err != nil {
		t.Fatalf("NewVerifier() error = %v", err)
	}
	if _, ok := verifier.(*mldsaVerifier); !ok {
		t.Fatalf("NewVerifier() type = %v, want *mldsaVerifier", reflect.TypeOf(verifier))
	}
	if got := verifier.Algorithm(); got != alg {
		t.Fatalf("Algorithm() = %v, want %v", got, alg)
	}

	// verify round trip
	if err := verifier.Verify(content, sig); err != nil {
		t.Fatalf("rsaVerifier.Verify() error = %v", err)
	}
}

func Test_MLDSAVerifier_Verify_AlgorithmMismatch(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// generate a valid signature
	content, sig := signTestData(t, alg, key)

	// set up verifier with a different algorithm
	verifier := &mldsaVerifier{
		alg: AlgorithmMLDSA87,
		key: key.PublicKey(),
	}

	// verification should fail on algorithm mismatch
	if err := verifier.Verify(content, sig); err != ErrVerification {
		t.Fatalf("mlsdaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
	}
}

func Test_MLDSAVerifier_Verify_KeyMismatch(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// generate a valid signature
	content, sig := signTestData(t, alg, key)

	// set up verifier with a different key / new key
	key = generateTestMLDSAKey(t)
	verifier := &mldsaVerifier{
		alg: alg,
		key: key.PublicKey(),
	}

	// verification should fail on key mismatch
	if err := verifier.Verify(content, sig); err != ErrVerification {
		t.Fatalf("mlsdaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
	}
}

func Test_MLDSAVerifier_Verify_InvalidSignature(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// generate a valid signature with a tampered one
	content, sig := signTestData(t, alg, key)
	tamperedSig := make([]byte, len(sig))
	copy(tamperedSig, sig)
	tamperedSig[0]++

	// set up verifier with a different algorithm
	verifier := &mldsaVerifier{
		alg: alg,
		key: key.PublicKey(),
	}

	// verification should fail on invalid signature
	tests := []struct {
		name      string
		signature []byte
	}{
		{
			name:      "nil signature",
			signature: nil,
		},
		{
			name:      "empty signature",
			signature: []byte{},
		},
		{
			name:      "incomplete signature",
			signature: sig[:len(sig)-2],
		},
		{
			name:      "tampered signature",
			signature: tamperedSig,
		},
		{
			name:      "too many signature bytes",
			signature: append(sig, 0),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := verifier.Verify(content, tt.signature); err != ErrVerification {
				t.Errorf("mldsaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
			}
		})
	}
}
