package cose

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"reflect"
	"testing"
)

func generateTestMLDSAKey(t *testing.T) *mldsa.PrivateKey {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey() error = %v", err)
	}
	return key
}

func testSignVerifyMLDSA(t *testing.T, alg Algorithm, key crypto.Signer) {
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

func Test_MLDSASigner(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)
	testSignVerifyMLDSA(t, alg, key)
}

func Test_MLDSASignerWrapped(t *testing.T) {
	wrappedKey := struct {
		crypto.Signer
	}{
		Signer: generateTestMLDSAKey(t),
	}
	testSignVerifyMLDSA(t, AlgorithmMLDSA44, wrappedKey)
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
		t.Fatalf("mldsaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
	}
}

func Test_MLDSAVerifier_Verify_AlgorithmWrong(t *testing.T) {
	// generate key
	alg := AlgorithmMLDSA44
	key := generateTestMLDSAKey(t)

	// generate a valid signature
	content, sig := signTestData(t, alg, key)

	// set up verifier with a different algorithm
	verifier := &mldsaVerifier{
		alg: AlgorithmES512,
		key: key.PublicKey(),
	}

	// verification should fail on algorithm mismatch
	if err := verifier.Verify(content, sig); err != ErrVerification {
		t.Fatalf("mldsaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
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
		t.Fatalf("mldsaVerifier.Verify() error = %v, wantErr %v", err, ErrVerification)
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

func Test_algorithmFromMLDSAParameters(t *testing.T) {
	tests := []struct {
		name   string
		params mldsa.Parameters
		want   Algorithm
	}{
		{"ML-DSA-44", mldsa.MLDSA44(), AlgorithmMLDSA44},
		{"ML-DSA-65", mldsa.MLDSA65(), AlgorithmMLDSA65},
		{"ML-DSA-87", mldsa.MLDSA87(), AlgorithmMLDSA87},
		{"zero value", mldsa.Parameters{}, AlgorithmReserved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := algorithmFromMLDSAParameters(tt.params); got != tt.want {
				t.Errorf("algorithmFromMLDSAParameters() = %v, want %v", got, tt.want)
			}
		})
	}
}
