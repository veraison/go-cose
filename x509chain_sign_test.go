package cose

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// signMessageWithChains builds a COSE_Sign message over payload with one
// signature per supplied PKI. Every signature carries its own x5chain in its
// own protected header; the top-level protected header carries no credentials,
// since neither the chain nor the algorithm has a single message-wide value.
func signMessageWithChains(t *testing.T, payload []byte, pkis ...testPKI) *SignMessage {
	t.Helper()

	msg := NewSignMessage()
	msg.Payload = payload

	signers := make([]Signer, 0, len(pkis))

	for _, pki := range pkis {
		sig := NewSignature()

		chain := X5Chain{
			Leaf:          pki.leaf,
			Intermediates: []*x509.Certificate{pki.intermediate},
		}
		if err := SetX5Chain(sig.Headers.Protected, chain); err != nil {
			t.Fatal(err)
		}

		msg.Signatures = append(msg.Signatures, sig)

		signer, err := NewSigner(AlgorithmES256, pki.leafKey)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, signer)
	}

	if err := msg.Sign(rand.Reader, nil, signers...); err != nil {
		t.Fatal(err)
	}

	return msg
}

func TestVerifyX5Chain_verifiesTrustedChain(t *testing.T) {
	pki := buildTestPKI(t)

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	chain := X5Chain{
		Leaf:          pki.leaf,
		Intermediates: []*x509.Certificate{pki.intermediate},
	}

	verified, err := VerifyX5Chain(chain, anchors, nil)
	if err != nil {
		t.Fatalf("VerifyX5Chain() error = %v", err)
	}

	if len(verified) == 0 {
		t.Fatal("VerifyX5Chain() returned an empty chain")
	}

	if !verified[0].Equal(pki.leaf) {
		t.Errorf("VerifyX5Chain() leaf = %v, want %v",
			verified[0].Subject, pki.leaf.Subject)
	}
}

func TestVerifyX5Chain_rejectsUntrustedChain(t *testing.T) {
	pki := buildTestPKI(t)
	other := buildTestPKI(t)

	// trust a root that did not issue this chain
	anchors, err := trustAnchorsWithoutRevocation(other.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	chain := X5Chain{
		Leaf:          pki.leaf,
		Intermediates: []*x509.Certificate{pki.intermediate},
	}

	if _, err := VerifyX5Chain(chain, anchors, nil); err == nil {
		t.Fatal("VerifyX5Chain() succeeded against an unrelated root")
	}
}

func TestVerifyX5Chain_rejectsEmptyChain(t *testing.T) {
	pki := buildTestPKI(t)

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := VerifyX5Chain(X5Chain{}, anchors, nil); err == nil {
		t.Fatal("VerifyX5Chain() succeeded on an empty chain")
	}
}

// The motivating case: one payload, two signatures, each with its own
// certificate chain, as when a signer protects a document with a traditional
// and a post-quantum credential.
func TestSignMessage_VerifyWithX5ChainAt_perSignatureChains(t *testing.T) {
	first := buildTestPKI(t)
	second := buildTestPKI(t)

	msg := signMessageWithChains(t, []byte("test payload"), first, second)

	for i, pki := range []testPKI{first, second} {
		anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
		if err != nil {
			t.Fatal(err)
		}

		verified, err := msg.VerifyWithX5ChainAt(i, nil, anchors, nil)
		if err != nil {
			t.Fatalf("VerifyWithX5ChainAt(%d) error = %v", i, err)
		}

		if !verified[0].Equal(pki.leaf) {
			t.Errorf("VerifyWithX5ChainAt(%d) leaf = %v, want %v",
				i, verified[0].Subject, pki.leaf.Subject)
		}
	}
}

// A signature must not verify against the other signature's trust anchor.
func TestSignMessage_VerifyWithX5ChainAt_doesNotCrossTrustAnchors(t *testing.T) {
	first := buildTestPKI(t)
	second := buildTestPKI(t)

	msg := signMessageWithChains(t, []byte("test payload"), first, second)

	anchors, err := trustAnchorsWithoutRevocation(first.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := msg.VerifyWithX5ChainAt(1, nil, anchors, nil); err == nil {
		t.Fatal("VerifyWithX5ChainAt(1) succeeded under signature 0's anchor")
	}
}

func TestSignMessage_VerifyWithX5ChainAt_detectsTamperedSignature(t *testing.T) {
	pki := buildTestPKI(t)
	other := buildTestPKI(t)

	msg := signMessageWithChains(t, []byte("test payload"), pki, other)

	msg.Signatures[0].Signature[len(msg.Signatures[0].Signature)-1] ^= 0xff

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	_, err = msg.VerifyWithX5ChainAt(0, nil, anchors, nil)
	if !errors.Is(err, ErrX5ChainSignature) {
		t.Fatalf("VerifyWithX5ChainAt() error = %v, want %v", err, ErrX5ChainSignature)
	}
}

func TestSignMessage_VerifyWithX5ChainAt_rejectsUnprotectedX5Chain(t *testing.T) {
	pki := buildTestPKI(t)
	other := buildTestPKI(t)

	msg := signMessageWithChains(t, []byte("test payload"), pki, other)

	msg.Signatures[1].Headers.Unprotected[HeaderLabelX5Chain] = [][]byte{pki.leafDER}

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	_, err = msg.VerifyWithX5ChainAt(1, nil, anchors, nil)
	if err == nil || !strings.Contains(err.Error(), "unprotected header not supported") {
		t.Fatalf("VerifyWithX5ChainAt() error = %v, want unprotected header rejection", err)
	}
}

func TestSignMessage_VerifyWithX5ChainAt_rejectsBadIndex(t *testing.T) {
	pki := buildTestPKI(t)
	other := buildTestPKI(t)

	msg := signMessageWithChains(t, []byte("test payload"), pki, other)

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	for _, index := range []int{-1, 2} {
		if _, err := msg.VerifyWithX5ChainAt(index, nil, anchors, nil); err == nil {
			t.Fatalf("VerifyWithX5ChainAt(%d) succeeded, want out-of-range error", index)
		}
	}
}

func TestSignMessage_VerifyWithX5ChainAt_rejectsNilMessage(t *testing.T) {
	var msg *SignMessage

	if _, err := msg.VerifyWithX5ChainAt(0, nil, TrustAnchors{}, nil); err == nil {
		t.Fatal("VerifyWithX5ChainAt() on nil SignMessage succeeded")
	}
}

func TestSignMessage_VerifyWithX5ChainAt_requiresX5Chain(t *testing.T) {
	pki := buildTestPKI(t)

	msg := NewSignMessage()
	msg.Payload = []byte("test payload")
	msg.Headers.Protected.SetAlgorithm(AlgorithmES256)
	msg.Signatures = []*Signature{NewSignature()}

	signer, err := NewSigner(AlgorithmES256, pki.leafKey)
	if err != nil {
		t.Fatal(err)
	}

	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := msg.VerifyWithX5ChainAt(0, nil, anchors, nil); err == nil {
		t.Fatal("VerifyWithX5ChainAt() succeeded without an x5chain")
	}
}

// signWithEmptySignProtected hand-builds a COSE_Sign message whose single
// signature has no protected attributes at all, while the top-level protected
// header carries both an algorithm and an x5chain. RFC 9052 Section 4.4
// permits such a signature, and SignMessage.Sign will not produce it, so it is
// built by hand here to check that VerifyWithX5ChainAt rejects it rather than
// inheriting either value from the top-level.
func signWithEmptySignProtected(
	t *testing.T, pki testPKI, payload []byte, signProtected []byte,
) *SignMessage {
	t.Helper()

	body := ProtectedHeader{}
	body.SetAlgorithm(AlgorithmES256)

	chain := X5Chain{
		Leaf:          pki.leaf,
		Intermediates: []*x509.Certificate{pki.intermediate},
	}
	if err := SetX5Chain(body, chain); err != nil {
		t.Fatal(err)
	}

	bodyBstr, err := encMode.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}

	// Sig_structure = ["Signature", body_protected, sign_protected,
	//                  external_aad, payload]
	tbs, err := encMode.Marshal([]any{
		"Signature",
		cbor.RawMessage(bodyBstr),
		cbor.RawMessage(signProtected),
		[]byte{},
		payload,
	})
	if err != nil {
		t.Fatal(err)
	}

	signer, err := NewSigner(AlgorithmES256, pki.leafKey)
	if err != nil {
		t.Fatal(err)
	}

	sigBytes, err := signer.Sign(rand.Reader, tbs)
	if err != nil {
		t.Fatal(err)
	}

	content, err := encMode.Marshal([]any{
		cbor.RawMessage(bodyBstr),
		map[any]any{},
		payload,
		[]any{[]any{cbor.RawMessage(signProtected), map[any]any{}, sigBytes}},
	})
	if err != nil {
		t.Fatal(err)
	}

	full, err := encMode.Marshal(cbor.Tag{
		Number:  CBORTagSignMessage,
		Content: cbor.RawMessage(content),
	})
	if err != nil {
		t.Fatal(err)
	}

	msg := NewSignMessage()
	if err := msg.UnmarshalCBOR(full); err != nil {
		t.Fatal(err)
	}

	return msg
}

// A signature with no protected attributes of its own must be rejected, even
// though the top-level protected header carries both an algorithm and a chain
// that would verify. Neither is message-wide, so neither can be inherited.
func TestSignMessage_VerifyWithX5ChainAt_rejectsEmptySignatureProtected(t *testing.T) {
	for _, tc := range []struct {
		name          string
		signProtected []byte
	}{
		{"zero-length bstr", []byte{0x40}},
		{"bstr .cbor {}", []byte{0x41, 0xa0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pki := buildTestPKI(t)

			msg := signWithEmptySignProtected(t, pki, []byte("test payload"), tc.signProtected)

			anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
			if err != nil {
				t.Fatal(err)
			}

			_, err = msg.VerifyWithX5ChainAt(0, nil, anchors, nil)
			if err == nil || !strings.Contains(err.Error(), "x5chain: header not set") {
				t.Fatalf("VerifyWithX5ChainAt() error = %v, want x5chain rejection", err)
			}
		})
	}
}

// A signature carrying an algorithm but no chain of its own must not fall back
// to the top-level's chain, even when that chain would verify against the anchors.
func TestSignMessage_VerifyWithX5ChainAt_doesNotInheritBodyX5Chain(t *testing.T) {
	pki := buildTestPKI(t)

	msg := NewSignMessage()
	msg.Payload = []byte("test payload")

	chain := X5Chain{
		Leaf:          pki.leaf,
		Intermediates: []*x509.Certificate{pki.intermediate},
	}
	if err := SetX5Chain(msg.Headers.Protected, chain); err != nil {
		t.Fatal(err)
	}

	msg.Signatures = []*Signature{NewSignature()}

	signer, err := NewSigner(AlgorithmES256, pki.leafKey)
	if err != nil {
		t.Fatal(err)
	}

	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatal(err)
	}

	anchors, err := trustAnchorsWithoutRevocation(pki.root.Raw)
	if err != nil {
		t.Fatal(err)
	}

	_, err = msg.VerifyWithX5ChainAt(0, nil, anchors, nil)
	if err == nil || !strings.Contains(err.Error(), "x5chain: header not set") {
		t.Fatalf("VerifyWithX5ChainAt() error = %v, want x5chain rejection", err)
	}
}

// Without algorithm in the signature's own protected header, verification must
// fail: the top-level's algorithm (if any) is never inherited.
func TestSignature_Verify_noAlgorithmInSignature(t *testing.T) {
	pki := buildTestPKI(t)

	verifier, err := NewVerifier(AlgorithmES256, pki.leafKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	sig := NewSignature()
	sig.Signature = []byte("not a real signature")

	// body protected header declares ES256, which must not be picked up
	body := ProtectedHeader{}
	body.SetAlgorithm(AlgorithmES256)

	bodyBstr, err := encMode.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}

	err = sig.Verify(verifier, bodyBstr, []byte("payload"), nil)
	if !errors.Is(err, ErrAlgorithmNotFound) {
		t.Fatalf("Signature.Verify() error = %v, want %v", err, ErrAlgorithmNotFound)
	}
}

// With no algorithm anywhere, verification must still fail as before.
func TestSignature_Verify_noAlgorithmAnywhere(t *testing.T) {
	pki := buildTestPKI(t)

	verifier, err := NewVerifier(AlgorithmES256, pki.leafKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	sig := NewSignature()
	sig.Signature = []byte("not a real signature")

	// body protected header is an empty map: no alg to inherit
	err = sig.Verify(verifier, []byte{0x41, 0xa0}, []byte("payload"), nil)
	if !errors.Is(err, ErrAlgorithmNotFound) {
		t.Fatalf("Signature.Verify() error = %v, want %v", err, ErrAlgorithmNotFound)
	}
}
