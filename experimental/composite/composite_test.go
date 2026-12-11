package composite

import (
	"bytes"
	"crypto/rand"
	"testing"

	compsig "github.com/jwx-go/compsig/v4"
	cose "github.com/veraison/go-cose"
)

func TestSign1(t *testing.T) {
	for _, alg := range []cose.Algorithm{AlgorithmMLDSA65ES384, AlgorithmMLDSA87ES384} {
		suite, err := signatureAlgorithm(alg)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(suite.String(), func(t *testing.T) {
			key, err := compsig.GenerateKey(suite)
			if err != nil {
				t.Fatal(err)
			}
			priv, err := key.MarshalDraftBinary()
			if err != nil {
				t.Fatal(err)
			}
			pub, err := key.Public().MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			signer, err := NewSigner(alg, priv)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := NewVerifier(alg, pub)
			if err != nil {
				t.Fatal(err)
			}
			msg := cose.NewSign1Message()
			msg.Headers.Protected[cose.HeaderLabelAlgorithm] = alg
			msg.Payload = []byte("composite COSE_Sign1")
			aad := []byte("external AAD")
			if err := msg.Sign(rand.Reader, aad, signer); err != nil {
				t.Fatal(err)
			}
			wire, err := msg.MarshalCBOR()
			if err != nil {
				t.Fatal(err)
			}
			var decoded cose.Sign1Message
			if err := decoded.UnmarshalCBOR(wire); err != nil {
				t.Fatal(err)
			}
			if err := decoded.Verify(aad, verifier); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decoded.Payload, msg.Payload) {
				t.Fatal("payload changed during round trip")
			}
			if err := decoded.Verify(nil, verifier); err == nil {
				t.Fatal("accepted signature without the signed external AAD")
			}
			for _, offset := range []int{0, len(decoded.Signature) - 1} {
				decoded.Signature[offset] ^= 1
				if err := decoded.Verify(aad, verifier); err == nil {
					t.Fatalf("accepted altered signature at byte %d", offset)
				}
				decoded.Signature[offset] ^= 1
			}

			legacy, err := key.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewSigner(alg, legacy); err == nil {
				t.Fatal("accepted legacy seed plus raw scalar encoding")
			}
			if _, err := NewVerifier(cose.AlgorithmES384, pub); err == nil {
				t.Fatal("accepted standalone ES384 as a composite")
			}
		})
	}
}
