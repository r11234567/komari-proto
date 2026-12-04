package signatures

import (
	"crypto"
	"errors"
	"testing"
)

func TestSignRejectsInconsistentEd25519PrivateKey(t *testing.T) {
	_, private, err := Generate(Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	private[len(private)-1] ^= 1
	if _, err := Sign(Ed25519, private, []byte("fixture")); !errors.Is(err, ErrKey) {
		t.Fatalf("malformed key: %v", err)
	}
}

func TestMLDSASignerOwnsPrivateSeed(t *testing.T) {
	public, private, err := Generate(MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := ParseSigner(MLDSA65, private)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	for _, message := range [][]byte{[]byte("request"), []byte("retry")} {
		signature, err := key.Sign(nil, message, crypto.Hash(0))
		if err != nil || !Verify(MLDSA65, public, message, signature) {
			t.Fatalf("signing after clearing the input seed: %v", err)
		}
	}
}
