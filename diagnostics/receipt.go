package diagnostics

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

var ErrReceipt = errors.New("invalid diagnostic receipt")

const receiptDomain = "komari.diagnostics.receipt.v1\x00"
const postQuantumReceiptDomain = "komari.diagnostics.receipt.v2\x00"
const MaxReceiptSize = 8 << 10

// Receipt binds a receiver's clock reading to the exact encrypted bytes.
type Receipt struct {
	Digest     [sha256.Size]byte
	ReceivedAt time.Time
	Signature  []byte
}

// SignReceipt is called after the encrypted record is committed to storage.
// Its signing key is distinct from the key that opens records.
func SignReceipt(key ed25519.PrivateKey, envelope []byte, receivedAt time.Time) (Receipt, error) {
	if len(key) != ed25519.PrivateKeySize || !receiptTimeValid(receivedAt) {
		return Receipt{}, ErrReceipt
	}
	if header, err := Inspect(envelope); err != nil || header.Version != Version {
		return Receipt{}, ErrEnvelope
	}
	receipt := Receipt{Digest: sha256.Sum256(envelope), ReceivedAt: receivedAt.UTC()}
	receipt.Signature = ed25519.Sign(key, receipt.signingInput(receiptDomain))
	return receipt, nil
}

func SignReceiptV2(key, envelope []byte, receivedAt time.Time) (Receipt, error) {
	if !receiptTimeValid(receivedAt) {
		return Receipt{}, ErrReceipt
	}
	if header, err := Inspect(envelope); err != nil || header.Version != PostQuantumVersion {
		return Receipt{}, ErrEnvelope
	}
	receipt := Receipt{Digest: sha256.Sum256(envelope), ReceivedAt: receivedAt.UTC()}
	var err error
	receipt.Signature, err = signatures.Sign(signatures.MLDSA65, key, receipt.signingInput(postQuantumReceiptDomain))
	if err != nil {
		return Receipt{}, ErrReceipt
	}
	return receipt, nil
}

func (r Receipt) Verify(key []byte, envelope []byte) error {
	if !receiptTimeValid(r.ReceivedAt) {
		return ErrReceipt
	}
	header, err := Inspect(envelope)
	if err != nil {
		return err
	}
	algorithm, domain := signatures.Ed25519, receiptDomain
	if header.Version == PostQuantumVersion {
		algorithm, domain = signatures.MLDSA65, postQuantumReceiptDomain
	}
	if sha256.Sum256(envelope) != r.Digest || !signatures.Verify(algorithm, key, r.signingInput(domain), r.Signature) {
		return ErrReceipt
	}
	return nil
}

func (r Receipt) signingInput(domain string) []byte {
	input := append([]byte(domain), r.Digest[:]...)
	input = binary.BigEndian.AppendUint64(input, uint64(r.ReceivedAt.Unix()))
	return binary.BigEndian.AppendUint32(input, uint32(r.ReceivedAt.Nanosecond()))
}

func receiptTimeValid(at time.Time) bool { return at.Unix() > 0 && at.Year() <= 9999 }
