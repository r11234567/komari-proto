package diagnostics

import (
	"crypto/hpke"
	"crypto/sha256"
)

const (
	PostQuantumPublicKeySize = 1216
	RecipientPrivateKeySize  = 32
	postQuantumEncSize       = 1120
	postQuantumInfo          = "komari.diagnostics.envelope.v2"
)

// GenerateKeyV2 creates a dedicated X-Wing recipient key for a v2 archive.
func GenerateKeyV2() (publicKey, privateKey []byte, err error) {
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	privateKey, err = key.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return key.PublicKey().Bytes(), privateKey, nil
}

// SealV2 uses the X-Wing HPKE suite from draft-ietf-hpke-pq, with HKDF-SHA256
// and AES-256-GCM. The whole versioned header is authenticated as AAD.
func SealV2(publicKey []byte, header Header, record []byte) ([]byte, error) {
	if !header.validStream() || len(record) == 0 || len(record) > MaxPlaintextSize {
		return nil, ErrEnvelope
	}
	public, err := hpke.MLKEM768X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, ErrKey
	}
	header.KeyID = sha256.Sum256(publicKey)
	associated := header.encode(PostQuantumVersion)
	enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(postQuantumInfo))
	if err != nil {
		return nil, ErrKey
	}
	if len(enc) != postQuantumEncSize {
		return nil, ErrEnvelope
	}
	ciphertext, err := sender.Seal(associated[:], record)
	if err != nil {
		return nil, ErrEnvelope
	}
	result := make([]byte, 0, len(associated)+len(enc)+len(record)+tagSize)
	result = append(result, associated[:]...)
	result = append(result, enc...)
	return append(result, ciphertext...), nil
}

// OpenV2 opens an X-Wing envelope and rejects every other envelope version.
func OpenV2(privateKey, envelope []byte) (Header, []byte, error) {
	header, err := Inspect(envelope)
	if err != nil || header.Version != PostQuantumVersion {
		return Header{}, nil, ErrEnvelope
	}
	return openV2(privateKey, envelope, header)
}

func openV2(privateKey, envelope []byte, header Header) (Header, []byte, error) {
	private, err := hpke.MLKEM768X25519().NewPrivateKey(privateKey)
	if err != nil || sha256.Sum256(private.PublicKey().Bytes()) != header.KeyID {
		return Header{}, nil, ErrKey
	}
	recipient, err := hpke.NewRecipient(envelope[headerSize:headerSize+postQuantumEncSize], private, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(postQuantumInfo))
	if err != nil {
		return Header{}, nil, ErrEnvelope
	}
	record, err := recipient.Open(envelope[:headerSize], envelope[headerSize+postQuantumEncSize:])
	if err != nil {
		return Header{}, nil, ErrEnvelope
	}
	return header, record, nil
}
