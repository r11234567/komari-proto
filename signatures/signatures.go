// Package signatures handles versioned public-key signatures used by Komari.
package signatures

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"

	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
)

const (
	Ed25519 = securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519
	MLDSA65 = securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_MLDSA65
)

var ErrKey = errors.New("unsupported or invalid signing key")

func EnrollmentPollMessage(code string) []byte {
	return []byte("komari.enrollment.poll.v2\x00" + code)
}

func Generate(algorithm securityv1.SignatureAlgorithm) (public, private []byte, err error) {
	switch algorithm {
	case Ed25519:
		return ed25519.GenerateKey(nil)
	case MLDSA65:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, err
		}
		return key.PublicKey().Bytes(), key.Bytes(), nil
	default:
		return nil, nil, ErrKey
	}
}

func Public(algorithm securityv1.SignatureAlgorithm, private []byte) ([]byte, error) {
	switch algorithm {
	case Ed25519:
		if len(private) == ed25519.PrivateKeySize {
			key := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
			if bytes.Equal(key, private) {
				return key.Public().(ed25519.PublicKey), nil
			}
		}
	case MLDSA65:
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
		if err == nil {
			return key.PublicKey().Bytes(), nil
		}
	}
	return nil, ErrKey
}

func PublicAlgorithm(public []byte) securityv1.SignatureAlgorithm {
	switch len(public) {
	case ed25519.PublicKeySize:
		return Ed25519
	case mldsa.MLDSA65PublicKeySize:
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public); err == nil {
			return MLDSA65
		}
	}
	return securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
}

func Sign(algorithm securityv1.SignatureAlgorithm, private, message []byte) ([]byte, error) {
	switch algorithm {
	case Ed25519:
		if len(private) == ed25519.PrivateKeySize {
			return ed25519.Sign(private, message), nil
		}
	case MLDSA65:
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
		if err == nil {
			return key.Sign(nil, message, nil)
		}
	}
	return nil, ErrKey
}

func Verify(algorithm securityv1.SignatureAlgorithm, public, message, signature []byte) bool {
	switch algorithm {
	case Ed25519:
		return len(public) == ed25519.PublicKeySize && ed25519.Verify(public, message, signature)
	case MLDSA65:
		if len(signature) != mldsa.MLDSA65SignatureSize {
			return false
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
		return err == nil && mldsa.Verify(key, message, signature, nil) == nil
	default:
		return false
	}
}
