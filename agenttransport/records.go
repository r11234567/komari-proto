package agenttransport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
)

const (
	recordSize          = 32 << 10
	recordsPerKey       = 1 << 16
	dataRecord     byte = 1
	metadataRecord byte = 2
	endRecord      byte = 3
)

var errRecord = errors.New("invalid protected Agent record")

type recordCipher struct {
	aead     cipher.AEAD
	key      [32]byte
	sequence uint64
	limit    uint64
}

func newRecordCipher(key []byte) (*recordCipher, error) {
	c := &recordCipher{limit: recordsPerKey}
	copy(c.key[:], key)
	return c, c.installKey(c.key[:])
}

func (c *recordCipher) installKey(key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	c.aead = aead
	return nil
}

func (c *recordCipher) nonce() ([12]byte, error) {
	var nonce [12]byte
	if c.sequence >= c.limit {
		next, err := hkdf.Expand(sha256.New, c.key[:], profile+"/record-rekey", len(c.key))
		if err != nil {
			return nonce, err
		}
		defer clear(next)
		copy(c.key[:], next)
		if err := c.installKey(c.key[:]); err != nil {
			return nonce, err
		}
		c.sequence = 0
	}
	binary.BigEndian.PutUint64(nonce[4:], c.sequence)
	c.sequence++
	return nonce, nil
}

// Use the existing five-byte streaming envelope shape on the proxy-facing hop.
// Each ciphertext authenticates its own record type and the record length.
func (c *recordCipher) seal(kind byte, data []byte) ([]byte, error) {
	if len(data) > recordSize {
		return nil, errRecord
	}
	nonce, err := c.nonce()
	if err != nil {
		return nil, err
	}
	header := make([]byte, 5, 5+1+len(data)+c.aead.Overhead())
	binary.BigEndian.PutUint32(header[1:], uint32(1+len(data)+c.aead.Overhead()))
	return c.aead.Seal(header, nonce[:], append([]byte{kind}, data...), header), nil
}

func (c *recordCipher) open(source io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(source, header[:]); err != nil {
		return 0, nil, io.ErrUnexpectedEOF
	}
	size := int(binary.BigEndian.Uint32(header[1:]))
	if header[0] != 0 || size < 1+c.aead.Overhead() || size > 1+recordSize+c.aead.Overhead() {
		return 0, nil, errRecord
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(source, data); err != nil {
		return 0, nil, io.ErrUnexpectedEOF
	}
	nonce, err := c.nonce()
	if err != nil {
		return 0, nil, err
	}
	data, err = c.aead.Open(data[:0], nonce[:], data, header[:])
	if err != nil {
		return 0, nil, errRecord
	}
	return data[0], data[1:], nil
}

type sealedBody struct {
	source    io.ReadCloser
	cipher    *recordCipher
	pending   []byte
	buffer    []byte
	sourceErr error
	finished  bool
}

func (b *sealedBody) Read(p []byte) (int, error) {
	for len(b.pending) == 0 {
		if b.finished {
			return 0, io.EOF
		}
		if b.sourceErr != nil && b.sourceErr != io.EOF {
			return 0, b.sourceErr
		}
		if b.source == nil || b.sourceErr == io.EOF {
			var err error
			b.pending, err = b.cipher.seal(endRecord, nil)
			if err != nil {
				return 0, err
			}
			b.finished = true
			break
		}
		if b.buffer == nil {
			b.buffer = make([]byte, recordSize)
		}
		n, err := b.source.Read(b.buffer)
		b.sourceErr = err
		if n > 0 {
			frame, err := b.cipher.seal(dataRecord, b.buffer[:n])
			if err != nil {
				return 0, err
			}
			b.pending = frame
		}
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *sealedBody) Close() error {
	if b.source != nil {
		return b.source.Close()
	}
	return nil
}

type openedBody struct {
	source   io.ReadCloser
	cipher   *recordCipher
	pending  []byte
	trailers http.Header
	finished bool
	readErr  error
}

func (b *openedBody) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	for len(b.pending) == 0 {
		if b.finished {
			return 0, io.EOF
		}
		kind, data, err := b.cipher.open(b.source)
		if err != nil {
			b.readErr = err
			return 0, err
		}
		switch kind {
		case dataRecord:
			if len(data) == 0 {
				b.readErr = errRecord
				return 0, b.readErr
			}
			b.pending = data
		case endRecord:
			if len(data) != 0 {
				if b.trailers == nil || decodeMetadata(data, &b.trailers) != nil {
					b.readErr = errRecord
					return 0, b.readErr
				}
			}
			// Network EOF is not an authenticated end. Reject extra bytes too,
			// including a replay of the authenticated end record.
			var extra [1]byte
			if _, err := io.ReadFull(b.source, extra[:]); err != io.EOF {
				b.readErr = errRecord
				return 0, b.readErr
			}
			b.finished = true
		default:
			b.readErr = errRecord
			return 0, b.readErr
		}
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *openedBody) Close() error { return b.source.Close() }
