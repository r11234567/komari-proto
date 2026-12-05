package agenttransport

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

const (
	HandshakePath       = "/api/agent-pq/handshake"
	ProtectedHeader     = "X-Komari-PQ"
	EncapsulationHeader = "X-Komari-PQ-Enc"
	profile             = "komari.agent.http.pq.v1"
	exchangeLifetime    = 20 * time.Second
	maxExchanges        = 4096
)

var ErrAuthentication = errors.New("post-quantum Agent exchange could not be authenticated")

type exchangeRequest struct {
	Challenge       []byte
	PublicKeyDigest []byte
}

type exchangeOffer struct {
	ID        string
	Challenge []byte
	Public    []byte
	Expires   int64
	Signature []byte `json:",omitempty"`
}

func (o exchangeOffer) transcript() ([]byte, error) {
	o.Signature = nil
	body, err := json.Marshal(o)
	return append([]byte(profile+"\x00"), body...), err
}

type pendingExchange struct {
	key     hpke.PrivateKey
	info    []byte
	expires time.Time
}

type ExchangeServer struct {
	Sign      func([]byte, []byte) ([]byte, error)
	mu        sync.Mutex
	pending   map[string]pendingExchange
	nextPrune time.Time
}

func (s *ExchangeServer) Handshake(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(exchangeLifetime))
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	var request exchangeRequest
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" || s.Sign == nil ||
		readJSON(http.MaxBytesReader(w, r.Body, 512), &request) != nil || len(request.Challenge) != 32 || len(request.PublicKeyDigest) != 32 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	now := time.Now()
	key, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	id := make([]byte, 24)
	if _, err := rand.Read(id); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	expires := now.Add(exchangeLifetime)
	offer := exchangeOffer{ID: base64.RawURLEncoding.EncodeToString(id), Challenge: request.Challenge, Public: key.PublicKey().Bytes(), Expires: expires.Unix()}
	info, err := offer.transcript()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	offer.Signature, err = s.Sign(request.PublicKeyDigest, info)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !s.insert(offer.ID, pendingExchange{key: key, info: info, expires: expires}, now) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(offer)
}

func (s *ExchangeServer) insert(id string, item pendingExchange, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextPrune) || len(s.pending) >= maxExchanges {
		for id, pending := range s.pending {
			if !now.Before(pending.expires) {
				delete(s.pending, id)
			}
		}
		s.nextPrune = now.Add(time.Second)
	}
	if len(s.pending) >= maxExchanges {
		return false
	}
	if s.pending == nil {
		s.pending = make(map[string]pendingExchange)
	}
	s.pending[id] = item
	return true
}

func (s *ExchangeServer) take(id string) (pendingExchange, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	item, ok := s.pending[id]
	delete(s.pending, id)
	return item, ok && time.Now().Before(item.expires)
}

type exporter interface {
	Export(string, int) ([]byte, error)
}

func exchangeCiphers(context exporter) (request, response *recordCipher, err error) {
	for i, label := range []string{"agent request", "panel response"} {
		key, err := context.Export(label, 32)
		if err != nil {
			return nil, nil, err
		}
		state, err := newRecordCipher(key)
		clear(key)
		if err != nil {
			return nil, nil, err
		}
		if i == 0 {
			request = state
		} else {
			response = state
		}
	}
	return request, response, nil
}

func verifyOffer(offer exchangeOffer, challenge, pin []byte) ([]byte, error) {
	info, err := offer.transcript()
	now := time.Now()
	if err != nil || !bytes.Equal(offer.Challenge, challenge) || len(offer.ID) != 32 ||
		offer.Expires <= now.Add(-time.Minute).Unix() || offer.Expires > now.Add(2*time.Minute).Unix() ||
		!signatures.Verify(signatures.MLDSA65, pin, info, offer.Signature) {
		return nil, ErrAuthentication
	}
	return info, nil
}

func readJSON(r io.Reader, target any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func decodeMetadata(data []byte, target any) error { return readJSON(bytes.NewReader(data), target) }
