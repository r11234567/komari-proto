package agenttransport

import (
	"bytes"
	"crypto"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

const (
	HandshakePath        = "/api/agent-pq/handshake"
	ProtectedHeader      = "X-Komari-PQ"
	sequenceHeader       = "X-Komari-PQ-Seq"
	sessionMissingHeader = "X-Komari-PQ-Session-Missing"
	profile              = "komari.agent.http.pq.v2"
	handshakeTimeout     = 5 * time.Second
	sessionLifetime      = 15 * time.Minute
	guestLifetime        = time.Minute
	offerClockSkew       = 2 * time.Minute
)

var ErrAuthentication = errors.New("post-quantum Agent session could not be authenticated")

type exchangeRequest struct {
	Public          []byte
	PublicKeyDigest [sha256.Size]byte
}

type exchangeOffer struct {
	ID                 string
	Origin             string
	ClientPublicDigest [sha256.Size]byte
	Encapsulation      []byte
	Expires            int64
	GuestExpires       int64
	Delegation         Delegation
	Signature          []byte `json:",omitempty"`
}

// Delegation authorizes an in-memory transport signer for one HTTPS origin.
// The parent signing key is used to issue this certificate outside request handling.
type Delegation struct {
	Origin       string
	Public       []byte
	ParentDigest [sha256.Size]byte
	Expires      int64
	Signature    []byte `json:",omitempty"`
}

func (d Delegation) transcript() []byte {
	d.Signature = nil
	body, _ := json.Marshal(d)
	return append([]byte(profile+"/delegation\x00"), body...)
}

func (o exchangeOffer) transcript() []byte {
	o.Signature = nil
	body, _ := json.Marshal(o)
	return append([]byte(profile+"/session\x00"), body...)
}

func CanonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("post-quantum Agent transport requires an HTTPS origin")
	}
	return "https://" + authority(u), nil
}

func HasOrigin(header http.Header) bool {
	for name := range header {
		if strings.EqualFold(name, "Origin") {
			return true
		}
	}
	return false
}

type ExchangeServer struct {
	origin         string
	clientIP       func(*http.Request) string
	signer         crypto.Signer
	public         []byte
	mu             sync.Mutex
	pins           map[[sha256.Size]byte]Delegation
	sessions       map[string]*serverSession
	peers          map[string]*peerBudget
	guestCount     int
	guestByPeer    map[string]int
	trustedByAgent map[string]int
	nextPrune      time.Time
	global         bucket
	handshakes     chan struct{}
	requestIntros  chan struct{}
	guestBodies    chan struct{}
}

// NewExchangeServer creates an isolated transport signer. The configured public
// origin must also be enforced by the caller using its trusted proxy policy.
func NewExchangeServer(origin string, clientIP func(*http.Request) string) (*ExchangeServer, error) {
	origin, err := CanonicalOrigin(origin)
	if err != nil {
		return nil, err
	}
	public, seed, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	signer, _, err := signatures.ParseSigner(signatures.MLDSA65, seed)
	if err != nil {
		return nil, err
	}
	return &ExchangeServer{
		origin: origin, clientIP: clientIP, signer: signer, public: public,
		pins: make(map[[sha256.Size]byte]Delegation), sessions: make(map[string]*serverSession),
		peers: make(map[string]*peerBudget), guestByPeer: make(map[string]int), trustedByAgent: make(map[string]int),
		handshakes: make(chan struct{}, 32), requestIntros: make(chan struct{}, 64), guestBodies: make(chan struct{}, 24),
	}, nil
}

func (s *ExchangeServer) Delegate(public []byte, signer crypto.Signer, deadline time.Time) (Delegation, error) {
	d := Delegation{Origin: s.origin, Public: bytes.Clone(s.public), ParentDigest: sha256.Sum256(public), Expires: deadline.Unix()}
	var err error
	d.Signature, err = signer.Sign(nil, d.transcript(), crypto.Hash(0))
	return d, err
}

// SetDelegations replaces the live pins together, including retiring keys in
// their grace period. A removed pin can no longer open new requests.
func (s *ExchangeServer) SetDelegations(delegations []Delegation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pins := make(map[[sha256.Size]byte]Delegation, len(delegations))
	for _, d := range delegations {
		pins[d.ParentDigest] = d
	}
	s.pins = pins
	s.prune(time.Now())
}

func (s *ExchangeServer) Handshake(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || HasOrigin(r.Header) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	peer := peerKey(s.clientIP, r)
	if !s.admitHandshake(peer, time.Now()) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	select {
	case s.handshakes <- struct{}{}:
		defer func() { <-s.handshakes }()
	default:
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(handshakeTimeout))
	defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	if r.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var request exchangeRequest
	if readJSON(http.MaxBytesReader(w, r.Body, 4096), &request) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	now := time.Now()
	s.mu.Lock()
	delegation, ok := s.pins[request.PublicKeyDigest]
	atCapacity := s.guestByPeer[peer] >= maxGuestPerPeer
	s.mu.Unlock()
	if !ok || delegation.Expires <= now.Unix() {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if atCapacity {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	public, err := hpke.MLKEM768X25519().NewPublicKey(request.Public)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	offer := exchangeOffer{
		ID: newSessionID(), Origin: s.origin, ClientPublicDigest: sha256.Sum256(request.Public),
		Expires: now.Add(sessionLifetime).Unix(), Delegation: delegation,
		GuestExpires: now.Add(guestLifetime).Unix(),
	}
	enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.ExportOnly(), []byte(profile+"/session\x00"+s.origin))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	offer.Encapsulation = enc
	offer.Signature, err = s.signer.Sign(nil, offer.transcript(), crypto.Hash(0))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	root, err := sender.Export(offer.ID, 32)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer clear(root)
	session := &serverSession{peer: peer, expires: time.Unix(offer.Expires, 0), guestUntil: time.Unix(offer.GuestExpires, 0), pin: request.PublicKeyDigest}
	copy(session.root[:], root)
	if !s.insert(offer.ID, session, now) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(offer)
}

func verifyOffer(offer exchangeOffer, origin string, clientPublic, pin []byte) error {
	_, _, err := verifyOfferAt(offer, origin, clientPublic, pin, time.Now())
	return err
}

func verifyOfferAt(offer exchangeOffer, origin string, clientPublic, pin []byte, now time.Time) (time.Time, time.Time, error) {
	d := offer.Delegation
	if offer.Origin != origin || len(offer.ID) != 32 || offer.ClientPublicDigest != sha256.Sum256(clientPublic) ||
		d.Origin != origin || d.ParentDigest != sha256.Sum256(pin) {
		return time.Time{}, time.Time{}, ErrAuthentication
	}
	if offer.GuestExpires <= 0 || offer.Expires < offer.GuestExpires ||
		offer.Expires-offer.GuestExpires > int64(sessionLifetime.Seconds()) {
		return time.Time{}, time.Time{}, ErrAuthentication
	}
	skewSec := int64(offerClockSkew.Seconds())
	nowUnix := now.Unix()
	if offer.Expires+skewSec <= nowUnix || offer.Expires > now.Add(sessionLifetime+offerClockSkew).Unix() ||
		offer.GuestExpires+skewSec <= nowUnix || offer.GuestExpires > now.Add(guestLifetime+offerClockSkew).Unix() ||
		d.Expires+skewSec <= nowUnix {
		return time.Time{}, time.Time{}, ErrAuthentication
	}
	if !signatures.Verify(signatures.MLDSA65, pin, d.transcript(), d.Signature) ||
		!signatures.Verify(signatures.MLDSA65, d.Public, offer.transcript(), offer.Signature) {
		return time.Time{}, time.Time{}, ErrAuthentication
	}
	localExpires := time.Unix(offer.Expires, 0)
	localGuestUntil := time.Unix(offer.GuestExpires, 0)
	if offer.Expires-offer.GuestExpires == int64((sessionLifetime - guestLifetime).Seconds()) {
		offset := localExpires.Add(-sessionLifetime).Sub(now)
		if offset > offerClockSkew {
			offset = offerClockSkew
		} else if offset < -offerClockSkew {
			offset = -offerClockSkew
		}
		localExpires = localExpires.Add(-offset)
		localGuestUntil = localGuestUntil.Add(-offset)
	}
	return localExpires, localGuestUntil, nil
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
