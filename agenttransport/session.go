package agenttransport

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"time"
)

const (
	maxGuestSessions   = 256
	maxGuestPerPeer    = 48
	maxTrustedSessions = 4096
	maxTrustedPerAgent = 12
	maxRequestSequence = 1 << 20
	replayWindow       = 256
)

type serverSession struct {
	root                [32]byte
	peer, agent         string
	expires, guestUntil time.Time
	lastUsed            time.Time
	active              int
	pin                 [sha256.Size]byte
	top                 uint64
	seen                [replayWindow / 64]uint64
}

func (s *ExchangeServer) endRequest(item *serverSession) {
	s.mu.Lock()
	if item.active > 0 {
		item.active--
	}
	item.lastUsed = time.Now()
	s.mu.Unlock()
}

type sessionContext struct {
	server *ExchangeServer
	id     string
	item   *serverSession
}

type sessionContextKey struct{}

func (session sessionContext) authenticated() bool {
	if session.server == nil {
		return false
	}
	session.server.mu.Lock()
	defer session.server.mu.Unlock()
	return session.item.agent != ""
}

// AuthenticateSession promotes a session after the application validates an
// enrolled Agent. Authentication is still required on subsequent requests.
func AuthenticateSession(ctx context.Context, agent string) bool {
	session, _ := ctx.Value(sessionContextKey{}).(sessionContext)
	if session.server == nil {
		return true
	}
	s := session.server
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextPrune) {
		s.prune(now)
	}
	if agent == "" || s.sessions[session.id] != session.item || !s.live(session.item, now) {
		return false
	}
	if session.item.agent != "" {
		if session.item.agent != agent {
			return false
		}
		session.item.lastUsed = now
		return true
	}
	if s.trustedByAgent[agent] >= maxTrustedPerAgent || len(s.sessions)-s.guestCount >= maxTrustedSessions {
		s.prune(now)
		if s.sessions[session.id] != session.item || !s.live(session.item, now) {
			return false
		}
	}
	if s.trustedByAgent[agent] >= maxTrustedPerAgent {
		var victimID string
		var victim *serverSession
		for otherID, other := range s.sessions {
			if otherID == session.id || other.agent != agent {
				continue
			}
			if victim == nil ||
				(other.active == 0 && victim.active > 0) ||
				((other.active == 0) == (victim.active == 0) && (other.lastUsed.Before(victim.lastUsed) ||
					(other.lastUsed.Equal(victim.lastUsed) && otherID < victimID))) {
				victimID, victim = otherID, other
			}
		}
		if victim != nil {
			s.removeSession(victimID, victim)
		}
	}
	if len(s.sessions)-s.guestCount >= maxTrustedSessions || s.trustedByAgent[agent] >= maxTrustedPerAgent {
		return false
	}
	s.releaseGuest(session.item.peer)
	s.trustedByAgent[agent]++
	session.item.agent = agent
	session.item.lastUsed = now
	return true
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) available(now time.Time, perSecond, burst float64) float64 {
	if b.last.IsZero() {
		return burst
	}
	return min(burst, b.tokens+max(0, now.Sub(b.last).Seconds())*perSecond)
}

func (b *bucket) take(now time.Time, perSecond, burst float64) bool {
	b.tokens = b.available(now, perSecond, burst)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type peerBudget struct {
	handshakes, guests bucket
	last               time.Time
}

func peerKey(resolve func(*http.Request) string, r *http.Request) string {
	peer := r.RemoteAddr
	if resolve != nil {
		if resolved := resolve(r); resolved != "" {
			peer = resolved
		}
	}
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if ip := net.ParseIP(peer); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return peer
}

func (s *ExchangeServer) budget(peer string, now time.Time) *peerBudget {
	if !now.Before(s.nextPrune) {
		s.prune(now)
	}
	entry := s.peers[peer]
	if entry == nil && len(s.peers) >= 4096 {
		s.prune(now)
	}
	if entry == nil && len(s.peers) >= 4096 {
		var victim string
		var victimLast time.Time
		var oldest string
		var oldestLast time.Time
		for key, item := range s.peers {
			if oldest == "" || item.last.Before(oldestLast) {
				oldest, oldestLast = key, item.last
			}
			if item.handshakes.available(now, 8, 48) >= 1 && item.guests.available(now, 12, 64) >= 1 {
				if victim == "" || item.last.Before(victimLast) {
					victim, victimLast = key, item.last
				}
			}
		}
		if victim != "" {
			delete(s.peers, victim)
		} else if oldest != "" && now.Sub(oldestLast) >= 30*time.Second {
			delete(s.peers, oldest)
		}
	}
	if entry == nil && len(s.peers) < 4096 {
		entry = new(peerBudget)
		s.peers[peer] = entry
	}
	if entry != nil {
		entry.last = now
	}
	return entry
}

func (s *ExchangeServer) admitHandshake(peer string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.budget(peer, now)
	return entry != nil && entry.handshakes.take(now, 8, 48) && s.global.take(now, 64, 192)
}

func (s *ExchangeServer) insert(id string, item *serverSession, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.guestByPeer[item.peer] >= maxGuestPerPeer || s.guestCount >= maxGuestSessions {
		s.prune(now)
	}
	if !s.live(item, now) || s.guestByPeer[item.peer] >= maxGuestPerPeer {
		return false
	}
	if s.guestCount >= maxGuestSessions {
		var victimID string
		var victim *serverSession
		var victimPeerCount int
		var victimIsSelf bool
		for otherID, guest := range s.sessions {
			if guest.agent != "" {
				continue
			}
			peerCount := s.guestByPeer[guest.peer]
			isSelf := guest.peer == item.peer
			if victim == nil || peerCount > victimPeerCount ||
				(peerCount == victimPeerCount && isSelf && !victimIsSelf) ||
				(peerCount == victimPeerCount && isSelf == victimIsSelf && guest.guestUntil.Before(victim.guestUntil)) {
				victimID, victim, victimPeerCount, victimIsSelf = otherID, guest, peerCount, isSelf
			}
		}
		if victim == nil {
			return false
		}
		s.removeSession(victimID, victim)
	}
	item.lastUsed = now
	s.sessions[id] = item
	s.guestCount++
	s.guestByPeer[item.peer]++
	return true
}

func (s *ExchangeServer) live(item *serverSession, now time.Time) bool {
	delegation, ok := s.pins[item.pin]
	return ok && now.Unix() < delegation.Expires && now.Before(item.expires) &&
		(item.agent != "" || now.Before(item.guestUntil))
}

func (s *ExchangeServer) releaseGuest(peer string) {
	s.guestCount--
	s.guestByPeer[peer]--
	if s.guestByPeer[peer] == 0 {
		delete(s.guestByPeer, peer)
	}
}

func (s *ExchangeServer) prune(now time.Time) {
	for id, item := range s.sessions {
		if !s.live(item, now) {
			s.removeSession(id, item)
		}
	}
	for ip, budget := range s.peers {
		if now.Sub(budget.last) > 2*time.Minute {
			delete(s.peers, ip)
		}
	}
	s.nextPrune = now.Add(time.Second)
}

func (s *ExchangeServer) removeSession(id string, item *serverSession) {
	clear(item.root[:])
	delete(s.sessions, id)
	if item.agent == "" {
		s.releaseGuest(item.peer)
		return
	}
	s.trustedByAgent[item.agent]--
	if s.trustedByAgent[item.agent] == 0 {
		delete(s.trustedByAgent, item.agent)
	}
}

func (s *ExchangeServer) lookup(id string) (*serverSession, [32]byte, int) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextPrune) {
		s.prune(now)
	}
	item := s.sessions[id]
	if item == nil || !s.live(item, now) {
		return nil, [32]byte{}, http.StatusUnauthorized
	}
	if item.agent == "" {
		// Charge the session's original peer so changing egress IPs cannot
		// obtain fresh request tokens. Active sessions can roam.
		entry := s.budget(item.peer, now)
		if entry == nil || !entry.guests.take(now, 12, 64) {
			return nil, [32]byte{}, http.StatusTooManyRequests
		}
	}
	item.lastUsed = now
	return item, item.root, 0
}

func (s *ExchangeServer) recordRequest(id string, item *serverSession, seq uint64) (string, bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[id] != item || !s.live(item, now) {
		return "", false
	}
	if seq > item.top {
		delta := seq - item.top
		if delta >= replayWindow {
			clear(item.seen[:])
		} else {
			for next := item.top + 1; next <= seq; next++ {
				index := next % replayWindow
				item.seen[index/64] &^= 1 << (index % 64)
			}
		}
		item.top = seq
	}
	if item.top-seq >= replayWindow {
		return "", false
	}
	index := seq % replayWindow
	mask := uint64(1) << (index % 64)
	if item.seen[index/64]&mask != 0 {
		return "", false
	}
	item.seen[index/64] |= mask
	item.lastUsed = now
	item.active++
	return item.agent, true
}

type sessionAgentKey struct{}

func SessionAgent(ctx context.Context) string {
	agent, _ := ctx.Value(sessionAgentKey{}).(string)
	return agent
}

func newSessionID() string {
	var id [24]byte
	rand.Read(id[:])
	return base64.RawURLEncoding.EncodeToString(id[:])
}

func sessionCiphers(root []byte, id string, seq uint64, req *http.Request) (*recordCipher, *recordCipher, error) {
	info, _ := json.Marshal([]any{profile, id, seq, req.Method, req.URL.RequestURI()})
	key, err := hkdf.Expand(sha256.New, root, string(info), 64)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	request, err := newRecordCipher(key[:32])
	if err != nil {
		return nil, nil, err
	}
	response, err := newRecordCipher(key[32:])
	return request, response, err
}
