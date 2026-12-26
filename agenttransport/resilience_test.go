package agenttransport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

func TestTrustedSessionLRUEvictionPerAgent(t *testing.T) {
	server, err := NewExchangeServer("https://panel.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var pin [sha256.Size]byte
	server.SetDelegations([]Delegation{{ParentDigest: pin, Expires: now.Add(time.Hour).Unix()}})

	promote := func(id, agent, peer string, lastUsed time.Time) *serverSession {
		item := &serverSession{
			peer:       peer,
			pin:        pin,
			expires:    now.Add(sessionLifetime),
			guestUntil: now.Add(guestLifetime),
		}
		if !server.insert(id, item, now) {
			t.Fatalf("failed to insert session %s", id)
		}
		ctx := context.WithValue(t.Context(), sessionContextKey{}, sessionContext{server: server, id: id, item: item})
		if !AuthenticateSession(ctx, agent) {
			t.Fatalf("failed to promote session %s for %s", id, agent)
		}
		server.mu.Lock()
		item.lastUsed = lastUsed
		server.mu.Unlock()
		return item
	}

	// Fill another agent to verify cross-agent isolation.
	other := promote("other-0", "agent-b", "peer-b", now.Add(-10*time.Minute))

	// Fill agent-a to cap with staggered lastUsed timestamps.
	sessions := make([]*serverSession, maxTrustedPerAgent)
	for i := range maxTrustedPerAgent {
		sessions[i] = promote(fmt.Sprintf("a-%02d", i), "agent-a", fmt.Sprintf("peer-%d", i), now.Add(time.Duration(i-20)*time.Second))
	}
	// Mark a-00 as recently used so a-01 becomes the LRU victim.
	server.mu.Lock()
	sessions[0].lastUsed = now.Add(time.Minute)
	server.mu.Unlock()

	// Promote 5 more sessions for agent-a (simulating rapid restarts).
	for i := range 5 {
		promote(fmt.Sprintf("a-new-%d", i), "agent-a", fmt.Sprintf("peer-new-%d", i), now.Add(time.Duration(i+2)*time.Minute))
	}

	server.mu.Lock()
	countA := server.trustedByAgent["agent-a"]
	_, hasOther := server.sessions["other-0"]
	_, hasHot := server.sessions["a-00"]
	_, hasEvicted := server.sessions["a-01"]
	server.mu.Unlock()

	if countA != maxTrustedPerAgent {
		t.Fatalf("agent-a trusted count = %d, want %d", countA, maxTrustedPerAgent)
	}
	if !hasOther || other.agent != "agent-b" {
		t.Fatal("other agent trusted session was evicted")
	}
	if !hasHot {
		t.Fatal("recently used session a-00 was evicted instead of LRU")
	}
	if hasEvicted {
		t.Fatal("LRU session a-01 should have been evicted")
	}

	// Expired session should be pruned without evicting a live session.
	server.mu.Lock()
	sessions[2].expires = now.Add(-time.Second)
	server.mu.Unlock()
	promote("a-after-expiry", "agent-a", "peer-exp", now.Add(10*time.Minute))
	server.mu.Lock()
	_, hasExpired := server.sessions["a-02"]
	countAfter := server.trustedByAgent["agent-a"]
	server.mu.Unlock()
	if hasExpired || countAfter != maxTrustedPerAgent {
		t.Fatalf("expired session not pruned cleanly: hasExpired=%v count=%d", hasExpired, countAfter)
	}
}

func TestGuestPoolEvictsNoisiestPeerBeforeSingleSessionPeer(t *testing.T) {
	server, err := NewExchangeServer("https://panel.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var pin [sha256.Size]byte
	server.SetDelegations([]Delegation{{ParentDigest: pin, Expires: now.Add(time.Hour).Unix()}})

	// One legitimate single-session peer arrives first (oldest guestUntil).
	legit := &serverSession{peer: "legit-peer", pin: pin, expires: now.Add(sessionLifetime), guestUntil: now.Add(10 * time.Second)}
	if !server.insert("legit-0", legit, now) {
		t.Fatal("failed to insert legit guest")
	}

	// Fill remaining slots from noisy peers holding maxGuestPerPeer (and one smaller peer).
	inserted := 1
	peerIdx := 0
	for inserted < maxGuestSessions {
		peer := fmt.Sprintf("noisy-%d", peerIdx)
		for j := 0; j < maxGuestPerPeer && inserted < maxGuestSessions; j++ {
			item := &serverSession{
				peer:       peer,
				pin:        pin,
				expires:    now.Add(sessionLifetime),
				guestUntil: now.Add(50 * time.Second),
			}
			if !server.insert(fmt.Sprintf("g-%d-%d", peerIdx, j), item, now) {
				t.Fatalf("failed to insert noisy guest %d-%d", peerIdx, j)
			}
			inserted++
		}
		peerIdx++
	}

	// New peer insertion must evict from a noisy peer, NOT the older legit single-session peer.
	extra := &serverSession{peer: "new-peer", pin: pin, expires: now.Add(sessionLifetime), guestUntil: now.Add(guestLifetime)}
	if !server.insert("new-0", extra, now) {
		t.Fatal("failed to admit new peer")
	}
	server.mu.Lock()
	_, hasLegit := server.sessions["legit-0"]
	guestCount := server.guestCount
	server.mu.Unlock()
	if !hasLegit {
		t.Fatal("single-session legitimate guest was evicted before noisy peers")
	}
	if guestCount != maxGuestSessions {
		t.Fatalf("guestCount = %d, want %d", guestCount, maxGuestSessions)
	}
}

func TestOuterRetryableStatusAndSingleFlightFailureSharing(t *testing.T) {
	var handshakeStatus atomic.Int32
	var handshakeRetryAfter atomic.Value
	handshakeRetryAfter.Store("60")
	var postStatus atomic.Int32
	var handshakes atomic.Int32
	var innerCalls atomic.Int32

	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		innerCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}), nil, func(r *http.Response) error {
		if r.Request.URL.Path == HandshakePath {
			handshakes.Add(1)
			if st := handshakeStatus.Load(); st != 0 {
				_ = r.Body.Close()
				r.StatusCode = int(st)
				r.Status = fmt.Sprintf("%d %s", st, http.StatusText(int(st)))
				r.Header = http.Header{"X-Untrusted": {"drop-me"}}
				if ra, _ := handshakeRetryAfter.Load().(string); ra != "" {
					r.Header.Set("Retry-After", ra)
				}
				r.Body = io.NopCloser(strings.NewReader("proxy-error-body"))
				r.ContentLength = int64(len("proxy-error-body"))
				// Slight delay so concurrent callers hit the same in-flight open.
				time.Sleep(30 * time.Millisecond)
			}
			return nil
		}
		if st := postStatus.Load(); st != 0 {
			_ = r.Body.Close()
			r.StatusCode = int(st)
			r.Status = fmt.Sprintf("%d %s", st, http.StatusText(int(st)))
			r.Header = http.Header{"Retry-After": {"45"}, "X-Untrusted": {"evil"}}
			r.Body = io.NopCloser(strings.NewReader("rate-limited"))
			r.ContentLength = int64(len("rate-limited"))
		}
		return nil
	})

	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Handshake 429 with 4 concurrent requests: must only dial handshake once and preserve sanitized Retry-After.
	handshakeStatus.Store(http.StatusTooManyRequests)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	resps := make([]*http.Response, 4)
	for i := range 4 {
		wg.Go(func() {
			resps[i], errs[i] = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("x"))
		})
	}
	wg.Wait()
	if got := handshakes.Load(); got != 1 {
		t.Fatalf("concurrent handshake 429 triggered %d handshakes, want 1", got)
	}
	for i := range 4 {
		if errs[i] != nil {
			t.Fatalf("call %d returned error %v, want synthetic 429 response", i, errs[i])
		}
		r := resps[i]
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") != "60" ||
			r.Header.Get("X-Untrusted") != "" || len(body) != 0 {
			t.Fatalf("call %d unexpected 429 response: status=%d hdr=%v body=%q", i, r.StatusCode, r.Header, body)
		}
	}

	// 2. Invalid Retry-After is stripped on 429.
	handshakeRetryAfter.Store("not-a-valid-header")
	resp, err := client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "" {
		t.Fatalf("invalid Retry-After was not stripped: status=%d hdr=%v", resp.StatusCode, resp.Header)
	}

	// 3. Handshake 502 returns synthetic 502 without Retry-After.
	handshakeStatus.Store(http.StatusBadGateway)
	handshakeRetryAfter.Store("120")
	resp, err = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Retry-After") != "" {
		t.Fatalf("502 unexpected response: status=%d hdr=%v", resp.StatusCode, resp.Header)
	}

	// 4. Open healthy session, then inject post-handshake 429 and 503; session must NOT be cleared.
	handshakeStatus.Store(0)
	resp, err = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("ok"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthy request status = %d", resp.StatusCode)
	}
	beforeHandshakes := handshakes.Load()

	for _, st := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		postStatus.Store(int32(st))
		resp, err = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("ok"))
		if err != nil {
			t.Fatalf("post-handshake %d returned error %v", st, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != st || resp.Header.Get("Retry-After") != "45" || resp.Header.Get("X-Untrusted") != "" || len(body) != 0 {
			t.Fatalf("post-handshake %d bad response: status=%d hdr=%v body=%q", st, resp.StatusCode, resp.Header, body)
		}
	}

	postStatus.Store(0)
	resp, err = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("ok"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || handshakes.Load() != beforeHandshakes {
		t.Fatalf("session was unexpectedly cleared after 429/503: status=%d handshakes %d->%d", resp.StatusCode, beforeHandshakes, handshakes.Load())
	}

	// 5. Outer 404 and 401 still return ErrAuthentication.
	for _, st := range []int{http.StatusNotFound, http.StatusUnauthorized} {
		postStatus.Store(int32(st))
		resp, err = client.Post(edge.URL+"/komari.example/Unary", "application/proto", strings.NewReader("ok"))
		if resp != nil || !errors.Is(err, ErrAuthentication) {
			t.Fatalf("outer %d did not return ErrAuthentication: resp=%v err=%v", st, resp, err)
		}
	}
	// ModifyResponse runs after the origin handler, so all 6 non-handshake
	// requests reach the fixture handler (2 healthy + 4 rewritten errors).
	if innerCalls.Load() != 6 {
		t.Fatalf("innerCalls = %d, want 6", innerCalls.Load())
	}
}

func TestVerifyOfferClockSkewAndLocalDeadlines(t *testing.T) {
	pub, priv, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := signatures.ParseSigner(signatures.MLDSA65, priv)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://panel.example:443"
	ex, err := NewExchangeServer(origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverNow := time.Now().Truncate(time.Second)
	delegation, err := ex.Delegate(pub, signer, serverNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	kp, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPub := kp.PublicKey().Bytes()
	offer := exchangeOffer{
		ID:                 newSessionID(),
		Origin:             origin,
		ClientPublicDigest: sha256.Sum256(clientPub),
		Encapsulation:      []byte("enc"),
		Expires:            serverNow.Add(sessionLifetime).Unix(),
		GuestExpires:       serverNow.Add(guestLifetime).Unix(),
		Delegation:         delegation,
	}
	offer.Signature, err = ex.signer.Sign(nil, offer.transcript(), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}

	// ±90s clock skew is accepted and normalized to local deadlines.
	for _, delta := range []time.Duration{-90 * time.Second, 90 * time.Second} {
		localNow := serverNow.Add(delta)
		exp, guest, err := verifyOfferAt(offer, origin, clientPub, pub, localNow)
		if err != nil {
			t.Fatalf("delta %v unexpectedly rejected: %v", delta, err)
		}
		if got := exp.Sub(localNow); got < sessionLifetime-time.Second || got > sessionLifetime+time.Second {
			t.Fatalf("delta %v localExpires=%v want ~%v", delta, got, sessionLifetime)
		}
		if got := guest.Sub(localNow); got < guestLifetime-time.Second || got > guestLifetime+time.Second {
			t.Fatalf("delta %v localGuestUntil=%v want ~%v", delta, got, guestLifetime)
		}
	}

	// +3m skew (> 2m allowance) must be rejected.
	if _, _, err := verifyOfferAt(offer, origin, clientPub, pub, serverNow.Add(3*time.Minute)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication for +3m skew, got %v", err)
	}
}

func TestProtectedChunkedBootstrap(t *testing.T) {
	var seen atomic.Int32
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read bootstrap body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.ContentLength != int64(len(body)) {
			t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(body))
		}
		seen.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}), nil, nil)

	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Chunked body (ContentLength == -1) within maxBootstrapBody succeeds.
	payload := bytes.Repeat([]byte("a"), 1024)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(payload[:512])
		_, _ = pw.Write(payload[512:])
		_ = pw.Close()
	}()
	req, err := http.NewRequest(http.MethodPost, edge.URL+"/komari.example/Unary", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/proto")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("chunked bootstrap failed: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("chunked bootstrap status=%d len=%d", resp.StatusCode, len(got))
	}

	// Chunked body exceeding maxBootstrapBody returns 413 (surfaced as ErrAuthentication).
	bigPR, bigPW := io.Pipe()
	go func() {
		_, _ = bigPW.Write(bytes.Repeat([]byte("b"), maxBootstrapBody+1))
		_ = bigPW.Close()
	}()
	bigReq, err := http.NewRequest(http.MethodPost, edge.URL+"/komari.example/Unary", bigPR)
	if err != nil {
		t.Fatal(err)
	}
	bigReq.Header.Set("Content-Type", "application/proto")
	bigResp, err := client.Do(bigReq)
	if bigResp != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("oversized chunked bootstrap should fail closed: resp=%v err=%v", bigResp, err)
	}
	if seen.Load() != 1 {
		t.Fatalf("business handler called %d times, want 1", seen.Load())
	}
}

func TestHTTP2WatchdogDefaultsWithoutMutatingCallerConfig(t *testing.T) {
	pub, _, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	callerCfg := &http.HTTP2Config{SendPingTimeout: 0, PingTimeout: 0}
	base := &http.Transport{HTTP2: callerCfg}

	sameOrigin, err := NewSameOriginClientWithKey(&http.Client{Transport: base}, "https://panel.example", pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	soTransport := sameOrigin.Transport.(*protectedTransport).base.(*http.Transport)
	if soTransport.HTTP2 == nil || soTransport.HTTP2.SendPingTimeout != defaultHTTP2SendPingTimeout || soTransport.HTTP2.PingTimeout != defaultHTTP2PingTimeout {
		t.Fatalf("same-origin HTTP2 watchdog not configured: %+v", soTransport.HTTP2)
	}
	if callerCfg.SendPingTimeout != 0 || callerCfg.PingTimeout != 0 {
		t.Fatal("NewSameOriginClientWithKey mutated caller HTTP2 config")
	}

	_, _, caFile := makeChain(t, true)
	pqClient, err := NewClient(&http.Client{Transport: base}, "https://panel.example", caFile)
	if err != nil {
		t.Fatal(err)
	}
	pqTransport := pqClient.Transport.(restrictedTransport).base
	if pqTransport.HTTP2 == nil || pqTransport.HTTP2.SendPingTimeout != defaultHTTP2SendPingTimeout || pqTransport.HTTP2.PingTimeout != defaultHTTP2PingTimeout {
		t.Fatalf("PQ TLS HTTP2 watchdog not configured: %+v", pqTransport.HTTP2)
	}
	if callerCfg.SendPingTimeout != 0 || callerCfg.PingTimeout != 0 {
		t.Fatal("NewClient mutated caller HTTP2 config")
	}
}

func TestNextSessionCancelledLeaderDoesNotFailHealthyWaiter(t *testing.T) {
	var handshakes atomic.Int32
	started := make(chan struct{}, 1)
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}), nil, func(r *http.Response) error {
		if r.Request.URL.Path == HandshakePath {
			if handshakes.Add(1) == 1 {
				select {
				case started <- struct{}{}:
				default:
				}
				time.Sleep(120 * time.Millisecond)
			}
		}
		return nil
	})
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	defer cancelLeader()
	leaderReq, err := http.NewRequestWithContext(leaderCtx, http.MethodPost, edge.URL+"/komari.example/Unary", strings.NewReader("leader"))
	if err != nil {
		t.Fatal(err)
	}
	leaderReq.Header.Set("Content-Type", "application/proto")

	waiterReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, edge.URL+"/komari.example/Unary", strings.NewReader("waiter"))
	if err != nil {
		t.Fatal(err)
	}
	waiterReq.Header.Set("Content-Type", "application/proto")

	leaderErr := make(chan error, 1)
	go func() {
		resp, err := client.Do(leaderReq)
		if resp != nil {
			_ = resp.Body.Close()
		}
		leaderErr <- err
	}()
	<-started

	waiterResult := make(chan struct {
		status int
		err    error
	}, 1)
	go func() {
		resp, err := client.Do(waiterReq)
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		waiterResult <- struct {
			status int
			err    error
		}{status: status, err: err}
	}()

	time.Sleep(20 * time.Millisecond)
	cancelLeader()

	if err := <-leaderErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader error = %v, want context.Canceled", err)
	}
	res := <-waiterResult
	if res.err != nil || res.status != http.StatusOK {
		t.Fatalf("healthy waiter failed: status=%d err=%v", res.status, res.err)
	}
	if handshakes.Load() != 1 {
		t.Fatalf("expected detached shared handshake to complete once after leader cancel, got %d", handshakes.Load())
	}
}

func TestTrustedSessionLRUPrefersIdleOverActiveStream(t *testing.T) {
	s, err := NewExchangeServer("https://panel.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var pin [sha256.Size]byte
	s.SetDelegations([]Delegation{{ParentDigest: pin, Expires: now.Add(time.Hour).Unix()}})
	const agent = "agent-active-lru"
	ids := make([]string, maxTrustedPerAgent)
	for i := range maxTrustedPerAgent {
		id := fmt.Sprintf("sess-%02d", i)
		ids[i] = id
		item := &serverSession{
			peer:       "198.51.100.1",
			expires:    now.Add(10 * time.Minute),
			guestUntil: now.Add(time.Minute),
		}
		if !s.insert(id, item, now) {
			t.Fatalf("insert %s failed", id)
		}
		ctx := context.WithValue(context.Background(), sessionContextKey{}, sessionContext{server: s, id: id, item: item})
		if !AuthenticateSession(ctx, agent) {
			t.Fatalf("authenticate %s failed", id)
		}
		s.mu.Lock()
		item.lastUsed = now.Add(time.Duration(i) * time.Second)
		if i == 0 {
			item.active = 1 // Oldest session carries an active long-lived stream.
		}
		s.mu.Unlock()
	}

	// Authenticate a 13th session: must evict ids[1] (oldest idle), NOT ids[0] (active).
	newItem := &serverSession{
		peer:       "198.51.100.1",
		expires:    now.Add(10 * time.Minute),
		guestUntil: now.Add(time.Minute),
	}
	if !s.insert("sess-new", newItem, now) {
		t.Fatal("insert sess-new failed")
	}
	ctx := context.WithValue(context.Background(), sessionContextKey{}, sessionContext{server: s, id: "sess-new", item: newItem})
	if !AuthenticateSession(ctx, agent) {
		t.Fatal("authenticate sess-new failed")
	}

	s.mu.Lock()
	_, activeStillPresent := s.sessions[ids[0]]
	_, idleEvicted := s.sessions[ids[1]]
	s.mu.Unlock()
	if !activeStillPresent {
		t.Fatal("active-stream session (ids[0]) was evicted instead of oldest idle session")
	}
	if idleEvicted {
		t.Fatal("oldest idle session (ids[1]) should have been evicted")
	}
}

func TestNextSessionShortTimeoutLeaderDoesNotAbortSharedHandshake(t *testing.T) {
	var handshakes atomic.Int32
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}), nil, func(r *http.Response) error {
		if r.Request.URL.Path == HandshakePath {
			handshakes.Add(1)
			time.Sleep(150 * time.Millisecond)
		}
		return nil
	})
	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctxA, cancelA := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancelA()
	reqA, _ := http.NewRequestWithContext(ctxA, http.MethodPost, edge.URL+"/komari.example/Unary", strings.NewReader("a"))
	reqA.Header.Set("Content-Type", "application/proto")

	reqB, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, edge.URL+"/komari.example/Unary", strings.NewReader("b"))
	reqB.Header.Set("Content-Type", "application/proto")

	errA := make(chan error, 1)
	go func() {
		resp, err := client.Do(reqA)
		if resp != nil {
			_ = resp.Body.Close()
		}
		errA <- err
	}()
	time.Sleep(5 * time.Millisecond)

	resB := make(chan struct {
		status int
		err    error
	}, 1)
	go func() {
		resp, err := client.Do(reqB)
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		resB <- struct {
			status int
			err    error
		}{status: status, err: err}
	}()

	if err := <-errA; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller A error = %v, want context.DeadlineExceeded", err)
	}
	b := <-resB
	if b.err != nil || b.status != http.StatusOK {
		t.Fatalf("caller B failed: status=%d err=%v", b.status, b.err)
	}
	if got := handshakes.Load(); got != 1 {
		t.Fatalf("expected 1 shared handshake, got %d", got)
	}
}

func TestRecordRequestAtomicallyIncrementsActiveCount(t *testing.T) {
	server, err := NewExchangeServer("https://panel.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var pin [sha256.Size]byte
	server.SetDelegations([]Delegation{{ParentDigest: pin, Expires: now.Add(time.Hour).Unix()}})
	item := &serverSession{
		peer:       "peer-1",
		agent:      "agent-1",
		pin:        pin,
		expires:    now.Add(sessionLifetime),
		guestUntil: now.Add(guestLifetime),
	}
	if !server.insert("sess-atomic", item, now) {
		t.Fatal("failed to insert session")
	}

	agent, fresh := server.recordRequest("sess-atomic", item, 1)
	if !fresh || agent != "agent-1" {
		t.Fatalf("first recordRequest: agent=%q fresh=%v, want agent-1/true", agent, fresh)
	}
	server.mu.Lock()
	activeAfterFirst := item.active
	server.mu.Unlock()
	if activeAfterFirst != 1 {
		t.Fatalf("active after first recordRequest = %d, want 1", activeAfterFirst)
	}

	if _, replayFresh := server.recordRequest("sess-atomic", item, 1); replayFresh {
		t.Fatal("replayed sequence must be rejected")
	}
	server.mu.Lock()
	activeAfterReplay := item.active
	server.mu.Unlock()
	if activeAfterReplay != 1 {
		t.Fatalf("active changed on replay = %d, want 1", activeAfterReplay)
	}

	server.endRequest(item)
	server.mu.Lock()
	activeAfterEnd := item.active
	server.mu.Unlock()
	if activeAfterEnd != 0 {
		t.Fatalf("active after endRequest = %d, want 0", activeAfterEnd)
	}
}

type panicRoundTripper struct {
	entered chan struct{}
	once    sync.Once
}

func (p panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	p.once.Do(func() { close(p.entered) })
	time.Sleep(30 * time.Millisecond)
	panic("boom in handshake")
}

func TestNextSessionPanicInHandshakeUnblocksWaiters(t *testing.T) {
	entered := make(chan struct{})
	tr := &protectedTransport{
		base:   panicRoundTripper{entered: entered},
		origin: "https://panel.example",
		state:  &sharedSessionState{},
	}
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://panel.example/komari.example/Unary", nil)
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://panel.example/komari.example/Unary", nil)

	errs := make(chan error, 2)
	go func() {
		_, err := tr.nextSession(req1, make(http.Header))
		errs <- err
	}()
	<-entered
	go func() {
		_, err := tr.nextSession(req2, make(http.Header))
		errs <- err
	}()

	for i := range 2 {
		select {
		case err := <-errs:
			if err == nil || !strings.Contains(err.Error(), "panic") {
				t.Fatalf("waiter %d error = %v, want panic error", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("waiter %d hung after handshake panic", i)
		}
	}
	tr.state.mu.Lock()
	opening := tr.state.opening
	tr.state.mu.Unlock()
	if opening != nil {
		t.Fatal("t.state.opening was not cleared after handshake panic")
	}
}

func TestTwentyConcurrentHandshakesAndRetryAfterOn429(t *testing.T) {
	server, err := NewExchangeServer("https://panel.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := signatures.ParseSigner(signatures.MLDSA65, priv)
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := server.Delegate(pub, signer, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	server.SetDelegations([]Delegation{delegation})
	pinDigest := sha256.Sum256(pub)

	kp, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes := mustJSON(t, exchangeRequest{Public: kp.PublicKey().Bytes(), PublicKeyDigest: pinDigest})

	var wg sync.WaitGroup
	statuses := make([]int, 20)
	for i := range 20 {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodPost, "https://panel.example"+HandshakePath, bytes.NewReader(bodyBytes))
			req.RemoteAddr = "203.0.113.10:12345"
			rec := newSimpleRecorder()
			server.Handshake(rec, req)
			statuses[i] = rec.code
		})
	}
	wg.Wait()
	for i, code := range statuses {
		if code != http.StatusOK {
			t.Fatalf("handshake %d status = %d, want 200", i, code)
		}
	}

	// Exhaust remaining burst (48 total) and confirm 429 includes Retry-After.
	got429 := false
	for range 40 {
		req, _ := http.NewRequest(http.MethodPost, "https://panel.example"+HandshakePath, bytes.NewReader(bodyBytes))
		req.RemoteAddr = "203.0.113.10:12345"
		rec := newSimpleRecorder()
		server.Handshake(rec, req)
		if rec.code == http.StatusTooManyRequests {
			got429 = true
			if rec.header.Get("Retry-After") == "" {
				t.Fatal("429 handshake response missing Retry-After header")
			}
			break
		}
	}
	if !got429 {
		t.Fatal("expected at least one 429 after exceeding per-peer handshake burst")
	}
}

func TestCloneSameOriginClientSharesSinglePQSession(t *testing.T) {
	var handshakes atomic.Int32
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}), nil, func(r *http.Response) error {
		if r.Request.URL.Path == HandshakePath {
			handshakes.Add(1)
		}
		return nil
	})

	c1, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	base2 := edge.Client()
	base2.Timeout = 7 * time.Second
	c2, err := CloneSameOriginClient(c1, base2)
	if err != nil {
		t.Fatal(err)
	}
	base3 := edge.Client()
	base3.Timeout = 13 * time.Second
	c3, err := CloneSameOriginClient(c1, base3)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Timeout != 7*time.Second || c3.Timeout != 13*time.Second {
		t.Fatalf("cloned timeouts lost: c2=%v c3=%v", c2.Timeout, c3.Timeout)
	}

	var wg sync.WaitGroup
	for idx, c := range []*http.Client{c1, c2, c3} {
		wg.Go(func() {
			resp, err := c.Post(edge.URL+"/komari.metrics.v1.MetricsService/SubmitMetrics", "application/proto", strings.NewReader(fmt.Sprintf("payload-%d", idx)))
			if err != nil {
				t.Errorf("client %d request failed: %v", idx, err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("client %d status = %d, want 200", idx, resp.StatusCode)
			}
		})
	}
	wg.Wait()
	if got := handshakes.Load(); got != 1 {
		t.Fatalf("3 shared clients performed %d handshakes, want 1", got)
	}
}

func TestUnaryPostTransparentlyRehandshakesOnSessionMissing(t *testing.T) {
	var handshakes atomic.Int32
	var forceMissing atomic.Bool
	var receivedBody atomic.Value
	edge, pin := newProtectedFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody.Store(string(b))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "accepted")
	}), nil, func(r *http.Response) error {
		if r.Request.URL.Path == HandshakePath {
			handshakes.Add(1)
			return nil
		}
		if forceMissing.CompareAndSwap(true, false) {
			_ = r.Body.Close()
			r.StatusCode = http.StatusUnauthorized
			r.Status = "401 Unauthorized"
			r.Header = http.Header{sessionMissingHeader: {"1"}}
			r.Body = http.NoBody
			r.ContentLength = 0
		}
		return nil
	})

	client, err := NewSameOriginClient(edge.Client(), edge.URL, pin, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Warm up session.
	resp, err := client.Post(edge.URL+"/komari.metrics.v1.MetricsService/SubmitMetrics", "application/proto", strings.NewReader("warmup"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || handshakes.Load() != 1 {
		t.Fatalf("warmup failed: status=%d handshakes=%d", resp.StatusCode, handshakes.Load())
	}

	// Simulate server losing session on a SubmitMetrics POST whose body lacks GetBody.
	forceMissing.Store(true)
	payload := "metrics-after-restart"
	req, err := http.NewRequest(http.MethodPost, edge.URL+"/komari.metrics.v1.MetricsService/SubmitMetrics", io.NopCloser(strings.NewReader(payload)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(payload))
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/proto")

	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("POST after session loss failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "accepted" {
		t.Fatalf("unexpected retry response: status=%d body=%q", resp.StatusCode, body)
	}
	if got, _ := receivedBody.Load().(string); got != payload {
		t.Fatalf("retried request body = %q, want %q", got, payload)
	}
	if got := handshakes.Load(); got != 2 {
		t.Fatalf("expected exactly 2 handshakes (warmup + re-handshake), got %d", got)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type simpleRecorder struct {
	header http.Header
	code   int
	buf    bytes.Buffer
}

func newSimpleRecorder() *simpleRecorder {
	return &simpleRecorder{header: make(http.Header), code: http.StatusOK}
}

func (r *simpleRecorder) Header() http.Header         { return r.header }
func (r *simpleRecorder) WriteHeader(code int)        { r.code = code }
func (r *simpleRecorder) Write(p []byte) (int, error) { return r.buf.Write(p) }
