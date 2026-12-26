package agenttransport

import (
	"fmt"
	"testing"
	"time"
)

func TestExchangeServerBudgetEvictsOldestNonExhaustedPeer(t *testing.T) {
	s := &ExchangeServer{
		peers: make(map[string]*peerBudget, 4096),
	}
	base := time.Now()
	// Fill 4096 distinct non-exhausted peers with increasing timestamps within the 2m prune window.
	for i := 0; i < 4096; i++ {
		at := base.Add(time.Duration(i) * time.Millisecond)
		entry := s.budget(fmt.Sprintf("198.51.100.%d-%d", i/256, i%256), at)
		if entry == nil || !entry.handshakes.take(at, 2, 12) {
			t.Fatalf("peer %d should get a non-exhausted budget entry", i)
		}
	}
	// 4097th peer must evict peer 0 (oldest non-exhausted) rather than failing closed.
	newAt := base.Add(5 * time.Second)
	if !s.admitHandshake("203.0.113.1", newAt) {
		t.Fatal("4097th peer should be admitted by evicting oldest non-exhausted peer")
	}
	s.mu.Lock()
	size := len(s.peers)
	_, hasOldest := s.peers["198.51.100.0-0"]
	_, hasNew := s.peers["203.0.113.1"]
	s.mu.Unlock()
	if size != 4096 {
		t.Fatalf("peers len = %d, want 4096", size)
	}
	if hasOldest {
		t.Fatal("oldest non-exhausted peer was not evicted")
	}
	if !hasNew {
		t.Fatal("new peer was not inserted")
	}
}

func TestInsertGuestEvictionProtectsLowCountPeersAndPrefersSelfOnTie(t *testing.T) {
	base := time.Now()
	var pin [32]byte
	pin[0] = 1
	newGuest := func(peer string, ttl time.Duration) *serverSession {
		return &serverSession{
			pin:        pin,
			peer:       peer,
			expires:    base.Add(time.Minute),
			guestUntil: base.Add(ttl),
		}
	}

	// Scenario A: quiet peer holds 1 guest while attacker peers hold higher counts.
	s := &ExchangeServer{
		pins:        map[[32]byte]Delegation{pin: {Expires: base.Add(time.Hour).Unix()}},
		sessions:    make(map[string]*serverSession),
		guestByPeer: make(map[string]int),
	}
	if !s.insert("quiet-1", newGuest("198.51.100.1", 1*time.Second), base) {
		t.Fatal("failed to insert quiet peer guest")
	}
	remaining := maxGuestSessions - 1
	peerIdx := 0
	for remaining > 0 {
		count := 3
		if remaining < count {
			count = remaining
		}
		peer := fmt.Sprintf("203.0.113.%d", peerIdx)
		peerIdx++
		for j := 0; j < count; j++ {
			id := fmt.Sprintf("atk-%d-%d", peerIdx, j)
			if !s.insert(id, newGuest(peer, time.Duration(10+peerIdx*10+j)*time.Second), base) {
				t.Fatalf("failed to insert attacker guest %s", id)
			}
		}
		remaining -= count
	}
	if s.guestCount != maxGuestSessions {
		t.Fatalf("guestCount = %d, want %d", s.guestCount, maxGuestSessions)
	}
	// A new distinct peer arrives; eviction must target a highest-count attacker, never quiet-1.
	if !s.insert("new-peer-1", newGuest("192.0.2.1", 200*time.Second), base) {
		t.Fatal("failed to insert new peer guest")
	}
	if _, ok := s.sessions["quiet-1"]; !ok {
		t.Fatal("quiet peer with 1 guest was evicted despite higher-count peers")
	}
	if s.guestCount != maxGuestSessions {
		t.Fatalf("guestCount after eviction = %d, want %d", s.guestCount, maxGuestSessions)
	}

	// Scenario B: all peers tied at equal count; inserting another guest for selfPeer
	// must evict selfPeer's own oldest guest rather than another peer's older guest.
	tied := &ExchangeServer{
		pins:        map[[32]byte]Delegation{pin: {Expires: base.Add(time.Hour).Unix()}},
		sessions:    make(map[string]*serverSession),
		guestByPeer: make(map[string]int),
	}
	const perPeer = 4
	peersCount := maxGuestSessions / perPeer
	for p := 0; p < peersCount; p++ {
		peer := fmt.Sprintf("198.51.101.%d", p)
		for j := 0; j < perPeer; j++ {
			// Give peer 0 strictly older guestUntil than peer 1 (selfPeer).
			ttl := time.Duration(100+p*50+j) * time.Second
			id := fmt.Sprintf("tied-%d-%d", p, j)
			if !tied.insert(id, newGuest(peer, ttl), base) {
				t.Fatalf("failed to insert tied guest %s", id)
			}
		}
	}
	selfPeer := "198.51.101.1"
	if !tied.insert("self-new", newGuest(selfPeer, 999*time.Second), base) {
		t.Fatal("failed to insert self peer guest on tie")
	}
	if _, ok := tied.sessions["tied-1-0"]; ok {
		t.Fatal("expected selfPeer's own oldest guest tied-1-0 to be evicted on tie")
	}
	if _, ok := tied.sessions["tied-0-0"]; !ok {
		t.Fatal("other peer's guest tied-0-0 was evicted instead of selfPeer's guest on tie")
	}
	if tied.guestByPeer[selfPeer] != perPeer {
		t.Fatalf("selfPeer count = %d, want %d", tied.guestByPeer[selfPeer], perPeer)
	}
}
