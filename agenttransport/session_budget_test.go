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
