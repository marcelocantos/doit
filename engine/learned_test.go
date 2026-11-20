// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/marcelocantos/doit/internal/policy"
)

// 🎯T44: concurrent human decisions all persist; IDs made from the
// millisecond clock collided (ported from fix/doit-safety).
func TestRecordDecisionConcurrent(t *testing.T) {
	const count = 40
	eng := newTestEngine(t)
	eng.storePath = filepath.Join(t.TempDir(), "learned.yaml")
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			<-start
			if err := eng.RecordDecision(fmt.Sprintf("tool command-%d", i), "allow"); err != nil {
				t.Errorf("RecordDecision: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	entries, err := policy.LoadStore(eng.storePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != count {
		t.Fatalf("persisted %d decisions, want %d", len(entries), count)
	}
	// The live L2 snapshot must not be an older reload published after a
	// newer one.
	eng.l2Mu.RLock()
	live := eng.policyL2.EntryCount()
	eng.l2Mu.RUnlock()
	if live != count {
		t.Fatalf("live L2 has %d entries after %d decisions", live, count)
	}
}
