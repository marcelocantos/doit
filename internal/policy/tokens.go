// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"sync"
	"time"
)

const DefaultTokenTTL = 10 * time.Minute

// TokenScope binds human approval to a single execution request.
type TokenScope struct {
	Command        string
	Cwd            string
	Env            map[string]string
	TimeoutSeconds int
}

// TokenEntry holds metadata for a human approval.
type TokenEntry struct {
	TokenScope
	CreatedAt     time.Time
	ExpiresAt     time.Time
	humanApproved bool
}

// TokenStore manages time-limited, single-use approval tokens.
type TokenStore struct {
	mu     sync.Mutex
	tokens map[string]*TokenEntry
	ttl    time.Duration
}

func NewTokenStore(ttl time.Duration) *TokenStore {
	return &TokenStore{
		tokens: make(map[string]*TokenEntry),
		ttl:    ttl,
	}
}

// IssueHumanApproval records a positive decision from the trusted human
// approval callback. Policy evaluation cannot issue tokens.
func (s *TokenStore) IssueHumanApproval(scope TokenScope) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])

	now := time.Now()
	scope.Env = maps.Clone(scope.Env)
	s.mu.Lock()
	s.tokens[token] = &TokenEntry{
		TokenScope:    scope,
		CreatedAt:     now,
		ExpiresAt:     now.Add(s.ttl),
		humanApproved: true,
	}
	s.mu.Unlock()

	return token, nil
}

// Validate checks the token and consumes it (single-use). Returns the entry on success.
// It also purges any expired tokens to keep the store bounded.
func (s *TokenStore) Validate(token string, scope TokenScope) (*TokenEntry, error) {
	return s.check(token, scope, true, true)
}

// Peek checks whether the token authorizes the scope without consuming it.
func (s *TokenStore) Peek(token string, scope TokenScope) error {
	_, err := s.check(token, scope, true, false)
	return err
}

// PeekCommand verifies a token's exact command without consuming it.
func (s *TokenStore) PeekCommand(token, command string) error {
	_, err := s.check(token, TokenScope{Command: command}, false, false)
	return err
}

func (s *TokenStore) check(token string, scope TokenScope, matchContext, consume bool) (*TokenEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Purge expired tokens inline (lock already held).
	now := time.Now()
	for tok, entry := range s.tokens {
		if !now.Before(entry.ExpiresAt) {
			delete(s.tokens, tok)
		}
	}

	entry, ok := s.tokens[token]
	if !ok {
		return nil, errors.New("unknown or expired approval token")
	}

	if !entry.humanApproved {
		return nil, errors.New("approval token lacks human approval")
	}
	if entry.Command != scope.Command ||
		matchContext && (entry.Cwd != scope.Cwd || entry.TimeoutSeconds != scope.TimeoutSeconds || !maps.Equal(entry.Env, scope.Env)) {
		return nil, errors.New("approval token scope mismatch")
	}

	if consume {
		delete(s.tokens, token)
	}
	return entry, nil
}

// Purge removes all expired tokens from the store.
func (s *TokenStore) Purge() {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	for token, entry := range s.tokens {
		if now.After(entry.ExpiresAt) {
			delete(s.tokens, token)
		}
	}
}
