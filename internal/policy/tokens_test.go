// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"
	"time"
)

func TestTokenIssueAndValidate(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	scope := TokenScope{Command: "printf fixture", Cwd: t.TempDir()}
	token, err := store.IssueHumanApproval(scope)
	if err != nil {
		t.Fatalf("IssueHumanApproval: %v", err)
	}
	entry, err := store.Validate(token, scope)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if entry.Command != scope.Command || entry.Cwd != scope.Cwd {
		t.Errorf("validated entry has an unexpected scope: %v", entry.TokenScope)
	}
}

func TestTokenSingleUse(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	scope := TokenScope{Command: "printf fixture"}
	token, err := store.IssueHumanApproval(scope)
	if err != nil {
		t.Fatalf("IssueHumanApproval: %v", err)
	}
	if _, err := store.Validate(token, scope); err != nil {
		t.Fatalf("first Validate: %v", err)
	}
	_, err = store.Validate(token, scope)
	if err == nil {
		t.Fatal("second Validate: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "unknown or expired") {
		t.Errorf("second Validate error = %q, want 'unknown or expired'", err)
	}
}

func TestTokenExpired(t *testing.T) {
	store := NewTokenStore(1 * time.Millisecond)
	scope := TokenScope{Command: "printf fixture"}
	token, err := store.IssueHumanApproval(scope)
	if err != nil {
		t.Fatalf("IssueHumanApproval: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	_, err = store.Validate(token, scope)
	if err == nil {
		t.Fatal("Validate: expected error for expired token, got nil")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("Validate error = %q, want 'expired'", err)
	}
}

func TestTokenScopeMismatch(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	token, err := store.IssueHumanApproval(TokenScope{Command: "printf fixture", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("IssueHumanApproval: %v", err)
	}
	_, err = store.Validate(token, TokenScope{Command: "printf fixture", Cwd: t.TempDir()})
	if err == nil {
		t.Fatal("Validate: expected error for args mismatch, got nil")
	}
	if !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("Validate error = %q, want 'mismatch'", err)
	}
}

func TestTokenUnknown(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	_, err := store.Validate("deadbeefdeadbeefdeadbeefdeadbeef", TokenScope{})
	if err == nil {
		t.Fatal("Validate: expected error for unknown token, got nil")
	}
	if !strings.Contains(err.Error(), "unknown or expired") {
		t.Errorf("Validate error = %q, want 'unknown or expired'", err)
	}
}

func TestTokenPurge(t *testing.T) {
	store := NewTokenStore(5 * time.Millisecond)

	tok1, err := store.IssueHumanApproval(TokenScope{Command: "cmd1"})
	if err != nil {
		t.Fatalf("IssueHumanApproval tok1: %v", err)
	}
	tok2, err := store.IssueHumanApproval(TokenScope{Command: "cmd2"})
	if err != nil {
		t.Fatalf("IssueHumanApproval tok2: %v", err)
	}

	time.Sleep(10 * time.Millisecond)

	// Issue a fresh token with a new store TTL isn't adjustable per-token, so create
	// a new store with longer TTL for the fresh token.
	freshStore := NewTokenStore(DefaultTokenTTL)
	tok3, err := freshStore.IssueHumanApproval(TokenScope{Command: "cmd3"})
	if err != nil {
		t.Fatalf("IssueHumanApproval tok3: %v", err)
	}

	// Purge expired tokens from the short-TTL store.
	store.Purge()

	// tok1 and tok2 should be gone.
	if _, err := store.Validate(tok1, TokenScope{Command: "cmd1"}); err == nil {
		t.Error("tok1 should have been purged but validated successfully")
	}
	if _, err := store.Validate(tok2, TokenScope{Command: "cmd2"}); err == nil {
		t.Error("tok2 should have been purged but validated successfully")
	}

	// tok3 in freshStore should still be valid.
	if _, err := freshStore.Validate(tok3, TokenScope{Command: "cmd3"}); err != nil {
		t.Errorf("tok3 should still be valid: %v", err)
	}
}

func TestTokenIssueUniqueness(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	tok1, err := store.IssueHumanApproval(TokenScope{Command: "cmd"})
	if err != nil {
		t.Fatalf("IssueHumanApproval tok1: %v", err)
	}
	tok2, err := store.IssueHumanApproval(TokenScope{Command: "cmd"})
	if err != nil {
		t.Fatalf("IssueHumanApproval tok2: %v", err)
	}
	if tok1 == tok2 {
		t.Errorf("tokens are identical: %q", tok1)
	}
}

func TestTokenRequiresHumanProvenance(t *testing.T) {
	store := NewTokenStore(DefaultTokenTTL)
	scope := TokenScope{Command: "printf fixture"}
	store.tokens["test-fixture"] = &TokenEntry{TokenScope: scope, ExpiresAt: time.Now().Add(DefaultTokenTTL)}
	if _, err := store.Validate("test-fixture", scope); err == nil {
		t.Fatal("a token without recorded human approval validated")
	}
}
