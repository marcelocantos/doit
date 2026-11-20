// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package testhome runs a package's tests under a temporary home
// directory. doit falls back to files under $HOME when a config omits a
// path (audit log, learned policy, script approvals, durations), so a test
// that forgets one path would otherwise read or write the developer's live
// stores.
package testhome

import (
	"fmt"
	"os"
	"testing"
)

// envMarker names the sandbox for helper processes that tests start, so
// they inherit it instead of creating their own.
const envMarker = "DOIT_TEST_HOME"

// Main points HOME and the XDG base directories at a temporary directory,
// runs the tests and removes the directory. Call it from TestMain.
func Main(m *testing.M) {
	if os.Getenv(envMarker) != "" {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "doit-test-home-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "testhome: %v\n", err)
		os.Exit(1)
	}
	for _, name := range []string{envMarker, "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"} {
		if err := os.Setenv(name, dir); err != nil {
			fmt.Fprintf(os.Stderr, "testhome: set %s: %v\n", name, err)
			os.Exit(1)
		}
	}
	code := m.Run()
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(os.Stderr, "testhome: remove %s: %v\n", dir, err)
	}
	os.Exit(code)
}

// Dir returns the sandbox directory, or "" outside Main.
func Dir() string {
	return os.Getenv(envMarker)
}
