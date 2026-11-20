// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/testhome"
)

func TestMain(m *testing.M) {
	// Child of TestKilledWriterLeavesTornTail: write a partial line and wait
	// to be killed. Not a test, and it must not open the developer's home.
	if os.Getenv("AUDIT_PROBE_KILL") == "1" {
		path := os.Getenv("AUDIT_PROBE_PATH")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if _, err := f.WriteString(`{"killed-mid-write":`); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := f.Sync(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := f.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(path+".ready", []byte("1"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	testhome.Main(m)
}
