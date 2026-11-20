// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/config"
	"github.com/marcelocantos/doit/internal/policy"
	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/testhome"
)

func TestMain(m *testing.M) {
	// The shell-words property test runs this binary as a recorder under
	// command names such as rm: it logs its arguments and exits.
	if log := os.Getenv(recorderEnv); log != "" {
		runRecorder(log)
	}
	testhome.Main(m)
}

// Every fallback path an engine can use must land in the test sandbox,
// never in the developer's live stores.
func TestDefaultStoresAreSandboxed(t *testing.T) {
	home := testhome.Dir()
	if home == "" {
		t.Fatal("tests are not running under testhome.Main")
	}
	for name, path := range map[string]string{
		"audit log":        config.DefaultConfig().Audit.Path,
		"config":           config.ConfigPath(),
		"learned policy":   policy.DefaultStorePath(),
		"duration store":   policy.DefaultDurationStorePath(),
		"script approvals": script.DefaultStorePath(),
	} {
		if !strings.HasPrefix(path, home+string(filepath.Separator)) {
			t.Errorf("%s default %s is outside the test home %s", name, path, home)
		}
	}
}
