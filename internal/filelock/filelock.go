// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package filelock serializes file mutations across processes.
package filelock

import (
	"errors"
	"fmt"
	"os"
)

// Open locks a sidecar file until the returned file is closed. Keep the
// sidecar in place so all writers continue to lock the same inode.
func Open(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := Exclusive(f); err != nil {
		return nil, errors.Join(fmt.Errorf("lock file: %w", err), f.Close())
	}
	return f, nil
}
