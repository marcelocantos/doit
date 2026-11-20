// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
