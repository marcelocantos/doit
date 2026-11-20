// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package script

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
