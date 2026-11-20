// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package script

import "errors"

func mkfifo(string) error { return errors.New("unsupported") }
