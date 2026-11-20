// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package script

import "errors"

// trustedExecutable cannot establish who may replace a program on this
// platform, so no interpreter is trusted and the script gate refuses.
func trustedExecutable(path string) (string, error) {
	return "", errors.New("doit cannot check interpreter ownership on this platform")
}
