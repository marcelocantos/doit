// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

// Under go test, Run without a fake program starter panics instead of
// starting real programs.
func init() { mustFake = true }
