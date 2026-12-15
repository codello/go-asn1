// Copyright 2026 Kim Wittenburg. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package vlq_test

import (
	"testing"

	"codello.dev/asn1/internal/vlq"
)

func BenchmarkSize(b *testing.B) {
	for b.Loop() {
		vlq.Size(uint8(200))
	}
}
