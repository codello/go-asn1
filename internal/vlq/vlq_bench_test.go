package vlq

import "testing"

func BenchmarkLength(b *testing.B) {
	for b.Loop() {
		Size(uint8(200))
	}
}
