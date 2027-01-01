package asn1_test

import "testing"

// testPanics tests that each function panics.
func testPanics(t *testing.T, tests map[string]func()) {
	t.Helper()
	for name, fn := range tests {
		t.Run("Panic/"+name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Error("expected panic")
				}
			}()
			fn()
		})
	}
}
