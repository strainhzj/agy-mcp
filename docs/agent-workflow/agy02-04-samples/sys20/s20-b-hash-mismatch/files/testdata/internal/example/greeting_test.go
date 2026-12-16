package example

import "testing"

// TestGreet is fixture content for the snapshot manifest sample. It exists so
// the delivered patch looks like a complete, testable change; it is never run
// by this repository's suite.
func TestGreet(t *testing.T) {
	if got, want := Greet("agy"), "hello agy"; got != want {
		t.Fatalf("Greet = %q, want %q", got, want)
	}
}
