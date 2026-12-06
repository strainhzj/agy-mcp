package policy

import "testing"

// TestParseAccessLevelAcceptsExactSpellings pins the closed spelling set:
// only the three constants parse, so a future tier is a contract change
// here rather than a string comparison somewhere else.
func TestParseAccessLevelAcceptsExactSpellings(t *testing.T) {
	for _, want := range []AccessLevel{AccessReadOnly, AccessWorkspaceWrite, AccessOps} {
		got, err := ParseAccessLevel(string(want))
		if err != nil {
			t.Fatalf("ParseAccessLevel(%q) refused: %v", want, err)
		}
		if got != want {
			t.Fatalf("ParseAccessLevel(%q) = %q", want, got)
		}
	}
}

// TestParseAccessLevelRefusesUnknown pins the refusal half: an empty value
// and a near-miss spelling must both fail, because a silent fallback to
// read-only would upgrade or downgrade a call without anyone noticing.
func TestParseAccessLevelRefusesUnknown(t *testing.T) {
	for _, bad := range []string{"", "readonly", "read-only ", "write", "ops ", "read-only,workspace-write"} {
		if got, err := ParseAccessLevel(bad); err == nil {
			t.Fatalf("ParseAccessLevel(%q) accepted %q", bad, got)
		}
	}
}

// TestCheckAccessLevelEmptyRequestIsReadOnly pins the fail-safe default
// (design section 1.3 invariant 1): an omitted access field resolves to
// read-only before the bounds are applied.
func TestCheckAccessLevelEmptyRequestIsReadOnly(t *testing.T) {
	got, err := CheckAccessLevel("", AccessOps, AccessOps)
	if err != nil {
		t.Fatalf("CheckAccessLevel(\"\", ops, ops) refused: %v", err)
	}
	if got != AccessReadOnly {
		t.Fatalf("empty request resolved to %q, want read-only", got)
	}
}

// TestCheckAccessLevelAppliesTheMinimumRule walks the three-way minimum
// (design section 3.2): the request is capped by whichever of the ceiling
// and the caller maximum is lower.
func TestCheckAccessLevelAppliesTheMinimumRule(t *testing.T) {
	ro, rw, ops := AccessReadOnly, AccessWorkspaceWrite, AccessOps
	cases := []struct {
		name       string
		request    string
		ceiling    AccessLevel
		callerMax  AccessLevel
		want       AccessLevel
		wantRefuse bool
	}{
		{"read-only under any bounds", "", ro, ops, ro, false},
		{"write at write ceiling", "workspace-write", rw, ops, rw, false},
		{"write capped by read-only ceiling", "workspace-write", ro, ops, "", true},
		{"write capped by read-only caller", "workspace-write", ops, ro, "", true},
		{"write under ops caller", "workspace-write", ops, ops, rw, false},
		{"ops needs ops ceiling", "ops", rw, ops, "", true},
		{"ops needs ops caller", "ops", ops, rw, "", true},
		{"ops at full grant", "ops", ops, ops, ops, false},
		{"caller stricter than ceiling", "read-only", ops, ro, ro, false},
	}
	for _, tc := range cases {
		got, err := CheckAccessLevel(tc.request, tc.ceiling, tc.callerMax)
		if tc.wantRefuse {
			if err == nil {
				t.Fatalf("%s: CheckAccessLevel accepted, want refusal", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: CheckAccessLevel refused: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestCheckAccessLevelRefusesUnparsedBounds pins the guard that refuses to
// run the minimum rule on unparsed bounds: an unset ceiling or caller max
// ranks below read-only, and silently treating that as "read-only bound"
// would let a wiring mistake clamp every caller to read-only or, worse,
// spell an unbounded grant.
func TestCheckAccessLevelRefusesUnparsedBounds(t *testing.T) {
	if got, err := CheckAccessLevel("read-only", "", AccessReadOnly); err == nil {
		t.Fatalf("empty ceiling accepted, got %q", got)
	}
	if got, err := CheckAccessLevel("read-only", AccessReadOnly, ""); err == nil {
		t.Fatalf("empty caller max accepted, got %q", got)
	}
}
