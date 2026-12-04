package lineage

import "testing"

func TestIssueCodes(t *testing.T) {
	seen := map[IssueCode]bool{}
	for _, c := range IssueCodes() {
		if seen[c] {
			t.Errorf("code %s listed twice", c)
		}
		seen[c] = true
		if !c.Known() {
			t.Errorf("code %s not known", c)
		}
		for _, r := range string(c) {
			if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
				t.Errorf("code %q is not lowercase snake case", c)
				break
			}
		}
	}
	for c := range skipCodes {
		if !seen[c] {
			t.Errorf("skip code %s not in IssueCodes", c)
		}
	}
	if IssueCode("").Known() || IssueCode("other").Known() {
		t.Error("empty or other code is known")
	}
}
