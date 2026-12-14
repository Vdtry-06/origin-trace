package lineage

import (
	"regexp"
	"testing"
)

// The checks are written by hand for speed; they must accept exactly what
// the patterns they document accept.
func TestFormsMatchPatterns(t *testing.T) {
	enum := regexp.MustCompile(`^[a-z0-9_]+$`)
	digest := regexp.MustCompile(`^[A-Za-z0-9_-]+:[0-9a-f]+$`)
	inputs := []string{"", "a", "_", "abc_9", "Abc", "a-b", "a b", "a\n", "\na", "é", "a:", ":a", "sha256:", ":00",
		"sha256:00ff", "sha256:00FF", "sha3_256:ab", "gitCommit:0a", "my-alg:0", "a:b:c", "a::0", "sha256:0\n",
		"sha 256:00", "sha256: 00", "\xff:00", "sha256:0g", "s.a:00", "a:0" + string(rune(0x660))}
	// Every string of up to three bytes over an alphabet with a member and a
	// non-member of each class.
	alphabet := []byte("aZ9_-:g\n\xff.")
	var gen func(string, int)
	gen = func(s string, n int) {
		inputs = append(inputs, s)
		if n == 0 {
			return
		}
		for _, c := range alphabet {
			gen(s+string(c), n-1)
		}
	}
	gen("", 3)
	for _, in := range inputs {
		if got, want := openEnum(in), enum.MatchString(in); got != want {
			t.Errorf("openEnum(%q) = %v, pattern %v", in, got, want)
		}
		if got, want := digestForm(in), digest.MatchString(in); got != want {
			t.Errorf("digestForm(%q) = %v, pattern %v", in, got, want)
		}
	}
}
