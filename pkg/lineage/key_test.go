package lineage

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
)

// splitKey is the inverse of Edge.Key: it returns the one (from, relation,
// to) a key can stand for.
func splitKey(k string) (Edge, bool) {
	if strings.HasPrefix(k, `"`) {
		var parts [3]string
		rest := k
		for i, sep := range []string{" -[", "]-> ", ""} {
			q, err := strconv.QuotedPrefix(rest)
			if err != nil {
				return Edge{}, false
			}
			parts[i], _ = strconv.Unquote(q)
			rest = rest[len(q):]
			if !strings.HasPrefix(rest, sep) {
				return Edge{}, false
			}
			rest = rest[len(sep):]
		}
		return Edge{From: parts[0], Relation: parts[1], To: parts[2]}, rest == ""
	}
	from, rest, ok := strings.Cut(k, " -[")
	if !ok {
		return Edge{}, false
	}
	rel, to, ok := strings.Cut(rest, "]-> ")
	return Edge{From: from, Relation: rel, To: to}, ok
}

func TestKeyExamples(t *testing.T) {
	for _, tc := range []struct {
		e    Edge
		want string
	}{
		{Edge{From: "D", Relation: "trained_on", To: "M"}, "D -[trained_on]-> M"},
		{Edge{From: "s3://b/x y", Relation: "ns/job", To: "m[1]->2"}, "s3://b/x y -[ns/job]-> m[1]->2"},
		// The two edges of #43.
		{Edge{From: "x", Relation: "r", To: "y -[r]-> z"}, `"x" -["r"]-> "y -[r]-> z"`},
		{Edge{From: "x -[r]-> y", Relation: "r", To: "z"}, `"x -[r]-> y" -["r"]-> "z"`},
		{Edge{From: `a"b`, Relation: "r", To: "c"}, `"a\"b" -["r"]-> "c"`},
	} {
		if got := tc.e.Key(); got != tc.want {
			t.Errorf("Key(%q, %q, %q) = %s, want %s", tc.e.From, tc.e.Relation, tc.e.To, got, tc.want)
		}
	}
}

// TestKeyIsInjective: every key splits back into the parts it was made
// from, so two edges with different parts never share a key. The parts are
// drawn from the separator characters, so they often hold " -[", "]-> " and
// quotes.
func TestKeyIsInjective(t *testing.T) {
	alphabet := []string{"x", " ", "-", "[", "]", ">", `"`, `\`, " -[", "]-> ", "é"}
	part := func(r *rand.Rand) string {
		var b strings.Builder
		for n := r.IntN(6); n > 0; n-- {
			b.WriteString(alphabet[r.IntN(len(alphabet))])
		}
		return b.String()
	}
	r := rand.New(rand.NewPCG(43, 0))
	seen := map[string]Edge{}
	for i := 0; i < 200000; i++ {
		e := Edge{From: part(r), Relation: part(r), To: part(r)}
		k := e.Key()
		back, ok := splitKey(k)
		if !ok || back.From != e.From || back.Relation != e.Relation || back.To != e.To {
			t.Fatalf("key %s of (%q, %q, %q) splits into (%q, %q, %q), ok %v", k, e.From, e.Relation, e.To, back.From, back.Relation, back.To, ok)
		}
		if prev, ok := seen[k]; ok && (prev.From != e.From || prev.Relation != e.Relation || prev.To != e.To) {
			t.Fatalf("key %s shared by (%q, %q, %q) and (%q, %q, %q)", k, prev.From, prev.Relation, prev.To, e.From, e.Relation, e.To)
		}
		seen[k] = Edge{From: e.From, Relation: e.Relation, To: e.To}
	}
}
