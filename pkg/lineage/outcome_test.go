package lineage

import (
	"strings"
	"testing"
)

func TestOutcomeValidation(t *testing.T) {
	for name, c := range map[string]struct {
		ev   Evidence
		want string
	}{
		"failed":     {Evidence{Type: Execution, Outcome: OutcomeFailed}, ""},
		"every kind": {Evidence{Type: Execution, Outcome: OutcomeStreaming}, ""},
		"unknown":    {Evidence{Type: Execution, Outcome: "timeout"}, `unknown outcome "timeout"`},
		"declared":   {Evidence{Type: Declared, Outcome: OutcomeFailed}, "outcome set on declared evidence"},
	} {
		g := &Graph{Version: Version,
			Artifacts: []Artifact{{ID: "a", Kind: KindDataset}, {ID: "b", Kind: KindDataset}},
			Edges:     []Edge{{From: "a", To: "b", Relation: "r", Evidence: []Evidence{c.ev}}}}
		_, issues := Build(g)
		var errs []string
		for _, is := range issues {
			if is.Severity == "error" {
				errs = append(errs, is.Message)
			}
		}
		got := strings.Join(errs, "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: errors %q, want %q", name, got, c.want)
		}
	}
}
