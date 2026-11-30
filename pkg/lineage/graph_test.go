package lineage

import (
	"strings"
	"testing"
)

func TestExampleIsValid(t *testing.T) {
	g, err := Load("../../examples/model-lineage/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	_, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"cycle": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"declared"}]},
			         {"from":"B","to":"A","relation":"r","evidence":[{"type":"declared"}]}]}`,
		"unknown artifact": `{"artifacts":[{"id":"A"}],
			"edges":[{"from":"A","to":"Z","relation":"r","evidence":[{"type":"declared"}]}]}`,
		"influence without score": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence"}]}]}`,
		"score out of range": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence","score":1.5}]}]}`,
		"bad trigger": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"sometimes"}]}`,
		"influence without threshold": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"influence"}]}`,
		"duplicate id": `{"artifacts":[{"id":"A"},{"id":"A"}],"edges":[]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			g, err := Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			_, issues := Build(g)
			if !HasErrors(issues) {
				t.Fatalf("expected an error, got %v", issues)
			}
		})
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	_, err := Parse([]byte(`{"artifacts":[],"edges":[],"typo":1}`))
	if err == nil || !strings.Contains(err.Error(), "typo") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestTopologicalOrder(t *testing.T) {
	g, _ := Parse([]byte(`{"artifacts":[{"id":"C"},{"id":"B"},{"id":"A"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"declared"}]},
		         {"from":"B","to":"C","relation":"r","evidence":[{"type":"declared"}]}]}`))
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	if got := strings.Join(ix.Order(), ","); got != "A,B,C" {
		t.Fatalf("order = %s", got)
	}
}
