package impact

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// mixedChain: an event on S reaches table T without a version; M1 was
// trained on T@1, and wrote U@1, a version of table U, which is also in the
// graph without a version; M2 was trained on U. Only a second pass, with
// T@1 as a root, reaches U@1; only a third, with U as a root, reaches M2.
func mixedChain(t *testing.T) *lineage.Index {
	t.Helper()
	exec := []lineage.Evidence{{Type: lineage.Execution, Ref: "run", Verification: lineage.Unsigned}}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "S", Kind: lineage.KindDataset},
			{ID: "T", Kind: lineage.KindDataset},
			{ID: "T@1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "1", Basis: "name", Source: "graph_v0"}}},
			{ID: "M1", Kind: lineage.KindModel},
			{ID: "U", Kind: lineage.KindDataset},
			{ID: "U@1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "U", Version: "1", Basis: "name", Source: "graph_v0"}}},
			{ID: "M2", Kind: lineage.KindModel},
			{ID: "other", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "S", To: "T", Relation: "load", Evidence: exec},
			{From: "T@1", To: "M1", Relation: "train", Evidence: exec},
			{From: "M1", To: "U@1", Relation: "score", Evidence: exec},
			{From: "U", To: "M2", Relation: "train", Evidence: exec},
			{From: "S", To: "other", Relation: "train", Evidence: exec},
		},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix
}

func findingList(r PolicyResult) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, f.Artifact+"="+f.Status.String())
	}
	return strings.Join(s, " ")
}

func TestScopeFromReachedTablesNeedsSeveralPasses(t *testing.T) {
	ix := mixedChain(t)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingList(rep.Results[0]); got != "T=affected other=affected M1=needs_review M2=needs_review U@1=needs_review" {
		t.Fatalf("findings %s", got)
	}
	notes := strings.Join(rep.Notes, "\n")
	for _, want := range []string{
		"the event reaches T, which is in the graph without a version; what was derived from its versions (T@1) is marked needs_review at least",
		"U is in the graph without a version, and the event reaches its version U@1; what was derived from U is marked needs_review at least",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	byID := map[string]Finding{}
	for _, f := range rep.Results[0].Findings {
		byID[f.Artifact] = f
	}
	if r := byID["M1"].Reason(); !strings.Contains(r, "T@1 is a version of T, which the event reaches without a version") {
		t.Errorf("M1 reason %q", r)
	}
	if r := byID["M2"].Reason(); !strings.Contains(r, "U has no version: which version was used is not known (the event reaches U@1)") {
		t.Errorf("M2 reason %q", r)
	}
	if s := byID["M2"].Source(); s != "U" {
		t.Errorf("M2 path starts at %q, want U", s)
	}
}

// TestScopeFromReachedTablesDeterministic: the report is byte for byte the
// same on every run (map order varies between runs of Go programs).
func TestScopeFromReachedTablesDeterministic(t *testing.T) {
	ix := mixedChain(t)
	var first []byte
	for i := 0; i < 50; i++ {
		rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := rep.WriteJSON(&b); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = b.Bytes()
		} else if !bytes.Equal(first, b.Bytes()) {
			t.Fatalf("run %d differs:\n%s\nfirst:\n%s", i, b.Bytes(), first)
		}
	}
}

// TestScopeFromReachedVersionOnlyWhenNotCleared: a version reached only as
// cleared brings in no root; a table without versions, none either.
func TestScopeFromReachedVersionOnlyWhenNotCleared(t *testing.T) {
	score := 0.01
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "S", Kind: lineage.KindDataset},
			{ID: "T@1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "1", Basis: "name", Source: "graph_v0"}}},
			{ID: "T", Kind: lineage.KindDataset},
			{ID: "M", Kind: lineage.KindModel},
			{ID: "plain", Kind: lineage.KindDataset},
			{ID: "N", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "S", To: "T@1", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Influence, Score: &score, Method: "m", Verification: lineage.SignatureValid}}},
			{From: "T", To: "M", Relation: "train", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}},
			{From: "S", To: "plain", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}},
			{From: "plain", To: "N", Relation: "train", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.5, InfluenceMethods: []string{"m"}}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingList(rep.Results[0]); strings.Contains(got, "M=") || !strings.Contains(got, "T@1=cleared") || !strings.Contains(got, "N=") {
		t.Errorf("M reached through a cleared version: %s", got)
	}
}

// TestTableScopeNeverLowersAffected: the table scope only raises a status
// to needs_review at least; it never lowers one that lineage makes
// affected. Version T@5 is loaded into table T by a recorded job, and M is
// trained on T: an event on T@5 reaches T and M through those edges, so
// both stay affected even though T is also the table T@5 belongs to.
func TestTableScopeNeverLowersAffected(t *testing.T) {
	// One run per edge: a run that read T@5 and T@6 would name two versions
	// of T, and its edges would be needs_review at most (#126).
	exec := func(run string) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Execution, Ref: run, Verification: lineage.Unsigned}}
	}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "T@5", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "5", Basis: "name", Source: "graph_v0"}}},
			{ID: "T@6", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "6", Basis: "name", Source: "graph_v0"}}},
			{ID: "T", Kind: lineage.KindDataset},
			{ID: "M", Kind: lineage.KindModel},
			{ID: "N", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "T@5", To: "T", Relation: "load", Evidence: exec("load")},
			{From: "T", To: "M", Relation: "train", Evidence: exec("train-m")},
			{From: "T@6", To: "N", Relation: "train", Evidence: exec("train-n")},
		},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	for _, target := range []string{"T@5", "T"} {
		rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range rep.Results[0].Findings {
			got[f.Artifact] = f.Status.String()
		}
		// T and M are affected through the recorded edges. N, from T@6,
		// needs review: the event reaches T, which holds T@6 too (the table
		// scope of reached tables), and nothing records that N is clear.
		want := map[string]string{"T": "affected", "M": "affected", "N": "needs_review"}
		if target == "T" {
			// On the table: the event covers T@5 and T@6 as sources.
			want = map[string]string{"M": "affected", "N": "affected"}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("event on %s: findings %v, want %v", target, got, want)
		}
	}
}
