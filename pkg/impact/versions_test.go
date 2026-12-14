package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// versioned: table T with versions 1..3 (a daily job reads one, writes the
// next), model M1 trained on T@1, model M3 trained on T@3.
func versioned(t *testing.T, policies ...lineage.Policy) *lineage.Index {
	t.Helper()
	exec := []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "T@1", Kind: "dataset", Series: []lineage.Membership{{Series: "T", Version: "1", Basis: "name", Source: "graph_v0"}}},
			{ID: "T@2", Kind: "dataset", Series: []lineage.Membership{{Series: "T", Version: "2", Basis: "name", Source: "graph_v0"}}},
			{ID: "T@3", Kind: "dataset", Series: []lineage.Membership{{Series: "T", Version: "3", Basis: "name", Source: "graph_v0"}}},
			{ID: "M1", Kind: "model"}, {ID: "M3", Kind: "model"},
		},
		Edges: []lineage.Edge{
			{From: "T@1", To: "T@2", Relation: "daily", Evidence: exec},
			{From: "T@2", To: "T@3", Relation: "daily", Evidence: exec},
			{From: "T@1", To: "M1", Relation: "train", Evidence: exec},
			{From: "T@3", To: "M3", Relation: "train", Evidence: exec},
		},
		Policies: policies,
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix
}

func reached(r PolicyResult) string {
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.Artifact)
	}
	return strings.Join(ids, " ")
}

func TestEventOnTableAppliesToEveryVersion(t *testing.T) {
	ix := versioned(t)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rep.Sources, " ") != "T@1 T@2 T@3" {
		t.Fatalf("sources %v", rep.Sources)
	}
	// Versions are sources, not findings; both models are reached.
	if got := reached(rep.Results[0]); got != "M1 M3" {
		t.Fatalf("findings %q", got)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "T names a dataset; the event applies to its 3 artifacts: T@1, T@2, T@3") {
		t.Errorf("notes %v", rep.Notes)
	}
	// Each path starts at the version it comes from.
	for _, f := range rep.Results[0].Findings {
		if f.Artifact == "M3" && (f.Len() != 1 || f.Path()[0].Edge != "T@3 -[train]-> M3") {
			t.Errorf("M3 path %+v", f.Path())
		}
	}
}

func TestEventOnOneVersion(t *testing.T) {
	ix := versioned(t)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T@2"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// T@2 reaches T@3 through the daily run, and so M3; not M1.
	if got := reached(rep.Results[0]); got != "M3 T@3" && got != "T@3 M3" {
		t.Fatalf("findings %q", got)
	}
	if len(rep.Sources) != 0 {
		t.Errorf("one artifact named, but sources %v", rep.Sources)
	}
}

func TestEventOnMissingVersionIsAnError(t *testing.T) {
	ix := versioned(t)
	_, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T@9"}, Options{})
	if err == nil || !strings.Contains(err.Error(), `dataset "T" has no version "9" in the graph; its versions: T@1, T@2, T@3`) {
		t.Fatalf("err %v", err)
	}
	if _, err := Analyze(ix, lineage.Event{Type: lineage.ArtifactRevoked, Target: "nope"}, Options{}); err == nil ||
		!strings.Contains(err.Error(), `unknown artifact "nope"`) {
		t.Fatalf("err %v", err)
	}
}

func TestPoliciesOnSeriesAndVersion(t *testing.T) {
	onTable := lineage.Policy{ID: "table-license", Source: "T", Trigger: lineage.TriggerUse}
	onV3 := lineage.Policy{ID: "v3-consent", Source: "T@3", Trigger: lineage.TriggerUse}
	ix := versioned(t, onTable, onV3)

	// On the table: both policies; the version policy starts from T@3 only.
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rep.Results {
		got[r.Policy.ID] = reached(r)
	}
	if got["table-license"] != "M1 M3" || got["v3-consent"] != "M3" {
		t.Fatalf("results %v", got)
	}

	// On one version: the table's policy applies to it too.
	rep, err = Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T@1"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, r := range rep.Results {
		ids = append(ids, r.Policy.ID)
	}
	if strings.Join(ids, " ") != "table-license" {
		t.Fatalf("policies for T@1: %v", ids)
	}
}

func TestEventOnAliasAppliesToItsArtifact(t *testing.T) {
	exec := []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "t@1", Kind: "dataset", Series: []lineage.Membership{{Series: "t", Version: "1", Basis: "digest", Source: "graph_v0"}, {Series: "t", Version: "2", Basis: "digest", Source: "graph_v0"}}, Digests: lineage.DigestSet("sha256:ab")},
			{ID: "A", Kind: "model"}, {ID: "B", Kind: "model"},
		},
		Edges: []lineage.Edge{
			{From: "t@1", To: "A", Relation: "job1", Evidence: exec},
			{From: "t@1", To: "B", Relation: "job2", Evidence: exec},
		}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "t@2"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := reached(rep.Results[0]); got != "A B" {
		t.Fatalf("findings %q", got)
	}
	if strings.Join(rep.Sources, " ") != "t@1" ||
		!strings.Contains(strings.Join(rep.Notes, "\n"), "t@2 has the same content (digest) as t@1") {
		t.Errorf("sources %v notes %v", rep.Sources, rep.Notes)
	}
	// A missing version lists the aliases among the versions.
	if _, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "t@9"}, Options{}); err == nil ||
		!strings.Contains(err.Error(), "its versions: t@1, t@2") {
		t.Errorf("err %v", err)
	}
}
