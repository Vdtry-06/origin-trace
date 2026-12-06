package tracebug

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestImportOrderReach (review of #78, round 3, P2): what an event reaches,
// for each import order of records that name one location,
// s3://bucket/data.csv:
//
//   - A: a build of model a that names it with digest D;
//   - B, C: builds of models b and c that name it without a digest;
//   - P: a build whose subject is the file, with digest D, from raw input e;
//   - O: an OpenLineage run that writes it from s3://bucket/raw.csv.
//
// Each row gives what an event on the location reaches, and on the
// upstream (P's input e, or raw.csv). A location named by name takes a
// digest joined by URI (the rule that it never does was dropped: it only
// made some orders miss lineage). The rows still differ, because an
// artifact keeps the ID it had first (docs/limits.md); a design with IDs
// independent of import order is to make them equal. a, b, c, d stand for
// sha256:aaaa…, sha256:bbbb…, sha256:cccc…, sha256:dddd…; =a is affected,
// =n needs_review.
func TestImportOrderReach(t *testing.T) {
	const loc = "s3://bucket/data.csv"
	D := map[string]string{"sha256": hex("d", 64)}
	model := func(n string) intoto.ResourceDescriptor {
		return rd("model-"+n, "", map[string]string{"sha256": hex(n, 64)})
	}
	builds := map[byte]intoto.Statement{
		'A': stmt(t, "a.intoto.jsonl", model("a"), rd("data", loc, D)),
		'B': stmt(t, "b.intoto.jsonl", model("b"), rd("data", loc, nil)),
		'C': stmt(t, "c.intoto.jsonl", model("c"), rd("data", loc, nil)),
	}
	producer := stmt(t, "p.intoto.jsonl", rd("data", loc, D), rd("raw", "", map[string]string{"sha256": hex("e", 64)}))
	olRun := run("o", openlineage.Complete, []openlineage.Dataset{ds("s3://bucket", "raw.csv", "", nil)}, []openlineage.Dataset{ds("s3://bucket", "data.csv", "", nil)})

	for _, c := range []struct {
		order, loc, up string // up "": no upstream in the graph
	}{
		{"BAC", "a=a b=n c=n", ""},
		{"ABC", "b=n c=n", ""},
		{"CBA", "a=a b=n c=n", ""},
		{"PBAC", "b=n c=n", "a=a d=a"},
		{"PABC", "b=n c=n", "a=a d=a"},
		{"PCBA", "b=n c=n", "a=a d=a"},
		{"BACP", "a=a b=n c=n", "a=a b=n c=n s3://bucket/data.csv=a"},
		{"ABCP", "b=n c=n", "a=a d=a"},
		{"OAB", "a=a b=n", "a=a b=n s3://bucket/data.csv=a"},
		{"OBA", "a=a b=n", "a=a b=n s3://bucket/data.csv=a"},
		{"AOB", "b=n", "a=a d=a"},
		{"BOA", "a=a b=n", "a=a b=n s3://bucket/data.csv=a"},
	} {
		var g *lineage.Graph
		up := "sha256:" + hex("e", 12)
		for i := range c.order {
			switch x := c.order[i]; x {
			case 'O':
				g, _ = importOL(t, g, olRun)
				up = "s3://bucket/raw.csv"
			case 'P':
				g, _ = importIntoto(t, g, lineage.KindDataset, producer)
			default:
				g, _ = importIntoto(t, g, lineage.KindModel, builds[x])
			}
		}
		if got := reachOf(t, g, loc); got != c.loc {
			t.Errorf("%s: event on the location reaches %q, want %q", c.order, got, c.loc)
		}
		if c.up == "" {
			continue
		}
		if got := reachOf(t, g, up); got != c.up {
			t.Errorf("%s: event on the upstream reaches %q, want %q", c.order, got, c.up)
		}
	}
}

// reachOf is what an event on target reaches, as "id=s" sorted, with
// sha256:xxxx… shortened to x and the status to its first letter.
func reachOf(t *testing.T, g *lineage.Graph, target string) string {
	t.Helper()
	r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target})
	var out []string
	for id, s := range r.status {
		if strings.HasPrefix(id, "sha256:") {
			id = id[len("sha256:") : len("sha256:")+1]
		}
		out = append(out, fmt.Sprintf("%s=%.1s", id, s))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}
