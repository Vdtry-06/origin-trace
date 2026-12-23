package openlineage

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var twoVersionCases = flag.Int("two-version-cases", 300, "TestPropertyTwoVersionsSplitFree: number of generated event sets")

// TestPropertyTwoVersionsSplitFree (#126): the events of runs that name two
// versions of one dataset, by digest, by datasetVersion or both, give the
// same graph (the same bytes), the same exit (an error or not) and the same
// warnings about two versions, however they are split into one to three
// imports and in whatever order the imports and the events in them come.
// Warnings are compared with what the graph holds: for each run, side and
// dataset that has two versions in the last graph (lineage.RunTwoVersions),
// the last warning about it names exactly those versions, in one import as
// in any split. A split can warn besides about a conflict that a later
// import resolves, by joining the two versions into one artifact; the text
// differs by design too: a version an earlier import read is "recorded by
// an earlier import".
//
// Limits (#136: the import does not join a run's events across imports):
// every event of a run names the same inputs and outputs, each with the
// same facets in every event, except one dataset of the run, whose version
// can change from event to event; and every import that holds events of a
// run holds a COMPLETE event of it, all with the run's one eventTime.
// Outside these limits a split can give another graph: one import pairs a
// version of an input and a version of an output that two of its events
// name, two imports do not; an earlier import recorded another outcome or
// claimed_at.
func TestPropertyTwoVersionsSplitFree(t *testing.T) {
	cases := *twoVersionCases
	if testing.Short() {
		cases = 40
	}
	conflicts, warned, recorded := 0, 0, 0
	for seed := uint64(1); seed <= uint64(cases); seed++ {
		r := rand.New(rand.NewPCG(seed, 0x6f726967))
		events := genTwoVersionEvents(r)
		want, wantErr, wantWarn := importSplit(t, [][]Event{events})
		if lineage.HasErrors(wantErr) {
			continue // a version with two contents, say: every split refuses it too
		}
		if len(lineage.RunTwoVersions(want)) > 0 {
			conflicts++
		}
		if len(wantWarn) > 0 {
			warned++
		}
		for _, w := range wantWarn {
			if strings.Contains(w.text, "recorded by an earlier import") {
				t.Fatalf("seed %d: one import says %q", seed, w.text)
			}
		}
		held := heldConflicts(want)
		if got := lastWarnings(wantWarn, held); !slices.Equal(got, keys(held)) {
			t.Fatalf("seed %d: one import warns %v, the graph holds %v", seed, got, keys(held))
		}
		wantBytes := marshal(t, want)
		if bytes.Contains(wantBytes, []byte(`_datasets"`)) {
			recorded++
		}
		for try := 0; try < 20; try++ {
			files, ok := splitEvents(r, events)
			if !ok {
				continue
			}
			got, gotErr, gotWarn := importSplit(t, files)
			if lineage.HasErrors(gotErr) {
				t.Fatalf("seed %d split %d: one import works, this split fails: %v", seed, try, gotErr)
			}
			if b := marshal(t, got); !bytes.Equal(b, wantBytes) {
				t.Fatalf("seed %d split %d: graphs differ\none import:\n%s\nsplit %v:\n%s", seed, try, wantBytes, describe(files), b)
			}
			if got := lastWarnings(gotWarn, held); !slices.Equal(got, keys(held)) {
				t.Fatalf("seed %d split %v: warnings %v, the graph holds %v", seed, describe(files), got, keys(held))
			}
		}
	}
	if conflicts == 0 || warned != conflicts || recorded == 0 {
		t.Fatalf("%d event sets with a run naming two versions, %d warned, %d with from_datasets or to_datasets", conflicts, warned, recorded)
	}
	t.Logf("%d event sets, %d with a run naming two versions of a dataset, %d with from_datasets or to_datasets", cases, conflicts, recorded)
}

// genTwoVersionEvents gives one to three runs, each with two to four events
// that name the same inputs and outputs. A dataset named with a version is
// named, by its digest, its datasetVersion or both, as one of two versions;
// version K always has digest K and datasetVersion vK. One dataset of the
// run takes its version and its form anew in each event; the others keep
// those of the first event. In half the sets, version K of every dataset
// has one content (a table copied into another): one artifact is then a
// version of several datasets, and only from_datasets / to_datasets tell
// which a run named it as (the review of #137).
func genTwoVersionEvents(r *rand.Rand) []Event {
	shared := r.IntN(2) == 0
	digest := func(ds string, k int) string {
		if shared {
			return strings.Repeat(fmt.Sprintf("00%02x", k), 16)
		}
		return strings.Repeat(fmt.Sprintf("%02x%02x", ds[0], k), 16)
	}
	var events []Event
	for j := 1; j <= 1+r.IntN(3); j++ {
		run := fmt.Sprintf("0190a000-0000-7000-8000-%012d", j)
		ins := []string{"src"}
		if r.IntN(2) == 0 {
			ins = append(ins, "aux")
		}
		outs := []string{[]string{"t", "u"}[r.IntN(2)]}
		all := append(slices.Clone(ins), outs...)
		versioned, fixed := map[string]bool{}, map[string][2]int{}
		for _, d := range all {
			versioned[d] = r.IntN(4) != 0
			fixed[d] = [2]int{1 + r.IntN(2), r.IntN(3)}
		}
		varying := all[r.IntN(len(all))]
		versioned[varying] = true
		n := 2 + r.IntN(3)
		for i := 0; i < n; i++ {
			typ, at := Complete, "2026-12-01T00:00:10Z"
			if i < n-1 && r.IntN(2) == 0 {
				typ, at = Running, fmt.Sprintf("2026-12-01T00:00:0%dZ", i)
			}
			named := func(names []string) []Dataset {
				var out []Dataset
				for _, name := range names {
					d := Dataset{Namespace: "s3://lake", Name: name, Facets: map[string]json.RawMessage{}}
					if versioned[name] {
						k, form := fixed[name][0], fixed[name][1]
						if name == varying {
							k, form = 1+r.IntN(2), r.IntN(3)
						}
						switch form {
						case 0:
							d.Facets[DigestFacet] = json.RawMessage(`{"sha256":"` + digest(name, k) + `"}`)
						case 1:
							d.Facets[VersionFacet] = json.RawMessage(fmt.Sprintf(`{"datasetVersion":"v%d"}`, k))
						default:
							d.Facets[DigestFacet] = json.RawMessage(`{"sha256":"` + digest(name, k) + `"}`)
							d.Facets[VersionFacet] = json.RawMessage(fmt.Sprintf(`{"datasetVersion":"v%d"}`, k))
						}
					}
					out = append(out, d)
				}
				return out
			}
			events = append(events, Event{EventType: typ, EventTime: at, Run: &Run{RunID: run},
				Job: &Job{Namespace: "airflow://x", Name: fmt.Sprintf("job%d", j)}, Inputs: named(ins), Outputs: named(outs)})
		}
	}
	return events
}

// splitEvents puts events into one to three imports in a random order,
// with the events of each import shuffled; ok is false when an import
// holds events of a run but none of its COMPLETE events (outside the
// limits of the property).
func splitEvents(r *rand.Rand, events []Event) ([][]Event, bool) {
	n := 1 + r.IntN(3)
	files := make([][]Event, n)
	for _, ev := range events {
		i := r.IntN(n)
		files[i] = append(files[i], ev)
	}
	var out [][]Event
	for _, f := range files {
		if len(f) == 0 {
			continue
		}
		done := map[string]bool{}
		for _, ev := range f {
			if ev.EventType == Complete {
				done[ev.Run.RunID] = true
			}
		}
		for _, ev := range f {
			if !done[ev.Run.RunID] {
				return nil, false
			}
		}
		r.Shuffle(len(f), func(a, b int) { f[a], f[b] = f[b], f[a] })
		out = append(out, f)
	}
	r.Shuffle(len(out), func(a, b int) { out[a], out[b] = out[b], out[a] })
	return out, true
}

// twoVersionWarning is one warning about a run naming two versions.
type twoVersionWarning struct{ key, versions, text string }

// importSplit imports each file in turn into the graph the last one gave;
// it returns the last graph, the errors of the first file that failed, and
// the warnings about two versions of every import.
func importSplit(t *testing.T, files [][]Event) (*lineage.Graph, []lineage.Issue, []twoVersionWarning) {
	t.Helper()
	var g *lineage.Graph
	var warns []twoVersionWarning
	for _, f := range files {
		next, issues, _ := ToGraph(f, g)
		if lineage.HasErrors(issues) {
			return nil, issues, nil
		}
		for _, is := range issues {
			if is.Code != lineage.CodeOLRunTwoVersions {
				continue
			}
			m := twoVersionsText.FindStringSubmatch(is.Message)
			if m == nil {
				t.Fatalf("warning %q", is.Message)
			}
			var vs []string
			for _, p := range strings.Split(m[3], "; ") {
				v, _, _ := strings.Cut(p, " (")
				vs = append(vs, v)
			}
			_, run, _ := strings.Cut(is.Where, " run ")
			warns = append(warns, twoVersionWarning{key: run + " " + m[2] + " " + m[1], versions: strings.Join(vs, ","), text: is.Message})
		}
		g = next
	}
	return g, nil, warns
}

var twoVersionsText = regexp.MustCompile(`^run names \d+ versions of (\S+) as (\w+): (.*)\. A run `)

// heldConflicts is, for each run, side and dataset with two versions in g,
// its versions.
func heldConflicts(g *lineage.Graph) map[string]string {
	out := map[string]string{}
	for _, c := range lineage.RunTwoVersions(g) {
		out[c.Run+" "+c.Side+" "+c.Dataset] = strings.Join(c.Versions, ",")
	}
	return out
}

// lastWarnings is, for each run, side and dataset of held, the versions
// its last warning names, sorted.
func lastWarnings(ws []twoVersionWarning, held map[string]string) []string {
	last := map[string]string{}
	for _, w := range ws {
		if _, ok := held[w.key]; ok {
			last[w.key] = w.versions
		}
	}
	return keys(last)
}

func keys(m map[string]string) []string {
	var out []string
	for k, v := range m {
		out = append(out, k+": "+v)
	}
	slices.Sort(out)
	return out
}

func marshal(t *testing.T, g *lineage.Graph) []byte {
	t.Helper()
	b, err := lineage.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func describe(files [][]Event) string {
	var parts []string
	for _, f := range files {
		var evs []string
		for _, ev := range f {
			evs = append(evs, ev.Run.RunID[len(ev.Run.RunID)-1:]+":"+ev.EventType)
		}
		parts = append(parts, "["+strings.Join(evs, " ")+"]")
	}
	return strings.Join(parts, " ")
}
