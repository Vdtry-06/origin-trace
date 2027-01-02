package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	// hexC shares its first 12 digits, and so its ID form, with hexA.
	hexC = "aaaaaaaaaaaaccccccccccccccccccccccccccccccccccccccccccccccccccc0"
)

// indexTargets are the IDs, and the other names, that the random graphs use
// and that the index is asked for.
var indexTargets = []string{"", "a", "b", "c", "d", "e", "t", "u", "t@1", "t@2", "u@1", "name", "ghost",
	"sha256:aaaaaaaaaaaa", "sha256:bbbbbbbbbbbb", "sha512:aaaaaaaaaaaa", "sha256:" + hexA, "sha256:" + hexB, "sha256:" + hexC, "sha512:" + hexA, "md5:XYZ"}

// randomIndexGraph makes a graph that Build often refuses: an ID twice or
// empty, edges with unknown ends, cycles, self-edges, one digest on several
// artifacts. The index must answer as before on those too.
func randomIndexGraph(r *rand.Rand) *Graph {
	pick := func(s []string) string { return s[r.IntN(len(s))] }
	some := func(n int) bool { return r.IntN(n) == 0 }
	g := &Graph{Version: Version}
	ids := slices.Clone(indexTargets[1:16]) // no empty ID; ghost is taken out below
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == "ghost" })
	r.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	ids = ids[:r.IntN(len(ids)+1)]
	if len(ids) > 0 && some(4) {
		ids = append(ids, pick(ids)) // an ID twice
	}
	if some(6) {
		ids = slices.Insert(ids, r.IntN(len(ids)+1), "")
	}
	for _, id := range ids {
		a := Artifact{ID: id, Kind: pick([]string{"", KindModel, KindDataset})}
		for range r.IntN(3) {
			if a.Digests == nil {
				a.Digests = map[string]string{}
			}
			a.Digests[pick([]string{"sha256", "sha512", "md5"})] = pick([]string{hexA, hexA, hexB, hexC, "XYZ"})
		}
		for range r.IntN(3) {
			a.Series = append(a.Series, Membership{Series: pick([]string{"t", "t", "u", "sha256:aaaaaaaaaaaa", "name", "t@1"}), Version: pick([]string{"", "1", "2"}), Basis: BasisName, Source: SourceOpenLineage})
		}
		if some(3) {
			a.Names = append(a.Names, Name{Name: pick([]string{"name", "t", "u", "b"}), Basis: BasisName, Source: pick([]string{SourceID, SourceOpenLineage})})
		}
		if some(4) {
			a.Name = pick([]string{"name", "a", "t"})
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	ends := slices.Concat(ids, ids)
	if some(3) {
		ends = append(ends, "ghost", "")
	}
	if len(ends) == 0 {
		return g
	}
	edge := func() Edge {
		from, to := r.IntN(len(ends)), r.IntN(len(ends))
		if n := len(ids); from%max(n, 1) > to%max(n, 1) && !some(8) {
			from, to = to, from // mostly without cycles
		}
		e := Edge{From: ends[from], To: ends[to], Relation: pick([]string{"r", "s"})}
		for range r.IntN(3) {
			ev := Evidence{Type: Execution, Verification: Unsigned, Ref: pick([]string{"run1", "run2"}), ByName: some(2)}
			if some(3) {
				ev = Evidence{Type: Integrity, FromDigest: pick([]string{"", "sha256:" + hexA, "sha256:" + hexB}), ToDigest: pick([]string{"", "sha256:" + hexA})}
			} else if some(3) {
				ev.ToDatasets = []string{pick([]string{"t", "u"})}
			}
			e.Evidence = append(e.Evidence, ev)
		}
		return e
	}
	for range r.IntN(2 * len(ends)) {
		g.Edges = append(g.Edges, edge())
	}
	if some(4) {
		for range 1 + r.IntN(3) {
			g.LeftOutEdges = append(g.LeftOutEdges, edge())
		}
	}
	return g
}

// sortVersionIssues sorts the issues about a series that is also a version:
// Build finds them in the order of a map.
func sortVersionIssues(issues []Issue) []Issue {
	var at []int
	var found []Issue
	for i, is := range issues {
		if strings.HasSuffix(is.Message, "is also a version") {
			at, found = append(at, i), append(found, is)
		}
	}
	slices.SortFunc(found, func(a, b Issue) int { return strings.Compare(a.String(), b.String()) })
	for k, i := range at {
		issues[i] = found[k]
	}
	return issues
}

// compareIndexes asks both indexes everything, for every ID in targets.
func compareIndexes(t *testing.T, g *Graph, targets []string) {
	t.Helper()
	ix, issues := Build(g)
	old, oldIssues := oldBuild(g)
	same := func(what string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			b, _ := json.Marshal(g)
			t.Fatalf("%s: got %#v, before %#v\n%s", what, got, want, b)
		}
	}
	same("issues", sortVersionIssues(issues), sortVersionIssues(oldIssues))
	same("Order", ix.Order(), old.Order())
	same("ModelsWithoutInputs", ix.ModelsWithoutInputs(), old.ModelsWithoutInputs())
	for _, id := range targets {
		a, ok := ix.Artifact(id)
		wa, wok := old.Artifact(id)
		same("Artifact "+id, a, wa)
		same("Artifact ok "+id, ok, wok)
		same("Out "+id, ix.Out(id), old.Out(id))
		same("In "+id, ix.In(id), old.In(id))
		same("OutEdgeIndices "+id, ix.OutEdgeIndices(id), old.OutEdgeIndices(id))
		same("InEdgeIndices "+id, ix.InEdgeIndices(id), old.InEdgeIndices(id))
		same("OutEdges "+id, slices.Collect(ix.OutEdges(id)), slices.Collect(old.OutEdges(id)))
		same("InEdges "+id, slices.Collect(ix.InEdges(id)), slices.Collect(old.InEdges(id)))
		same("LeftOutInEdges "+id, ix.LeftOutInEdges(id), old.LeftOutInEdges(id))
		same("LeftOutOutEdges "+id, ix.LeftOutOutEdges(id), old.LeftOutOutEdges(id))
		same("Resolve "+id, ix.Resolve(id), old.Resolve(id))
		same("Versions "+id, ix.Versions(id), old.Versions(id))
		same("VersionNames "+id, ix.VersionNames(id), old.VersionNames(id))
		alias, ok := ix.AliasOf(id)
		walias, wok := old.AliasOf(id)
		same("AliasOf "+id, alias, walias)
		same("AliasOf ok "+id, ok, wok)
		same("Tables "+id, ix.Tables(a), old.Tables(wa))
		same("PoliciesFor "+id, ix.PoliciesFor(id), old.PoliciesFor(id))
	}
	for _, e := range g.RecordedEdges() {
		for _, ev := range e.Evidence {
			same("ValidEvidence "+e.Key(), ix.ValidEvidence(*e, ev), old.ValidEvidence(*e, ev))
			same("TwoVersions "+e.Key(), ix.TwoVersions(*e, ev), old.TwoVersions(*e, ev))
		}
		// An end that is not in the graph has no digest, whatever artifact 0
		// has.
		if len(g.Artifacts) > 0 {
			for alg, hex := range g.Artifacts[0].Digests {
				ev := Evidence{Type: Integrity, FromDigest: alg + ":" + hex}
				u := Edge{From: "nowhere", To: e.To}
				same("ValidEvidence from nowhere", ix.ValidEvidence(u, ev), old.ValidEvidence(u, ev))
				if ix.ValidEvidence(u, ev) {
					t.Fatal("integrity evidence holds for an artifact that is not in the graph")
				}
			}
		}
	}
}

// TestIndexAsBefore: the index by artifact number answers as the index by
// artifact ID did (index_old_test.go).
func TestIndexAsBefore(t *testing.T) {
	r := rand.New(rand.NewPCG(209, 1))
	seen := map[string]int{}
	for range 8000 {
		g := randomIndexGraph(r)
		for _, p := range indexTargets {
			if r.IntN(len(indexTargets)) == 0 {
				g.Policies = append(g.Policies, Policy{ID: fmt.Sprint("p", len(g.Policies)), Source: p, Trigger: TriggerUse})
			}
		}
		compareIndexes(t, g, indexTargets)
		// Count what the graphs hold, so that a case cannot disappear
		// unnoticed.
		ix, issues := Build(g)
		for _, is := range issues {
			for _, m := range []string{"duplicate id", "empty id", "unknown artifact", "cycle through", "from_digest does not match", "is also a version", "is itself the ID of a version"} {
				if strings.Contains(is.Message, m) {
					seen[m]++
				}
			}
		}
		if !HasErrors(issues) {
			seen["no error"]++
		}
		if len(ix.digests.more) > 0 {
			seen["a digest twice"]++
		}
		if len(ix.digestIDs.more) > 0 {
			seen["a digest ID twice"]++
		}
		if len(ix.joined) > 0 {
			seen["joined table"]++
		}
		if len(ix.leftIn) > 0 {
			seen["left out edge"]++
		}
	}
	for _, k := range []string{"duplicate id", "empty id", "unknown artifact", "cycle through", "from_digest does not match", "is also a version", "is itself the ID of a version", "no error", "a digest twice", "a digest ID twice", "joined table", "left out edge"} {
		if seen[k] < 100 {
			t.Errorf("only %d random graphs with: %s", seen[k], k)
		}
	}
}

// TestIndexAsBeforeOnFiles: the same on the example and test graphs.
func TestIndexAsBeforeOnFiles(t *testing.T) {
	n := 0
	for _, f := range graphFiles(t) {
		g, err := Load(f)
		if err != nil {
			continue
		}
		n++
		targets := slices.Clone(indexTargets)
		for _, a := range g.Artifacts {
			targets = append(targets, a.ID, a.Name, a.URI)
			for alg, hex := range a.Digests {
				targets = append(targets, alg+":"+hex, DigestID(alg+":"+hex))
			}
			for _, m := range a.Series {
				targets = append(targets, m.Series, m.Ref())
			}
			for _, x := range a.Names {
				targets = append(targets, x.Name)
			}
		}
		slices.Sort(targets)
		compareIndexes(t, g, slices.Compact(targets))
	}
	if n < 8 {
		t.Errorf("read only %d graphs", n)
	}
}

func graphFiles(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, p := range []string{"../../examples/*/graph.json", "../*/testdata/*.json", "testdata/*.json"} {
		fs, err := filepath.Glob(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fs...)
	}
	return out
}

// TestEdgeIndicesAppend: the edges of all artifacts share one array, so an
// append to the edges of one must not write into those of the next.
func TestEdgeIndicesAppend(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}},
		Edges: []Edge{{From: "a", To: "b", Relation: "r"}, {From: "a", To: "c", Relation: "r"}, {From: "b", To: "c", Relation: "r"}, {From: "c", To: "d", Relation: "r"}}}
	ix, _ := Build(g)
	for _, id := range []string{"a", "b", "c", "d"} {
		_ = append(ix.OutEdgeIndices(id), 99)
		_ = append(ix.InEdgeIndices(id), 99)
	}
	old, _ := oldBuild(g)
	for _, id := range []string{"a", "b", "c", "d"} {
		if got, want := ix.OutEdgeIndices(id), old.OutEdgeIndices(id); !reflect.DeepEqual(got, want) {
			t.Errorf("edges out of %s: %v, want %v", id, got, want)
		}
		if got, want := ix.InEdgeIndices(id), old.InEdgeIndices(id); !reflect.DeepEqual(got, want) {
			t.Errorf("edges into %s: %v, want %v", id, got, want)
		}
	}
}

// decodeCopying is what Parse used before decodeGraph.
func decodeCopying(b []byte, g *Graph) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(g)
}

// sameDecodeError reports whether the message of decodeGraph is that of a
// json.Decoder. They may differ in the text they quote: a json.Decoder cuts
// it where its buffer happens to end, so that it quotes one mistake in
// different ways, depending on the position in the file.
func sameDecodeError(got, old string) bool {
	if got == old {
		return true
	}
	if strings.Contains(got, "escape") && strings.Contains(old, "escape") {
		return true
	}
	// A character of several bytes, of which the old message has the first.
	const invalid = "invalid character '"
	_, gotAfter, ok := strings.Cut(strings.TrimPrefix(got, invalid), "' ")
	first, oldAfter, oldOK := strings.Cut(strings.TrimPrefix(old, invalid), "' ")
	return strings.HasPrefix(got, invalid) && strings.HasPrefix(old, invalid) && ok && oldOK &&
		strings.HasPrefix(first, `\x`) && gotAfter == oldAfter
}

// compareDecoders reports whether both decoders accept b, and fails when they
// do not agree.
func compareDecoders(t *testing.T, b []byte) bool {
	t.Helper()
	var got, want Graph
	in := bytes.Clone(b)
	err, werr := decodeGraph(in, &got), decodeCopying(b, &want)
	if !bytes.Equal(in, b) {
		t.Fatalf("the decoder changed its input %q", b)
	}
	for i := range in {
		in[i] = '#' // the graph must not refer to the input
	}
	if (err == nil) != (werr == nil) || err == nil && !reflect.DeepEqual(got, want) {
		t.Fatalf("%.300q: got %v, a json.Decoder gives %v, or the graphs differ", b, err, werr)
	}
	if err != nil && !sameDecodeError(err.Error(), werr.Error()) {
		t.Fatalf("%.300q: error %q, a json.Decoder gives %q", b, err, werr)
	}
	return err == nil
}

var decoderDocs = []string{"", " ", "{}", "{} x", "{}{}", "null", "[]", `{"versioN":"a"}`, `{"version":"a","version":"b"}`,
	"{\"artifacts\":[{\"id\":\"\xff\"}]}", `{"artifacts":1}`, `{"zzz":1}`, `{"edges":[{"evidence":[{"score":1e999}]}]}`, `{"version":"a"`,
	"\xef\xbb\xbf{}", `{"version":"origin-trace/v1","artifacts":[{"id":"\u00e9\ud83d\ude00\ud800","digests":{"sha256":"x","sha256":"y"}}],"edges":null}`}

// TestDecodeAsJSONDecoder: decodeGraph gives the graph, or the error, that a
// json.Decoder gives.
func TestDecodeAsJSONDecoder(t *testing.T) {
	r := rand.New(rand.NewPCG(209, 2))
	for _, d := range decoderDocs {
		for i := range len(d) + 1 {
			compareDecoders(t, []byte(d[:i]))
		}
	}
	// Broken escapes around the places where the buffer of a json.Decoder
	// used to end.
	for _, at := range []int{64, 128, 256, 512} {
		for off := -12; off <= 12; off++ {
			for _, esc := range []string{`\ume00`, `\u12`, `\x`, `\u123`, `\`} {
				for _, rest := range []string{"", `"}`, `"}` + strings.Repeat(" ", 600)} {
					doc := `{"version":"` + strings.Repeat("v", at+off-12) + esc + rest
					if compareDecoders(t, []byte(doc)) {
						t.Fatalf("accepted %q", doc)
					}
				}
			}
		}
	}
	// The same for a character of several bytes in the wrong place.
	cut := 0
	for n := range 300 {
		doc := []byte(`{"version":"` + strings.Repeat("v", n) + `" ` + "\u05dd")
		if compareDecoders(t, doc) {
			t.Fatalf("accepted %q", doc)
		}
		if err := decodeGraph(doc, new(Graph)); decodesInPlace && !strings.Contains(err.Error(), "'\u05dd'") {
			t.Fatalf("%q: error %q does not quote the character", doc, err)
		}
		if strings.Contains(decodeCopying(doc, new(Graph)).Error(), `\x`) {
			cut++
		}
	}
	if decodesInPlace && cut == 0 {
		t.Error("a json.Decoder no longer cuts the character it quotes: sameDecodeError can be stricter")
	}
	accepted := 0
	for _, f := range graphFiles(t) {
		b := readFile(t, f)
		if compareDecoders(t, b) {
			accepted++
		}
		if len(b) > 60000 {
			continue
		}
		step := max(1, len(b)/400)
		for i := r.IntN(step); i < len(b); i += step {
			compareDecoders(t, b[:i])
		}
		for range 400 {
			if compareDecoders(t, damage(r, b)) {
				accepted++
			}
		}
	}
	if accepted < 300 {
		t.Errorf("only %d documents were accepted", accepted)
	}
}

// TestDecodesInPlace: the decoder that copies the document is built only when
// GOEXPERIMENT=nojsonv2 asks for it. A Go release that drops the build tag of
// encoding/json/v2 would pick it silently; then decode.go needs no tag.
func TestDecodesInPlace(t *testing.T) {
	if asked := strings.Contains(runtime.Version(), "nojsonv2"); decodesInPlace == asked {
		t.Errorf("decodesInPlace is %v with %s", decodesInPlace, runtime.Version())
	}
}

// damage changes b in one or two places.
func damage(r *rand.Rand, b []byte) []byte {
	c := bytes.Clone(b)
	for range 1 + r.IntN(2) {
		if len(c) == 0 {
			break
		}
		i := r.IntN(len(c))
		switch r.IntN(4) {
		case 0:
			c[i] = byte(r.IntN(256))
		case 1:
			c = c[:i+1]
		case 2:
			c = append(c[:i:i], c[min(len(c), i+1+r.IntN(20)):]...)
		case 3:
			c[i] = "{}[],:\"0ntf\\"[r.IntN(12)]
		}
	}
	return c
}

// FuzzDecodeAsJSONDecoder:
//
//	go test ./pkg/lineage -run '^$' -fuzz FuzzDecodeAsJSONDecoder -fuzztime 3m
func FuzzDecodeAsJSONDecoder(f *testing.F) {
	for _, d := range decoderDocs {
		f.Add([]byte(d))
	}
	for _, p := range graphFiles(f) {
		if b := readFile(f, p); len(b) < 20000 {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) { compareDecoders(t, b) })
}

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
