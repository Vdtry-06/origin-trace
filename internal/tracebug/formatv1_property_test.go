package tracebug

import (
	"bytes"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/knownbug"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
)

// The acceptance criterion of graph format v1 (design B): IDs that do not
// depend on the import order. The two properties below run on a wider
// generator than the v0 properties: builds also name files without a
// digest, OpenLineage runs also put a digest facet on a warehouse table
// without a version, and datasets also have versions, with or without a
// digest facet.
//
// Until format v1 is done, the seeds that still fail are listed in
// testdata/ratchet-<property>.txt. A property fails when a seed fails that
// the list does not have (a regression), and when a listed seed passes (the
// list is stale: run with -update-ratchet and commit the list). The list
// shrinks to nothing as format v1 lands; then the list and this mechanism
// go.

var updateRatchet = flag.Bool("update-ratchet", false, "rewrite testdata/ratchet-*.txt with the seeds that fail now")

// TestPropertyImportOrderFreeV1: for every permutation of the steps of a
// sequence, either every permutation imports or none does, and when they
// import, the written graphs are the same bytes.
func TestPropertyImportOrderFreeV1(t *testing.T) {
	const cases = 300
	failing := map[uint64]string{}
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 2))
		steps := genStepsV1(t, r)
		want, wantErr := written(steps)
		permute(len(steps), func(order []int) bool {
			p := make([]step, len(steps))
			for i, k := range order {
				p[i] = steps[k]
			}
			got, gotErr := written(p)
			switch {
			case (wantErr == "") != (gotErr == ""):
				failing[seed] = fmt.Sprintf("one order imports, another does not: %q / %q\n%s\nvs\n%s", wantErr, gotErr, describe(steps), describe(p))
			case wantErr == "" && !bytes.Equal(want, got):
				failing[seed] = fmt.Sprintf("graphs differ by import order\n%s\n%s\nvs\n%s\n%s", describe(steps), want, describe(p), got)
			default:
				return true
			}
			return false
		})
	}
	ratchet(t, "order", cases, failing)
}

// TestPropertyByNameNeverLosesLineageV1 is TestPropertyByNameNeverLosesLineage
// on the wider generator.
func TestPropertyByNameNeverLosesLineageV1(t *testing.T) {
	const cases = 2000
	failing := map[uint64]string{}
	checked := 0
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 3))
		steps := genStepsV1(t, r)
		full, fullErr := importSteps(steps, false)
		stripped, strippedErr := importSteps(steps, true)
		if strippedErr != "" {
			continue
		}
		checked++
		if fullErr != "" {
			failing[seed] = fmt.Sprintf("the stripped sequence imports, the sequence does not: %s\n%s", fullErr, describe(steps))
			continue
		}
		if miss := lostReach(stripped, full); miss != "" {
			failing[seed] = miss + "\n" + describe(steps)
		}
	}
	if checked < cases/2 {
		t.Errorf("only %d of %d stripped sequences imported", checked, cases)
	}
	ratchet(t, "byname", cases, failing)
}

// permute calls f with every permutation of 0..n-1 (Heap's algorithm),
// until f returns false.
func permute(n int, f func([]int) bool) {
	a := make([]int, n)
	for i := range a {
		a[i] = i
	}
	c := make([]int, n)
	if !f(a) {
		return
	}
	for i := 0; i < n; {
		if c[i] < i {
			if i%2 == 0 {
				a[0], a[i] = a[i], a[0]
			} else {
				a[c[i]], a[i] = a[i], a[c[i]]
			}
			if !f(a) {
				return
			}
			c[i]++
			i = 0
		} else {
			c[i] = 0
			i++
		}
	}
}

// ratchet compares the failing seeds of a property with
// testdata/ratchet-<name>.txt (see the top of this file).
func ratchet(t *testing.T, name string, cases int, failing map[uint64]string) {
	t.Helper()
	file := filepath.Join("testdata", "ratchet-"+name+".txt")
	var seeds []uint64
	for s := range failing {
		seeds = append(seeds, s)
	}
	slices.Sort(seeds)
	if *updateRatchet {
		var b strings.Builder
		fmt.Fprintf(&b, "# Seeds of the %s property that fail before format v1 is done (see formatv1_property_test.go).\n", name)
		for _, s := range seeds {
			fmt.Fprintln(&b, s)
		}
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	listed := map[uint64]bool{}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := strconv.ParseUint(line, 10, 64)
		if err != nil {
			t.Fatalf("%s: %q is not a seed", file, line)
		}
		listed[s] = true
	}
	for _, s := range seeds {
		if !listed[s] {
			t.Errorf("seed %d fails and is not in %s: %s", s, file, failing[s])
		}
	}
	var fixed []string
	for s := range listed {
		if _, ok := failing[s]; !ok {
			fixed = append(fixed, strconv.FormatUint(s, 10))
		}
	}
	if len(fixed) > 0 {
		slices.Sort(fixed)
		t.Errorf("seeds %s of %s pass now: run go test -run %s -update-ratchet and commit the list", strings.Join(fixed, " "), file, t.Name())
	}
	t.Logf("%s: %d of %d seeds fail (%d listed)", name, len(seeds), cases, len(listed))
}

// propVersions are the versions a generated dataset can have ("" for none).
var propVersions = []string{"", "", "1", "2"}

// genStepsV1 returns 2 to 5 steps, as genSteps does, with what genSteps
// leaves out for format v0: files named without a digest by a build, a
// digest facet on a warehouse table without a version, and dataset
// versions with or without a digest facet.
func genStepsV1(t *testing.T, r *rand.Rand) []step {
	digest := func() (map[string]string, string) {
		c := "abcd"[r.IntN(4)]
		return map[string]string{"sha256": hex(string(c), 64)}, string(c)
	}
	var steps []step
	for i, n := 0, 2+r.IntN(4); i < n; i++ {
		src := fmt.Sprintf("s%d.jsonl", i)
		if r.IntN(2) == 0 {
			d, c := digest()
			uri, u := "", ""
			if r.IntN(2) == 0 {
				u = propURIs[r.IntN(len(propURIs))]
				uri = "s3://b/" + u
			}
			subject := rd("out-"+c, uri, d)
			sum := fmt.Sprintf("build %s@%s <-", c, u)
			var all, plain []intoto.ResourceDescriptor
			for k := 0; k < 1+r.IntN(2); k++ {
				u := propURIs[r.IntN(len(propURIs))]
				switch r.IntN(4) {
				case 0: // a file without a digest
					all = append(all, rd("in-"+u, "s3://b/"+u, nil))
					sum += " file:" + u
					continue
				case 1: // a warehouse table, by name
					tb := propTables[r.IntN(len(propTables))]
					all = append(all, rd(tb, propWarehouse+"/"+tb, nil))
					sum += " table:" + tb
					continue
				}
				d, c := digest()
				uri, uu := "", ""
				if r.IntN(2) == 0 {
					uri, uu = "s3://b/"+u, u
				}
				dep := rd("in-"+c, uri, d)
				all, plain = append(all, dep), append(plain, dep)
				sum += fmt.Sprintf(" %s@%s", c, uu)
			}
			b, p := stmt(t, src, subject, all...), stmt(t, src, subject, plain...)
			steps = append(steps, step{build: &b, plain: &p, summary: sum})
			continue
		}
		var sets [2]openlineage.Dataset
		sum := "run"
		for k := range sets {
			ns, name := "s3://b", propURIs[r.IntN(len(propURIs))]
			if r.IntN(3) == 0 {
				ns, name = propWarehouse, propTables[r.IntN(len(propTables))]
			}
			version := propVersions[r.IntN(len(propVersions))]
			var facet map[string]string
			c := ""
			if r.IntN(3) == 0 {
				facet, c = digest()
			}
			sets[k] = ds(ns, name, version, facet)
			v := ""
			if version != "" {
				v = "@" + version
			}
			sum += fmt.Sprintf(" %s%s#%s", name, v, c)
		}
		steps = append(steps, step{summary: sum,
			events: run(fmt.Sprintf("r%d", i), openlineage.Complete, []openlineage.Dataset{sets[0]}, []openlineage.Dataset{sets[1]})})
	}
	return steps
}

// TestKnownBug_80_VersionAliasDependsOnOrder (issue #80): version 1 of a
// table is read with digest a, version 2 is written without a digest, and
// version 2 is read with digest a. Imported in that order, the last import
// fails (version 2 is already an artifact without a digest); with the
// last two swapped, all three succeed and version 2 is an alias of
// version 1. Every order must give the same result.
func TestKnownBug_80_VersionAliasDependsOnOrder(t *testing.T) {
	knownbug.Check(t, "80")
	a := map[string]string{"sha256": hex("a", 64)}
	const ns = "iceberg://lake"
	t1 := step{summary: "read t@1#a", events: run("r0", openlineage.Complete,
		[]openlineage.Dataset{ds(ns, "t", "1", a)}, []openlineage.Dataset{ds("s3://models", "model_a", "", nil)})}
	write2 := step{summary: "write t@2", events: run("r1", openlineage.Complete,
		[]openlineage.Dataset{ds("s3://raw", "x.csv", "", nil)}, []openlineage.Dataset{ds(ns, "t", "2", nil)})}
	read2 := step{summary: "read t@2#a", events: run("r2", openlineage.Complete,
		[]openlineage.Dataset{ds(ns, "t", "2", a)}, []openlineage.Dataset{ds("s3://models", "model_b", "", nil)})}
	orderA, errA := written([]step{t1, write2, read2})
	orderB, errB := written([]step{t1, read2, write2})
	if errA != "" || errB != "" || !bytes.Equal(orderA, orderB) {
		t.Errorf("the two orders differ:\n%q\n%s\nvs\n%q\n%s", errA, orderA, errB, orderB)
	}
}
