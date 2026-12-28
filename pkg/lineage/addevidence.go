package lineage

import (
	"reflect"
	"slices"
)

// AddEvidence adds ev to e. The evidence on an edge is a set: ev is left out
// only when e holds evidence equal to it in every field, so importing a
// record again changes nothing, and everything else is kept next to what is
// there. No record replaces another, whatever its verification says, so
// what an edge holds does not depend on the order it was added in.
//
// A Recheck is not part of what is compared: a copy without one changes
// nothing in the evidence that has it, and two that differ are joined
// (joinRechecks).
//
// An OpenLineage record is not signed and is what the events of one run say
// together, so an edge has one for each run: the later one, with the
// datasets both name the ends as.
//
// It reports whether e changed. e.Evidence may be written to in place.
func AddEvidence(e *Edge, ev Evidence) bool {
	ol := OpenLineageRecord(ev)
	for i, x := range e.Evidence {
		if x.Type != ev.Type || x.Ref != ev.Ref || x.FromDigest != ev.FromDigest || x.ToDigest != ev.ToDigest {
			continue
		}
		if ol && OpenLineageRecord(x) {
			ev.FromDatasets = UnionDatasets(x.FromDatasets, ev.FromDatasets)
			ev.ToDatasets = UnionDatasets(x.ToDatasets, ev.ToDatasets)
			e.Evidence[i] = ev
			return !reflect.DeepEqual(x, ev)
		}
		// Most copies differ here, and DeepEqual costs about a microsecond:
		// a file can hold thousands of records for one edge.
		if x.SourceDigest != ev.SourceDigest || x.Source != ev.Source || x.Verification != ev.Verification || x.Signer != ev.Signer ||
			x.Score != nil && ev.Score != nil && *x.Score != *ev.Score {
			continue
		}
		a, b := x, ev
		a.Recheck, b.Recheck = nil, nil
		if reflect.DeepEqual(a, b) {
			j := joinRechecks(x.Recheck, ev.Recheck)
			e.Evidence[i].Recheck = j
			return !reflect.DeepEqual(x.Recheck, j)
		}
	}
	e.Evidence = append(e.Evidence, ev)
	return true
}

// joinRechecks joins the last checks of two copies of one record: every
// signer either found and, when the two say anything different, unverified
// until the next check. Choosing one of them could clear an edge that the
// other keeps. It changes neither a nor b.
func joinRechecks(a, b *Recheck) *Recheck {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := *a
	x, y := *a, *b
	x.Signers, y.Signers = nil, nil
	if !reflect.DeepEqual(x, y) {
		out = Recheck{Verification: Unverified}
	}
	out.Signers = SortedSigners(a.Signers, b.Signers)
	return &out
}

// SortedSigners returns the names in any of lists, sorted, each once and
// none empty; nil when there is none.
func SortedSigners(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if s != "" {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
