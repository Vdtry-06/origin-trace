package lineage

import "reflect"

// AddEvidence adds ev to e. The evidence on an edge is a set: ev is left out
// only when e holds evidence equal to it in every field, so importing a
// record again changes nothing, and everything else is kept next to what is
// there. No record replaces another, whatever its verification says, so
// what an edge holds does not depend on the order it was added in.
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
		if reflect.DeepEqual(x, ev) {
			return false
		}
	}
	e.Evidence = append(e.Evidence, ev)
	return true
}
