package intoto

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Relation names every edge the import creates.
const Relation = "built_from"

// idHexLen is how many hex characters of the digest a generated artifact ID keeps.
const idHexLen = 12

// ToGraph merges stmts into a copy of existing (nil starts an empty graph) and
// returns it with the issues found. existing is not modified. If any issue is
// an error the returned graph must not be used.
//
// Mapping:
//   - every subject becomes an artifact, matched to an existing artifact by
//     digest only (sha256 preferred), never by name;
//   - every resolvedDependencies entry becomes an artifact and an edge
//     dependency -> subject with relation "built_from";
//   - the edge gets execution evidence (ref = Source, signer = Signer,
//     builder = runDetails.builder.id) and integrity evidence binding both
//     digests; both carry the statement's Verification and, when present,
//     claimed_at = runDetails.metadata.finishedOn (self-reported, unverified).
//
// New artifacts get the ID "<alg>:<first 12 hex chars>". Merging is
// idempotent: the same statements merged twice give the same graph. Evidence
// from the same attestation (same type, ref and digests) is updated in place,
// so importing again with a trust root replaces an earlier verification result.
func ToGraph(stmts []Statement, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}
	}
	m := &merger{g: g, byID: map[string]int{}, byDigest: map[string]int{}}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		if a.Digest != "" {
			m.byDigest[a.Digest] = i
		}
	}
	for _, st := range stmts {
		m.add(st)
	}
	return g, m.issues
}

type merger struct {
	g        *lineage.Graph
	byID     map[string]int
	byDigest map[string]int
	issues   []lineage.Issue
}

func (m *merger) issue(sev string, st Statement, f string, a ...any) {
	where := st.Source
	if where == "" {
		where = "attestation"
	}
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...)})
}

func (m *merger) add(st Statement) {
	prov, err := ParseProvenance(st)
	if errors.Is(err, ErrNotProvenance) {
		m.issue("warning", st, "skipped: %v", err)
		return
	}
	if err != nil {
		m.issue("error", st, "%v", err)
		return
	}

	subjects := make([]int, 0, len(st.Subject))
	for i, s := range st.Subject {
		idx, err := m.resolve(s)
		if err != nil {
			m.issue("error", st, "subject[%d] %q: %v", i, s.Name, err)
			return
		}
		subjects = append(subjects, idx)
	}
	if len(prov.ResolvedDependencies) == 0 {
		m.issue("warning", st, "provenance lists no resolvedDependencies; no edges added")
	}
	claimedAt := prov.FinishedOn
	if claimedAt != "" {
		if _, err := time.Parse(time.RFC3339, claimedAt); err != nil {
			m.issue("warning", st, "runDetails.metadata.finishedOn %q is not RFC 3339; claimed_at not recorded", claimedAt)
			claimedAt = ""
		}
	}
	for i, d := range prov.ResolvedDependencies {
		from, err := m.resolve(d)
		if err != nil {
			m.issue("warning", st, "resolvedDependencies[%d] %s skipped: %v", i, label(d), err)
			continue
		}
		for _, to := range subjects {
			if from == to {
				m.issue("warning", st, "resolvedDependencies[%d] is also a subject; ignored", i)
				continue
			}
			m.attach(from, to, st, prov.BuilderID, claimedAt)
		}
	}
}

var errNoDigest = errors.New("no digest with an accepted algorithm")

// resolve returns the index of the artifact d refers to, creating it if needed.
func (m *merger) resolve(d ResourceDescriptor) (int, error) {
	digests, err := lineage.AcceptedDigests(d.Digest)
	if err != nil {
		return 0, err
	}
	for _, dg := range digests {
		if i, ok := m.byDigest[dg]; ok {
			return i, nil
		}
	}
	if len(digests) == 0 {
		return 0, errNoDigest
	}
	first := digests[0]
	alg, hex, _ := strings.Cut(first, ":")
	id := alg + ":" + hex[:min(idHexLen, len(hex))]
	if _, taken := m.byID[id]; taken {
		return 0, fmt.Errorf("generated id %q is already used by an artifact with a different digest", id)
	}
	name := d.Name
	if name == "" {
		name = d.URI
	}
	m.g.Artifacts = append(m.g.Artifacts, lineage.Artifact{ID: id, Kind: "artifact", Name: name, Digest: first})
	i := len(m.g.Artifacts) - 1
	m.byID[id] = i
	m.byDigest[first] = i
	return i, nil
}

// attach adds execution and integrity evidence to the built_from edge
// from -> to, creating the edge if needed. Evidence from the same attestation
// is updated in place rather than repeated.
func (m *merger) attach(from, to int, st Statement, builder, claimedAt string) {
	f, t := m.g.Artifacts[from], m.g.Artifacts[to]
	evs := []lineage.Evidence{
		{Type: lineage.Execution, Ref: st.Source, Signer: st.Signer, Builder: builder,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest},
		{Type: lineage.Integrity, Ref: st.Source, Signer: st.Signer, FromDigest: f.Digest, ToDigest: t.Digest,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest},
	}
	idx := -1
	for i, e := range m.g.Edges {
		if e.From == f.ID && e.To == t.ID && e.Relation == Relation {
			idx = i
			break
		}
	}
	if idx == -1 {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: f.ID, To: t.ID, Relation: Relation})
		idx = len(m.g.Edges) - 1
	}
	e := &m.g.Edges[idx]
	for _, ev := range evs {
		i := sameRecord(e.Evidence, ev)
		switch {
		case i < 0:
			e.Evidence = append(e.Evidence, ev)
		case e.Evidence[i].Verification == lineage.SignatureValid && ev.Verification != lineage.SignatureValid:
			// A record that no longer verifies (altered, unknown key, or simply
			// imported without -trust) never replaces a verified one.
			m.issue("warning", st, "kept the valid %s evidence on %s: this import is %s and does not replace it",
				ev.Type, e.Key(), ev.Verification)
		default:
			e.Evidence[i] = ev
		}
	}
}

// sameRecord returns the index of the evidence that comes from the same
// attestation as ev (same type, ref and digests), or -1.
func sameRecord(evs []lineage.Evidence, ev lineage.Evidence) int {
	for i, x := range evs {
		if x.Type == ev.Type && x.Ref == ev.Ref && x.FromDigest == ev.FromDigest && x.ToDigest == ev.ToDigest {
			return i
		}
	}
	return -1
}

func label(d ResourceDescriptor) string {
	switch {
	case d.Name != "":
		return fmt.Sprintf("%q", d.Name)
	case d.URI != "":
		return fmt.Sprintf("%q", d.URI)
	}
	return "(unnamed)"
}
