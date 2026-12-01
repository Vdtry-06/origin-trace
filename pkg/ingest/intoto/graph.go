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

// DefaultKind is the kind given to imported artifacts unless Options say otherwise.
const DefaultKind = "artifact"

// Options control how statements become artifacts.
type Options struct {
	// SubjectKind and DependencyKind are the kinds of artifacts that appear as
	// a subject or as a resolvedDependencies entry. Empty means DefaultKind.
	// A kind other than DefaultKind also upgrades an existing artifact whose
	// kind is empty or DefaultKind; it never overwrites another kind (that is
	// reported as a warning and the existing kind is kept).
	SubjectKind, DependencyKind string
}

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
	return ToGraphWith(stmts, existing, Options{})
}

// ToGraphWith is ToGraph with Options.
func ToGraphWith(stmts []Statement, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}
	}
	m := &merger{g: g, byID: map[string]int{}, byDigest: map[string]int{},
		subjectKind: kindOr(opt.SubjectKind), dependencyKind: kindOr(opt.DependencyKind)}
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
	g                           *lineage.Graph
	byID                        map[string]int
	byDigest                    map[string]int
	issues                      []lineage.Issue
	subjectKind, dependencyKind string
}

func kindOr(k string) string {
	if k == "" {
		return DefaultKind
	}
	return k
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
		idx, err := m.resolve(s, m.subjectKind, st)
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
		from, err := m.resolve(d, m.dependencyKind, st)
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

// resolve returns the index of the artifact d refers to, creating it with
// the given kind if needed, or upgrading an existing artifact of the default kind.
func (m *merger) resolve(d ResourceDescriptor, kind string, st Statement) (int, error) {
	digests, err := lineage.AcceptedDigests(d.Digest)
	if err != nil {
		return 0, err
	}
	for _, dg := range digests {
		if i, ok := m.byDigest[dg]; ok {
			a := &m.g.Artifacts[i]
			switch {
			case kind == DefaultKind || a.Kind == kind:
			case a.Kind == "" || a.Kind == DefaultKind:
				a.Kind = kind
			default:
				m.issue("warning", st, "artifact %s is already of kind %q; kept, not changed to %q", a.ID, a.Kind, kind)
			}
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
	m.g.Artifacts = append(m.g.Artifacts, lineage.Artifact{ID: id, Kind: kind, Name: name, Digest: first})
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
