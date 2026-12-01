package bench

import (
	"fmt"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Evidence quality: how the observed graph is derived from the true world.
type Evidence struct {
	PMeasured     float64 // real edges with an influence measurement (method "ablation")
	NoiseSD       float64 // observed score = clamp(true + N(0, NoiseSD), 0, 1)
	PDeclaredOnly float64 // real edges with only declared evidence (no execution, no measurement)
	PFalseEdge    float64 // false edges added, as a fraction of real edges; never in the truth
	PBadSig       float64 // measurements altered after signing: invalid_signature, random score (no valid copy)
	PMissingEdge  float64 // real edges missing from the observed graph
	// LyingSigner: false edges also carry a fake measurement with a VALID
	// signature (a trusted signer who lies). Outside the threat model: the
	// tool cannot detect it.
	LyingSigner bool
	// ReportStdErr: valid measurements carry stderr = NoiseSD (the lab knows
	// the noise of its own method).
	ReportStdErr bool
}

// Method is the influence method of observed measurements.
const Method = "ablation"

// Observe derives the observed lineage graph from w. Every real edge consumes
// the same random numbers whatever the parameters, so configurations that
// differ in one parameter share everything else (common random numbers).
// Policies are added by the caller.
func Observe(w World, q Evidence, g, gFalse *rng) *lineage.Graph {
	og := &lineage.Graph{Version: lineage.Version}
	for _, n := range w.Nodes {
		og.Artifacts = append(og.Artifacts, lineage.Artifact{ID: n.ID, Kind: n.Kind})
	}
	exists := map[[2]int]bool{}
	for _, e := range w.Edges {
		exists[[2]int{e.From, e.To}] = true
		uMissing, uDeclared, uMeasured, uBad := g.uniform(), g.uniform(), g.uniform(), g.uniform()
		noise, tampered := g.normal(), g.uniform()
		if uMissing < q.PMissingEdge {
			continue
		}
		oe := lineage.Edge{From: w.Nodes[e.From].ID, To: w.Nodes[e.To].ID, Relation: e.Relation}
		if uDeclared < q.PDeclaredOnly {
			oe.Evidence = []lineage.Evidence{{Type: lineage.Declared}}
		} else {
			oe.Evidence = []lineage.Evidence{{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid}}
			if uMeasured < q.PMeasured {
				if uBad < q.PBadSig {
					// The measurement was altered after signing: its score is
					// arbitrary and its signature no longer verifies.
					oe.Evidence = append(oe.Evidence, measurement(round4(tampered), "lab", lineage.InvalidSignature))
				} else {
					n := float64(q.NoiseSD * noise)
					s := round4(clamp01(e.Score + n))
					m := measurement(s, "lab", lineage.SignatureValid)
					if q.ReportStdErr {
						m = withStdErr(m, q.NoiseSD)
					}
					oe.Evidence = append(oe.Evidence, m)
				}
			}
		}
		og.Edges = append(og.Edges, oe)
	}

	// False edges go from an earlier to a later node (keeps the graph acyclic)
	// between pairs with no real edge.
	want := int(float64(q.PFalseEdge*float64(len(w.Edges))) + 0.5)
	for added, tries := 0, 0; added < want && tries < 100*want+100; tries++ {
		a, b := gFalse.intn(len(w.Nodes)), gFalse.intn(len(w.Nodes))
		fake := round4(gFalse.uniform())
		if a > b {
			a, b = b, a
		}
		if a == b || exists[[2]int{a, b}] || w.Nodes[b].Kind == "dataset" && w.Nodes[a].Kind != "dataset" {
			continue
		}
		exists[[2]int{a, b}] = true
		oe := lineage.Edge{From: w.Nodes[a].ID, To: w.Nodes[b].ID, Relation: "claimed_from",
			Evidence: []lineage.Evidence{{Type: lineage.Declared}}}
		if q.LyingSigner {
			oe.Evidence = append(oe.Evidence, measurement(fake, "lab", lineage.SignatureValid))
		}
		og.Edges = append(og.Edges, oe)
		added++
	}
	return og
}

func measurement(score float64, signer string, v lineage.Verification) lineage.Evidence {
	s := score
	return lineage.Evidence{Type: lineage.Influence, Score: &s, Method: Method, Signer: signer, Verification: v,
		Ref: fmt.Sprintf("ablation/%s", v)}
}

func withStdErr(ev lineage.Evidence, se float64) lineage.Evidence {
	ev.StdErr = &se
	return ev
}
