package impact

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// TestKeyRevokedByVerification (#33): which evidence naming the revoked key
// counts, for each verification, with and without a trust root.
func TestKeyRevokedByVerification(t *testing.T) {
	score := 0.5
	ev := func(v lineage.Verification) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: v, ClaimedAt: "2026-10-01T00:00:00Z"}
	}
	edge := func(to string, evs ...lineage.Evidence) lineage.Edge {
		return lineage.Edge{From: "S", To: to, Relation: "r", Evidence: evs}
	}
	g := &lineage.Graph{
		Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "Valid"}, {ID: "Revoked"}, {ID: "Unverified"}, {ID: "Empty"},
			{ID: "Invalid"}, {ID: "Unknown"}, {ID: "Unsigned"}, {ID: "Mixed"}, {ID: "Other"}},
		Edges: []lineage.Edge{
			edge("Valid", ev(lineage.SignatureValid)),
			edge("Revoked", ev(lineage.RevokedKey)),
			edge("Unverified", ev(lineage.Unverified)),
			edge("Empty", ev("")), // no recorded result: unverified
			edge("Invalid", ev(lineage.InvalidSignature)),
			edge("Unknown", ev(lineage.UnknownKey)),
			edge("Unsigned", ev(lineage.Unsigned)),
			// A failed claim next to a valid signature by ci and an unverified claim.
			edge("Mixed", ev(lineage.InvalidSignature),
				lineage.Evidence{Type: lineage.Declared, Signer: "ci", Verification: lineage.SignatureValid},
				lineage.Evidence{Type: lineage.Influence, Score: &score, Method: "m", Signer: "ci", Verification: lineage.Unverified}),
			// Another key's valid evidence is not touched.
			edge("Other", lineage.Evidence{Type: lineage.Execution, Signer: "j", Verification: lineage.SignatureValid}),
		},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	event := lineage.Event{Type: lineage.KeyRevoked, Target: "ci"}
	for _, root := range []string{"none", "trusted", "revoked"} {
		t.Run(root, func(t *testing.T) {
			var tr *trust.Root
			switch root {
			case "trusted":
				tr = trustRoot(t, "trusted", "")
			case "revoked": // valid evidence then counts as revoked_key
				tr = trustRoot(t, "revoked", "2026-11-01T00:00:00Z")
			}
			r := analyze(t, ix, event, tr)
			res := r.Results[0]
			check(t, statuses(res), map[string]Status{"Valid": NeedsReview, "Revoked": NeedsReview, "Unverified": NeedsReview,
				"Empty": NeedsReview, "Mixed": NeedsReview})
			for id, want := range map[string]string{
				"Valid":      "evidence [execution] signed by revoked key ci",
				"Revoked":    "evidence [execution] signed by revoked key ci",
				"Unverified": "evidence [execution] claims revoked key ci, signature not checked (unverified)",
				"Empty":      "evidence [execution] claims revoked key ci, signature not checked (unverified)",
				"Mixed":      "evidence [declared] signed by revoked key ci; evidence [influence] claims revoked key ci, signature not checked (unverified)",
			} {
				got := reason(res, id)
				if !strings.HasPrefix(got, want) {
					t.Errorf("%s: %q, want it to start with %q", id, got, want)
				}
				hint := strings.HasSuffix(got, "; re-run with -trust <trust.json> -reverify to check these signatures")
				if hint != strings.Contains(want, "not checked") {
					t.Errorf("%s: hint %v in %q", id, hint, got)
				}
			}
			if got := reason(res, "Mixed"); !strings.Contains(got, "remaining [] — re-verify") {
				t.Errorf("Mixed: the failed claim is not remaining support either: %q", got)
			}
			want := "4 evidence on 4 edges name ci as signer but failed signature verification (invalid_signature 2, unknown_key 1, unsigned 1); not counted"
			if !slices.Contains(r.Notes, want) {
				t.Errorf("notes %q, want %q", r.Notes, want)
			}
		})
	}
}
