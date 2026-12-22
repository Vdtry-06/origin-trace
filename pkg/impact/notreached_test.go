package impact

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

// TestPropertyRecordedPathIsListed: every artifact with a recorded path (a
// chain of edges) from the event's target gets a state in evidence mode,
// so an artifact that is not listed has no such path: "not reached" is
// exact with respect to the records (docs/properties.md, property 1).
// TestPropertyAncestryCoversEvidence checks the other inclusion.
func TestPropertyRecordedPathIsListed(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		st := propStatuses(t, c.g, c.event, ModeEvidence)
		seen := map[string]bool{c.event.Target: true}
		queue := []string{c.event.Target}
		for len(queue) > 0 {
			x := queue[0]
			queue = queue[1:]
			for _, e := range c.g.Edges {
				if e.From == x && !seen[e.To] {
					seen[e.To] = true
					queue = append(queue, e.To)
				}
			}
		}
		for id := range seen {
			if _, ok := st[id]; !ok && id != c.event.Target {
				return fmt.Sprintf("%s has a recorded path from %s but is not listed", id, c.event.Target)
			}
		}
		return ""
	})
}
