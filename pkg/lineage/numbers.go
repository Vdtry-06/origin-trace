package lineage

// adjacency holds the edges at one end of each artifact, grouped by artifact:
// those of artifact i stop before edges[end[i]], and start where those of
// artifact i-1 stop. They are positions in Graph.Edges, in graph order.
type adjacency struct {
	end   []int32
	edges []int
}

// groupEdges groups the edges by the artifact at one end, out of n; at is -1
// for an edge that is not in the index.
func groupEdges(n int, at []int32) adjacency {
	next := make([]int32, n) // where the next edge of each artifact goes
	for _, i := range at {
		if i >= 0 {
			next[i]++
		}
	}
	var total int32
	for i, count := range next {
		next[i] = total
		total += count
	}
	edges := make([]int, total)
	for k, i := range at {
		if i >= 0 {
			edges[next[i]] = k
			next[i]++
		}
	}
	return adjacency{next, edges} // each group is full: next is its end
}

// of returns the edges of artifact i, nil when it has none. An append to the
// result never writes into the edges of the next artifact.
func (a *adjacency) of(i int32) []int {
	var from int32
	if i > 0 {
		from = a.end[i-1]
	}
	to := a.end[i]
	if from == to {
		return nil
	}
	return a.edges[from:to:to]
}

// numbers maps a key to the artifacts that have it, in graph order. Nearly
// every key has one, so only the others take a slice.
type numbers struct {
	first map[string]int32
	more  map[string][]int32 // the artifacts after the first
}

func (m *numbers) add(key string, i int32) {
	if _, ok := m.first[key]; !ok {
		m.first[key] = i
		return
	}
	if m.more == nil {
		m.more = map[string][]int32{}
	}
	m.more[key] = append(m.more[key], i)
}

func (m *numbers) has(key string) bool { _, ok := m.first[key]; return ok }

// ids returns the IDs of the artifacts of g that have key.
func (m *numbers) ids(g *Graph, key string) []string {
	i, ok := m.first[key]
	if !ok {
		return nil
	}
	out := []string{g.Artifacts[i].ID}
	for _, j := range m.more[key] {
		out = append(out, g.Artifacts[j].ID)
	}
	return out
}
