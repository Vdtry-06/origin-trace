package lineage

// adjacency holds the edges at one end of each artifact: edges[at[i]:at[i+1]]
// are those of artifact i, as positions in Graph.Edges, in graph order.
type adjacency struct {
	at    []int32
	edges []int
}

// groupEdges groups the edges by the artifact at one end, out of n; end is -1
// for an edge that is not in the index.
func groupEdges(n int, end []int32) adjacency {
	at := make([]int32, n+1)
	for _, i := range end {
		if i >= 0 {
			at[i+1]++
		}
	}
	for i := range n {
		at[i+1] += at[i]
	}
	edges := make([]int, at[n])
	// Filling moves at[i] from the start of group i to its end, which is the
	// start of group i+1; the copy below moves them back by one.
	for k, i := range end {
		if i >= 0 {
			edges[at[i]] = k
			at[i]++
		}
	}
	copy(at[1:], at[:n])
	at[0] = 0
	return adjacency{at, edges}
}

// of returns the edges of artifact i, nil when it has none. An append to the
// result never writes into the edges of the next artifact.
func (a *adjacency) of(i int32) []int {
	from, to := a.at[i], a.at[i+1]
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
