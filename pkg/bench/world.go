package bench

import "fmt"

// Shape sets the size of a generated world.
type Shape struct {
	Raw, Processed, Base, Finetuned, Derived, Apps int
	// PReadOnly: each model and application gets 3 chances, each with this
	// probability, of an extra read-only dataset edge (evaluation sets,
	// deduplication references) whose true influence is in [0, 0.01].
	PReadOnly float64
}

// DefaultShape is about 200 nodes and 550-650 edges.
var DefaultShape = Shape{Raw: 30, Processed: 40, Base: 10, Finetuned: 60, Derived: 40, Apps: 20, PReadOnly: 0.15}

// Node is an artifact of the true world. Nodes are in topological order.
type Node struct {
	ID, Kind string
}

// Edge is a true derivation with its hidden influence score.
type Edge struct {
	From, To int
	Relation string
	Score    float64
}

// World is the hidden truth: nodes in topological order and true edges.
type World struct {
	Nodes []Node
	Edges []Edge
	Raw   []int // indices of raw datasets (query sources)
}

// relations and their true-score distributions, Beta(a,b).
var dist = map[string][2]int{
	"filtered_from":   {8, 2},
	"merged_from":     {8, 2},
	"pretrained_on":   {1, 9},
	"fine_tuned_from": {8, 2},
	"trained_on":      {2, 3},
	"model_merged":    {4, 4},
	"distilled_from":  {6, 2},
	"quantized_from":  {19, 1},
	"serves":          {19, 1},
	"retrieves_from":  {2, 3},
}

// Generate builds a world shaped like an ML pipeline:
// raw datasets -> processed datasets -> base models -> fine-tuned models ->
// derived models (merge, distill, quantize) -> applications.
// Parents always come earlier in Nodes, so the graph is acyclic.
func Generate(s Shape, g *rng) World {
	var w World
	add := func(prefix, kind string, n int) []int {
		var idx []int
		for i := 0; i < n; i++ {
			w.Nodes = append(w.Nodes, Node{ID: fmt.Sprintf("%s%03d", prefix, i), Kind: kind})
			idx = append(idx, len(w.Nodes)-1)
		}
		return idx
	}
	edge := func(from, to int, rel string) {
		d := dist[rel]
		w.Edges = append(w.Edges, Edge{From: from, To: to, Relation: rel, Score: round4(g.beta(d[0], d[1]))})
	}
	edgeScore := func(from, to int, rel string, score float64) {
		w.Edges = append(w.Edges, Edge{From: from, To: to, Relation: rel, Score: round4(score)})
	}

	raw := add("raw", "dataset", s.Raw)
	w.Raw = raw
	datasets := append([]int(nil), raw...)
	for _, p := range add("ds", "dataset", s.Processed) {
		parents := pick(g, raw, g.between(1, 3))
		rel := "filtered_from"
		if len(parents) > 1 {
			rel = "merged_from"
		}
		for _, q := range parents {
			edge(q, p, rel)
		}
		datasets = append(datasets, p)
	}

	var models []int
	readOnly := func(to int, exclude []int) {
		taken := map[int]bool{}
		for _, e := range exclude {
			taken[e] = true
		}
		for chance := 0; chance < 3; chance++ {
			u := g.uniform()
			d := datasets[g.intn(len(datasets))]
			if u < s.PReadOnly && !taken[d] {
				taken[d] = true
				edgeScore(d, to, "read_during_eval", float64(g.uniform()*0.01))
			}
		}
	}
	for _, b := range add("base", "model", s.Base) {
		parents := pick(g, datasets, g.between(4, 12))
		for _, d := range parents {
			edge(d, b, "pretrained_on")
		}
		readOnly(b, parents)
		models = append(models, b)
	}
	bases := append([]int(nil), models...)
	for _, f := range add("ft", "model", s.Finetuned) {
		edge(bases[g.intn(len(bases))], f, "fine_tuned_from")
		parents := pick(g, datasets, g.between(1, 3))
		for _, d := range parents {
			edge(d, f, "trained_on")
		}
		readOnly(f, parents)
		models = append(models, f)
	}
	for _, x := range add("drv", "model", s.Derived) {
		switch op := g.intn(3); op {
		case 0:
			for _, m := range pick(g, models, 2) {
				edge(m, x, "model_merged")
			}
		case 1:
			edge(models[g.intn(len(models))], x, "distilled_from")
		default:
			edge(models[g.intn(len(models))], x, "quantized_from")
		}
		readOnly(x, nil)
		models = append(models, x)
	}
	for _, a := range add("app", "application", s.Apps) {
		edge(models[g.intn(len(models))], a, "serves")
		parents := pick(g, datasets, g.between(0, 2))
		for _, d := range parents {
			edge(d, a, "retrieves_from")
		}
		readOnly(a, parents)
	}
	return w
}

// pick returns k distinct elements of from (k capped at len(from)), in a
// deterministic random order.
func pick(g *rng, from []int, k int) []int {
	if k > len(from) {
		k = len(from)
	}
	idx := make([]int, len(from))
	copy(idx, from)
	for i := 0; i < k; i++ {
		j := i + g.intn(len(idx)-i)
		idx[i], idx[j] = idx[j], idx[i]
	}
	return idx[:k]
}
