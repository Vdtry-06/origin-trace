// Package bench is a synthetic benchmark of revocation impact strategies.
//
// A hidden "true world" (a DAG shaped like an ML pipeline, with a true
// influence score on every edge) defines the ground truth. The tools only see
// an observed graph derived from it through a noise model: measurements may be
// missing or noisy, edges may be declared only, false edges may be declared,
// real edges may be missing, and some signatures may be invalid. The
// strategies run the real pkg/impact code on the observed graph.
//
// Results must be reproducible byte for byte on every platform, so the random
// numbers avoid transcendental functions (Beta via order statistics of
// uniforms, Gaussian noise via Irwin-Hall sums) and every multiply that feeds
// an add is wrapped in an explicit float64 conversion, which the Go spec
// guarantees prevents fused multiply-add.
package bench

import (
	"math"
	"math/rand/v2"
	"sort"
)

// rng is a deterministic random source (PCG).
type rng struct{ r *rand.Rand }

func newRNG(seed, stream uint64) *rng { return &rng{rand.New(rand.NewPCG(seed, stream))} }

// uniform returns a float64 in [0,1) built exactly from 53 random bits.
func (g *rng) uniform() float64 { return float64(g.r.Uint64()>>11) / (1 << 53) }

// intn returns an int in [0,n).
func (g *rng) intn(n int) int { return int(g.r.IntN(n)) }

// between returns an int in [lo,hi].
func (g *rng) between(lo, hi int) int { return lo + g.intn(hi-lo+1) }

// beta samples Beta(a,b) for integer a,b >= 1 as the a-th smallest of
// a+b-1 uniforms.
func (g *rng) beta(a, b int) float64 {
	u := make([]float64, a+b-1)
	for i := range u {
		u[i] = g.uniform()
	}
	sort.Float64s(u)
	return u[a-1]
}

// normal approximates N(0,1) by the Irwin-Hall sum of 12 uniforms minus 6.
func (g *rng) normal() float64 {
	s := 0.0
	for i := 0; i < 12; i++ {
		s += g.uniform()
	}
	return s - 6
}

// round4 rounds to 4 decimals so scores are short and exact in CSV output.
func round4(x float64) float64 { return math.Round(float64(x*10000)) / 10000 }

func clamp01(x float64) float64 { return math.Min(1, math.Max(0, x)) }
