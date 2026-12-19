package potcore

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
)

// BenchmarkDecide : coût d'un recalcul par un validateur (vérif. Ed25519 x2 incluse).
func BenchmarkDecide(b *testing.B) {
	praw, _ := os.ReadFile("testdata/policy_v7.json")
	pol, _ := LoadPolicy(praw)
	f, _ := os.Open("testdata/parity_vectors.jsonl")
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	var vs []vector
	for sc.Scan() && len(vs) < 2000 {
		var v vector
		_ = json.Unmarshal(sc.Bytes(), &v)
		vs = append(vs, v)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v := vs[i%len(vs)]
		pre := v.Pre
		if pre.Caps == nil { pre.Caps = map[string]*CapStat{} }
		if pre.Cusum == nil { pre.Cusum = map[string]*Cusum{} }
		if pre.Values == nil { pre.Values = map[string][]float64{} }
		_, _, _ = pol.Decide(&v.Obs, &pre, v.Registry)
	}
}
