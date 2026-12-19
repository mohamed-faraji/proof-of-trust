package potcore

import (
	"bufio"
	"compress/gzip"
	"io"
	"strings"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

// Vecteur produit par bench/make_parity_vectors.py (implémentation Python).
type vector struct {
	Obs       Observation     `json:"obs"`
	Pre       State           `json:"pre"`
	Registry  Registry        `json:"registry"`
	Post      json.RawMessage `json:"post"`
	Canonical string          `json:"canonical"`
	Selection struct {
		Strategy string                  `json:"strategy"`
		Cap      string                  `json:"cap"`
		Seed     string                  `json:"seed"`
		Catalog  map[string]CatalogEntry `json:"catalog"`
	} `json:"selection"`
}

func normalize(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, x := range t {
			t[k] = normalize(x)
		}
		return t
	case []interface{}:
		for i, x := range t {
			t[i] = normalize(x)
		}
		return t
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return t
		}
		return t
	}
	return v
}

func TestParityWithPython(t *testing.T) {
	path := os.Getenv("POT_VECTORS")
	if path == "" {
		path = "testdata/parity_vectors.jsonl.gz"
	}
	praw, err := os.ReadFile("testdata/policy_v7.json")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := LoadPolicy(praw)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rd io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		rd = gz
	}
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n, nSel, bad, badState, badSel := 0, 0, 0, 0, 0
	accepted, rejected := 0, 0
	for sc.Scan() {
		var v vector
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		pre := v.Pre
		if pre.Caps == nil {
			pre.Caps = map[string]*CapStat{}
		}
		if pre.Cusum == nil {
			pre.Cusum = map[string]*Cusum{}
		}
		if pre.Values == nil {
			pre.Values = map[string][]float64{}
		}
		if pre.Frames == nil {
			pre.Frames = []string{}
		}
		// 1) sélection du challenge (stratégie PoT uniquement)
		if v.Selection.Strategy == "pot" {
			nSel++
			c, _, err := pol.ProposeChallenge(&pre, v.Obs.Profile, v.Obs.Zone,
				v.Selection.Catalog, v.Selection.Seed, 0.9, 3.5)
			if err != nil || c != v.Selection.Cap {
				badSel++
				if badSel <= 5 {
					t.Errorf("selection %s: go=%s py=%s", v.Obs.SessionID, c, v.Selection.Cap)
				}
			}
		}
		// 2) décision
		d, post, err := pol.Decide(&v.Obs, &pre, v.Registry)
		if err != nil {
			t.Fatal(err)
		}
		n++
		if d.Accepted {
			accepted++
		} else {
			rejected++
		}
		if d.Canonical() != v.Canonical {
			bad++
			if bad <= 5 {
				t.Errorf("decision %s\n go=%s\n py=%s", v.Obs.SessionID, d.Canonical(), v.Canonical)
			}
		}
		// 3) état suivant
		gb, _ := json.Marshal(post)
		var g, p interface{}
		_ = json.Unmarshal(gb, &g)
		_ = json.Unmarshal(v.Post, &p)
		if !reflect.DeepEqual(normalize(g), normalize(p)) {
			badState++
			if badState <= 3 {
				t.Errorf("state %s\n go=%s\n py=%s", v.Obs.SessionID, gb, v.Post)
			}
		}
	}
	t.Logf("vecteurs=%d (acceptés %d, rejetés %d) | décisions divergentes=%d | états divergents=%d | sélections testées=%d divergentes=%d",
		n, accepted, rejected, bad, badState, nSel, badSel)
	if n == 0 {
		t.Fatal("aucun vecteur")
	}
}

// Un Oracle qui ment sur le score doit être démasqué.
func TestTamperedClaimIsDetected(t *testing.T) {
	d := &Decision{SessionID: "s", DeviceID: "d", CapID: "c", Zone: "SLT2", Score: 0.9, Accepted: true}
	c1 := d.Canonical()
	d.Score = 0.95
	if d.Canonical() == c1 {
		t.Fatal("la forme canonique doit changer avec le score")
	}
}

func TestRound3TiesToEven(t *testing.T) {
	// Valeurs attendues = float(f"{x:.3f}") en Python.
	cases := map[float64]float64{0.0625: 0.062, 0.0635: 0.064, 0.8495: 0.85, 1.0005: 1.0}
	for in, want := range cases {
		if got := Round3(in); got != want {
			t.Errorf("Round3(%v)=%v, Python donne %v", in, got, want)
		}
	}
}
