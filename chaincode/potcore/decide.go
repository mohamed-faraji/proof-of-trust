// Package potcore — PoT v7 : décision de confiance recalculée par les validateurs.
//
// Portage ligne à ligne de oracle/pot_core.py. Toute différence de résultat
// entre les deux implémentations est un défaut : decide_test.go rejoue des
// vecteurs produits par le banc Python et exige l'identité de la décision
// (forme canonique) et de l'état suivant.
//
// Aucune dépendance Fabric : le paquet se teste avec `go test` seul.
package potcore

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// ─────────────────────────────────────────────────────────────────────────
// Politique (policy_v7.json, produite par pot_core.build_policy)
// ─────────────────────────────────────────────────────────────────────────

type Zone struct {
	SLT            int     `json:"sl_t"`
	ContextPenalty float64 `json:"context_penalty"`
	TrendPenalty   float64 `json:"trend_penalty"`
	TrendOn        bool    `json:"trend_on"`
	Veto           bool    `json:"veto"`
}

type Ops struct {
	TauFunc       float64    `json:"tau_func"`
	HwMetric      string     `json:"hw_metric"`
	HwNominal     [2]float64 `json:"hw_nominal"`
	HwCritical    float64    `json:"hw_critical"`
	HwLowIsBad    bool       `json:"hw_low_is_bad"`
	EssentialCaps []string   `json:"essential_caps"`
}

type Env struct {
	TempBand        [2]float64 `json:"temp_band"`
	TempDiurnal     float64    `json:"temp_diurnal"`
	TempDay         [2]int     `json:"temp_day"`
	CamDay          [2]int     `json:"cam_day"`
	CamLumThr       float64    `json:"cam_lum_thr"`
	CO2Occ          [2]float64 `json:"co2_occ"`
	CO2Unocc        [2]float64 `json:"co2_unocc"`
	OccHours        [2]int     `json:"occ_hours"`
	MeterValley     [2]int     `json:"meter_valley"`
	MeterNightRatio float64    `json:"meter_night_ratio"`
	MeterDayMeanW   float64    `json:"meter_day_mean_w"`
	ValveFbTol      float64    `json:"valve_fb_tol"`
	ValveRtViol     float64    `json:"valve_rt_viol"`
}

type Policy struct {
	Version           string                           `json:"version"`
	Weights           [6]float64                       `json:"weights"`
	Theta             float64                          `json:"theta"`
	Zones             map[string]Zone                  `json:"zones"`
	NetRTTRef         float64                          `json:"net_rtt_ref_ms"`
	NetRTTSigma       float64                          `json:"net_rtt_sigma_ms"`
	RelayDetectZ      float64                          `json:"relay_detect_z"`
	VetoZ             float64                          `json:"veto_z"`
	CusumK            float64                          `json:"cusum_k"`
	CusumH            float64                          `json:"cusum_h"`
	CusumMin          int                              `json:"cusum_min"`
	CusumDefaultSigma float64                          `json:"cusum_default_sigma"`
	TTPPriorN         int                              `json:"ttp_prior_n"`
	FreezeRepeatMax   int                              `json:"freeze_repeat_max"`
	FrameRepeatMax    int                              `json:"frame_repeat_max"`
	EpsFloor          float64                          `json:"eps_floor"`
	MeterCumMinKWh    float64                          `json:"meter_cum_min_kwh"`
	LatencySlowMs     float64                          `json:"latency_slow_ms"`
	SEIs              float64                          `json:"sei_s"`
	IGAlpha           float64                          `json:"ig_alpha"`
	IGBeta            float64                          `json:"ig_beta"`
	IGNearOpt         float64                          `json:"ig_near_opt"`
	FunctionBoost     float64                          `json:"function_boost"`
	Env               Env                              `json:"env"`
	ValueCaps         []string                         `json:"value_caps"`
	FunctionCaps      map[string][]string              `json:"function_caps"`
	Priors            map[string]map[string][2]float64 `json:"priors"`
	TTPValues         map[string][2]float64            `json:"ttp_values"`
	PhysBounds        map[string][2]float64            `json:"phys_bounds"`
	Ops               map[string]Ops                   `json:"ops"`

	hash string
}

// LoadPolicy lit les octets canoniques de la politique ; son haché SHA-256
// est celui que l'Oracle inscrit dans chaque observation.
func LoadPolicy(raw []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	h := sha256.Sum256(raw)
	p.hash = hex.EncodeToString(h[:])
	return &p, nil
}

func (p *Policy) Hash() string { return p.hash }

func (p *Policy) isValueCap(c string) bool { return contains(p.ValueCaps, c) }

// ─────────────────────────────────────────────────────────────────────────
// État du device (clé ledger "devstate_<id>")
// ─────────────────────────────────────────────────────────────────────────

type CapStat struct {
	Mean        float64 `json:"mean"`
	Var         float64 `json:"var"`
	N           int     `json:"n"`
	Tests       int     `json:"tests"`
	Anom        int     `json:"anom"`
	Succ        int     `json:"succ"`
	LastSession int     `json:"last_session"`
}

type Cusum struct {
	Frozen bool    `json:"frozen"`
	Mu0    float64 `json:"mu0"`
	Sigma0 float64 `json:"sigma0"`
	Sp     float64 `json:"sp"`
	Sm     float64 `json:"sm"`
}

type State struct {
	DeviceID  string               `json:"device_id"`
	NSessions int                  `json:"n_sessions"`
	Caps      map[string]*CapStat  `json:"caps"`
	Cusum     map[string]*Cusum    `json:"cusum"`
	Frames    []string             `json:"frames"`
	Values    map[string][]float64 `json:"values"`
}

func NewState(id string) *State {
	return &State{DeviceID: id, Caps: map[string]*CapStat{}, Cusum: map[string]*Cusum{},
		Frames: []string{}, Values: map[string][]float64{}}
}

func (s *State) Clone() *State {
	b, _ := json.Marshal(s)
	var c State
	_ = json.Unmarshal(b, &c)
	if c.Caps == nil {
		c.Caps = map[string]*CapStat{}
	}
	if c.Cusum == nil {
		c.Cusum = map[string]*Cusum{}
	}
	if c.Frames == nil {
		c.Frames = []string{}
	}
	if c.Values == nil {
		c.Values = map[string][]float64{}
	}
	return &c
}

// Registry : ce qui est enregistré à l'enrôlement du device.
type Registry struct {
	PubKey      string `json:"pubkey"`
	CatalogHash string `json:"catalog_hash"`
}

// Observation : preuve brute soumise par l'Oracle.
type Observation struct {
	V          int     `json:"v"`
	SessionID  string  `json:"session_id"`
	DeviceID   string  `json:"device_id"`
	Profile    string  `json:"profile"`
	Zone       string  `json:"zone"`
	CtxHour    int     `json:"ctx_hour"`
	CapID      string  `json:"cap_id"`
	Params     string  `json:"params"`
	AnswerRaw  string  `json:"answer_raw"`
	AnswerSig  string  `json:"answer_sig"`
	PingNonce  string  `json:"ping_nonce"`
	PongSig    string  `json:"pong_sig"`
	NetRTTMs   float64 `json:"net_rtt_ms"`
	LatencyMs  float64 `json:"latency_ms"`
	WillStatus string  `json:"will_status"`
}

type Decision struct {
	SessionID   string   `json:"session_id"`
	DeviceID    string   `json:"device_id"`
	CapID       string   `json:"cap_id"`
	Zone        string   `json:"zone"`
	SigOK       bool     `json:"sig_ok"`
	PingOK      bool     `json:"ping_ok"`
	NonceOK     bool     `json:"nonce_ok"`
	TI          float64  `json:"T_I"`
	TB          float64  `json:"T_B"`
	TO          float64  `json:"T_O"`
	TD          float64  `json:"T_D"`
	TL          float64  `json:"T_L"`
	TW          float64  `json:"T_W"`
	FFunc       float64  `json:"f_func"`
	FCtx        float64  `json:"f_ctx"`
	FHealth     float64  `json:"f_health"`
	Z           float64  `json:"z"`
	Observed    float64  `json:"observed"`
	Ctx         []string `json:"ctx"`
	CusumAlarm  bool     `json:"cusum_alarm"`
	Critical    bool     `json:"critical"`
	ScoreRaw    float64  `json:"score_raw"`
	Penalty     float64  `json:"penalty"`
	Score       float64  `json:"score"`
	VetoOps     bool     `json:"veto_ops"`
	VetoLink    bool     `json:"veto_link"`
	Accepted    bool     `json:"accepted"`
	Anomaly     bool     `json:"anomaly"`
	ValidityS   float64  `json:"validity_s"`
	PolicyHash  string   `json:"policy_hash"`
}

// Canonical : même chaîne que pot_core.decision_canonical.
func (d *Decision) Canonical() string {
	f := func(x float64) string { return strconv.FormatFloat(x, 'f', 3, 64) }
	b := func(x bool) string {
		if x {
			return "1"
		}
		return "0"
	}
	parts := []string{d.SessionID, d.DeviceID, d.CapID, d.Zone,
		f(d.TI), f(d.TB), f(d.TO), f(d.TD), f(d.TL), f(d.TW),
		f(d.ScoreRaw), f(d.Penalty), f(d.Score), f(d.ValidityS),
		b(d.SigOK), b(d.PingOK), b(d.NonceOK), b(d.VetoOps), b(d.VetoLink),
		b(d.Accepted), b(d.Anomaly), b(d.CusumAlarm),
		strings.Join(d.Ctx, ","), d.PolicyHash}
	return strings.Join(parts, "|")
}

func (d *Decision) Digest() string {
	h := sha256.Sum256([]byte(d.Canonical()))
	return hex.EncodeToString(h[:])
}

// ─────────────────────────────────────────────────────────────────────────
// Primitives
// ─────────────────────────────────────────────────────────────────────────

func sigmaDec(z float64) float64 {
	if z > 700.0 {
		return 0.0
	}
	if z < -700.0 {
		return 1.0
	}
	return 1.0 / (1.0 + math.Exp(z))
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Round3 : arrondi correct, égalités au pair (= f"{x:.3f}" en Python).
func Round3(x float64) float64 {
	v, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', 3, 64), 64)
	return v
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

func inHours(h int, r [2]int) bool { return r[0] <= h && h < r[1] }

type jmap = map[string]interface{}

func isNum(v interface{}) bool { _, ok := v.(float64); return ok }

func num(v interface{}, def float64) float64 {
	switch t := v.(type) {
	case bool:
		if t {
			return 1.0
		}
		return 0.0
	case float64:
		return t
	}
	return def
}

func truthy(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		return t != ""
	}
	return true
}

func get(m jmap, k string) interface{} { return m[k] } // absent ou null -> nil

func has(m jmap, k string) bool { _, ok := m[k]; return ok }

func PongMessage(deviceID, pingNonce string) []byte {
	return []byte("PONG|" + deviceID + "|" + pingNonce)
}

func VerifyEd25519(pubHex string, msg []byte, sigHex string) bool {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

var livenessCaps = []string{"liveness_check", "liveness_nonce"}
var frameCaps = []string{"get_frame_hash", "get_signed_stream"}

func (p *Policy) capEntry(s *State, profile, cap string) *CapStat {
	if e, ok := s.Caps[cap]; ok {
		return e
	}
	var mean, v float64
	n := 0
	if t, ok := p.TTPValues[profile+"/"+cap]; ok {
		mean, v, n = t[0], t[1]*t[1], p.TTPPriorN
	} else {
		pr := [2]float64{0.0, 25.0}
		if pp, ok := p.Priors[profile]; ok {
			if x, ok := pp[cap]; ok {
				pr = x
			}
		}
		mean, v = pr[0], pr[1]
	}
	e := &CapStat{Mean: mean, Var: math.Max(v, 0.01), N: n, LastSession: -1}
	s.Caps[cap] = e
	return e
}

// ─────────────────────────────────────────────────────────────────────────
// Sélection du challenge (IG v4)
// ─────────────────────────────────────────────────────────────────────────

type CatalogEntry struct {
	Cost     float64 `json:"cost"`
	Variance float64 `json:"variance"`
}

type Scored struct {
	Cap string
	IG  float64
}

func (p *Policy) IGScores(s *State, profile string, catalog map[string]CatalogEntry,
	risk, deadline float64, directed bool) []Scored {
	var ess, fcaps []string
	if o, ok := p.Ops[profile]; ok {
		ess = o.EssentialCaps
	}
	fcaps = p.FunctionCaps[profile]
	keys := make([]string, 0, len(catalog))
	for k := range catalog {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []Scored{}
	for _, c := range keys {
		pr := catalog[c]
		if pr.Cost > deadline {
			continue
		}
		if directed && !contains(ess, c) {
			continue
		}
		v := pr.Variance
		if directed && contains(fcaps, c) {
			v = math.Min(1.0, v*p.FunctionBoost)
		}
		var stale int
		ar := 0.0
		if e, ok := s.Caps[c]; ok && e.Tests > 0 {
			stale = s.NSessions - e.LastSession
			ar = float64(e.Anom) / float64(e.Tests)
		} else {
			stale = s.NSessions
		}
		ig := risk * v * (1.0 + p.IGAlpha*ar) * (1.0 + p.IGBeta*float64(stale))
		out = append(out, Scored{c, ig})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IG != out[j].IG {
			return out[i].IG > out[j].IG
		}
		return out[i].Cap < out[j].Cap
	})
	return out
}

func SeededIndex(seed string, n int) int {
	h := sha256.Sum256([]byte(seed))
	r := binary.BigEndian.Uint64(h[:8])
	return int(r % uint64(n))
}

// ProposeChallenge : sélection adaptée à la zone (dirigée si SL-T >= 3).
func (p *Policy) ProposeChallenge(s *State, profile, zone string,
	catalog map[string]CatalogEntry, seed string, risk, deadline float64) (string, float64, error) {
	z, ok := p.Zones[zone]
	if !ok {
		return "", 0, fmt.Errorf("zone inconnue %s", zone)
	}
	directed := z.SLT >= 3
	sc := p.IGScores(s, profile, catalog, risk, deadline, directed)
	if len(sc) == 0 {
		sc = p.IGScores(s, profile, catalog, risk, deadline, false)
	}
	if len(sc) == 0 {
		return "", 0, fmt.Errorf("aucune capability admissible")
	}
	igmax := sc[0].IG
	near := []Scored{}
	for _, t := range sc {
		if t.IG >= p.IGNearOpt*igmax {
			near = append(near, t)
		}
	}
	sel := near[SeededIndex(seed, len(near))]
	return sel.Cap, sel.IG, nil
}

// ─────────────────────────────────────────────────────────────────────────
// Briques de score
// ─────────────────────────────────────────────────────────────────────────

func extractObserved(a jmap) float64 {
	for _, k := range []string{"value", "co2", "temp", "my_value", "integrity"} {
		if has(a, k) {
			return num(a[k], 0.0)
		}
	}
	return 0.0
}

func tIdentity(sigOK, nonceOK bool, cap string, a jmap, nonce string) float64 {
	if !sigOK {
		return 0.10
	}
	if !nonceOK {
		return 0.20
	}
	if contains(livenessCaps, cap) {
		var v interface{} = ""
		if has(a, "value") {
			v = a["value"]
		} else if has(a, "nonce") {
			v = a["nonce"]
		}
		if s, ok := v.(string); ok && s == nonce {
			return 0.95
		}
		return 0.20
	}
	if cap == "get_frame_hash" {
		var fr interface{} = true
		if has(a, "fresh") {
			fr = a["fresh"]
		}
		if truthy(fr) {
			return 0.90
		}
		return 0.20
	}
	return 0.95
}

func (p *Policy) tLink(netRTT float64, pingOK bool) float64 {
	if !pingOK {
		return 0.10
	}
	excess := math.Max(0.0, netRTT-p.NetRTTRef)
	z := excess / math.Max(p.NetRTTSigma, 1.0)
	return clamp(0.05+0.90*sigmaDec(z-p.RelayDetectZ), 0.05, 0.95)
}

func tWill(s string) float64 {
	switch s {
	case "clean":
		return 1.0
	case "timeout":
		return 0.50
	case "will_fired":
		return 0.10
	}
	return 0.70
}

func (p *Policy) tBehaviour(profile, cap string, x float64, h *CapStat) (float64, float64) {
	if !p.isValueCap(cap) {
		return 0.90, 0.0
	}
	var tb, z float64
	if h.N < 2 {
		tb, z = 0.70, 0.0
	} else {
		sg := math.Max(math.Sqrt(h.Var), 0.001)
		z = math.Abs(x-h.Mean) / sg
		tb = clamp(0.05+0.90*sigmaDec(z-2.0), 0.05, 0.95)
	}
	if b, ok := p.PhysBounds[profile+"/"+cap]; ok && (x < b[0] || x > b[1]) {
		tb = 0.05
	}
	return tb, z
}

func (p *Policy) gammaContext(s *State, profile, cap string, a, prm jmap, x float64, hour int) []string {
	E := p.Env
	v := []string{}
	switch {
	case profile == "temperature_sensor" && cap == "read_temp":
		lo, hi := E.TempBand[0], E.TempBand[1]
		if !inHours(hour, E.TempDay) {
			lo, hi = lo-E.TempDiurnal, hi-E.TempDiurnal
		}
		if !(lo <= x && x <= hi) {
			v = append(v, "temp_band")
		}
	case profile == "ip_camera" && contains(frameCaps, cap):
		if lum, ok := get(a, "luminance").(float64); ok && inHours(hour, E.CamDay) && lum < E.CamLumThr {
			v = append(v, "black_frame_daytime")
		}
		fh, _ := get(a, "value").(string)
		k := p.FrameRepeatMax
		var win []string
		if k > 1 {
			start := len(s.Frames) - (k - 1)
			if start < 0 {
				start = 0
			}
			win = append(append([]string{}, s.Frames[start:]...), fh)
		} else {
			win = []string{fh}
		}
		if len(win) >= k {
			all := true
			for _, h := range win {
				if h != fh {
					all = false
					break
				}
			}
			if all {
				v = append(v, "static_frame")
			}
		}
	case profile == "air_quality" && cap == "read_co2_voc":
		band := E.CO2Unocc
		if inHours(hour, E.OccHours) {
			band = E.CO2Occ
		}
		if !(band[0] <= x && x <= band[1]) {
			v = append(v, "co2_context")
		}
	case profile == "smart_meter" && cap == "read_instantaneous_w":
		if inHours(hour, E.MeterValley) && x > E.MeterDayMeanW*E.MeterNightRatio {
			v = append(v, "night_load")
		}
	case profile == "industrial_valve" && cap == "micro_actuate":
		if rt, ok := get(a, "response_time_s").(float64); ok && rt > E.ValveRtViol {
			v = append(v, "actuation_slow")
		}
		fb, ok1 := get(a, "feedback_pct").(float64)
		sp, ok2 := get(prm, "setpoint_pct").(float64)
		if ok1 && ok2 && math.Abs(fb-sp) > E.ValveFbTol {
			v = append(v, "feedback_gap")
		}
	}
	if p.isValueCap(cap) {
		k := p.FreezeRepeatMax
		prev := s.Values[cap]
		if len(prev) >= k-1 {
			all := true
			for _, q := range prev[len(prev)-(k-1):] {
				if q != x {
					all = false
					break
				}
			}
			if all {
				v = append(v, "frozen_value")
			}
		}
	}
	return v
}

type trend struct {
	Active, Alarm bool
	Sp, Sm        float64
}

func (p *Policy) cusumStep(s *State, profile, cap string, x float64, h *CapStat) trend {
	if !p.isValueCap(cap) {
		return trend{}
	}
	st, ok := s.Cusum[cap]
	if !ok {
		st = &Cusum{Frozen: false, Mu0: 0.0, Sigma0: 1.0}
		s.Cusum[cap] = st
	}
	if !st.Frozen {
		if h.N >= p.CusumMin {
			st.Mu0 = h.Mean
			sigTTP := p.CusumDefaultSigma
			if t, ok := p.TTPValues[profile+"/"+cap]; ok {
				sigTTP = t[1]
			}
			st.Sigma0 = math.Max(math.Max(math.Sqrt(h.Var), sigTTP), 0.1)
			st.Frozen = true
		} else {
			return trend{}
		}
	}
	K, H := p.CusumK, p.CusumH
	z := (x - st.Mu0) / st.Sigma0
	st.Sp = math.Max(0.0, st.Sp+z-K)
	st.Sm = math.Max(0.0, st.Sm-z-K)
	alarm := st.Sp > H || st.Sm > H
	if alarm {
		st.Sp, st.Sm = 0.0, 0.0
	}
	st.Sp = math.Min(st.Sp, 2*H)
	st.Sm = math.Min(st.Sm, 2*H)
	return trend{Active: true, Sp: st.Sp, Sm: st.Sm, Alarm: alarm}
}

func (p *Policy) fFunction(profile, cap string, a, prm jmap) (float64, bool) {
	tau := 1.0
	if o, ok := p.Ops[profile]; ok {
		tau = o.TauFunc
	}
	if profile == "ip_camera" {
		if cap == "pan_to" {
			sp, ok1 := get(prm, "setpoint_deg").(float64)
			pos, ok2 := get(a, "position_deg").(float64)
			if ok1 && ok2 {
				f := math.Exp(-math.Abs(pos-sp) / math.Max(tau, 1e-6))
				return f, f < 0.3
			}
		}
		if cap == "motion_event" && truthy(get(a, "injected")) {
			if truthy(get(a, "value")) {
				return 1.0, false
			}
			return 0.05, true
		}
	}
	if profile == "industrial_valve" && cap == "micro_actuate" {
		sp, ok1 := get(prm, "setpoint_pct").(float64)
		fb, ok2 := get(a, "feedback_pct").(float64)
		if ok1 && ok2 {
			f := math.Exp(-math.Abs(fb-sp) / math.Max(tau, 1e-6))
			return f, f < 0.3
		}
	}
	if profile == "temperature_sensor" && cap == "self_test" {
		var v interface{}
		if has(a, "value") {
			v = a["value"]
		} else {
			v = get(a, "status")
		}
		ok := false
		switch t := v.(type) {
		case float64:
			ok = t == 1.0
		case bool:
			ok = t
		case string:
			ok = t == "PASS"
		}
		if ok {
			return 1.0, false
		}
		return 0.05, true
	}
	if profile == "air_quality" && cap == "correlation_check" {
		if b, ok := get(a, "consistent").(bool); ok && !b {
			return 0.10, true
		}
		sc := 0.9
		if has(a, "score") {
			sc = num(a["score"], 0.9)
		}
		return clamp(sc, 0.05, 1.0), sc < 0.3
	}
	if profile == "smart_meter" && cap == "read_instantaneous_w" {
		cum, ok1 := get(a, "cumulative_kwh").(float64)
		_, ok2 := get(a, "value").(float64)
		if ok1 && ok2 {
			if cum < p.MeterCumMinKWh {
				return 0.15, true
			}
			return 0.95, false
		}
	}
	return 1.0, false
}

func (p *Policy) fHealth(profile string, a jmap, alarm bool) (float64, bool) {
	hHw, critHw := 1.0, false
	if spec, ok := p.Ops[profile]; ok {
		m := spec.HwMetric
		if val, ok := get(a, m).(float64); ok {
			lo, hi := spec.HwNominal[0], spec.HwNominal[1]
			crit := spec.HwCritical
			if m == "tamper_flag" {
				if val == 0 {
					hHw, critHw = 1.0, false
				} else {
					hHw, critHw = 0.0, true
				}
			} else if spec.HwLowIsBad {
				if val < crit {
					hHw, critHw = 0.05, true
				} else if val < lo {
					hHw = math.Max(0.3, (val-crit)/math.Max(lo-crit, 1e-6))
				}
			} else {
				if val >= crit {
					hHw, critHw = 0.05, true
				} else if val > hi {
					hHw = math.Max(0.3, 1.0-(val-hi)/math.Max(crit-hi, 1e-6))
				}
			}
		}
	}
	hTr := 1.0
	if alarm {
		hTr = 0.05
	}
	return math.Min(hHw, hTr), critHw || alarm
}

// ─────────────────────────────────────────────────────────────────────────
// DÉCISION
// ─────────────────────────────────────────────────────────────────────────

// Decide est une fonction pure : elle ne modifie pas `pre`.
func (p *Policy) Decide(obs *Observation, pre *State, reg Registry) (*Decision, *State, error) {
	st := pre.Clone()
	zp, ok := p.Zones[obs.Zone]
	if !ok {
		return nil, nil, fmt.Errorf("zone inconnue %s", obs.Zone)
	}
	profile, cap, dev := obs.Profile, obs.CapID, obs.DeviceID

	sigOK := VerifyEd25519(reg.PubKey, []byte(obs.AnswerRaw), obs.AnswerSig)
	pingOK := VerifyEd25519(reg.PubKey, PongMessage(dev, obs.PingNonce), obs.PongSig)
	var a jmap
	if err := json.Unmarshal([]byte(obs.AnswerRaw), &a); err != nil || a == nil {
		a = jmap{}
	}
	var prm jmap
	if err := json.Unmarshal([]byte(obs.Params), &prm); err != nil || prm == nil {
		prm = jmap{}
	}
	nonce, _ := get(prm, "nonce").(string)
	an, isStr := get(a, "nonce").(string)
	nonceOK := isStr && an == nonce

	h := p.capEntry(st, profile, cap)
	x := extractObserved(a)

	ctx := p.gammaContext(st, profile, cap, a, prm, x, obs.CtxHour)
	tr := p.cusumStep(st, profile, cap, x, h)

	tI := tIdentity(sigOK, nonceOK, cap, a, nonce)
	tB, z := p.tBehaviour(profile, cap, x, h)
	tD := 0.50
	if ch, ok := get(a, "catalog_hash").(string); ok && ch == reg.CatalogHash {
		tD = 0.90
	}
	tL := p.tLink(obs.NetRTTMs, pingOK)
	tW := tWill(obs.WillStatus)

	ff, critF := p.fFunction(profile, cap, a, prm)
	if obs.LatencyMs > p.LatencySlowMs {
		ff = math.Min(ff, 0.5)
	}
	fc, critC := 1.0, false
	if len(ctx) > 0 {
		fc, critC = 0.15, true
	}
	fh, critH := p.fHealth(profile, a, tr.Alarm)
	e := p.EpsFloor
	tO := math.Pow(math.Max(ff, e)*math.Max(fc, e)*math.Max(fh, e), 1.0/3.0)
	critical := critF || critC || critH

	w := p.Weights
	scoreRaw := Round3(w[0]*tI + w[1]*tB + w[2]*tO + w[3]*tD + w[4]*tL + w[5]*tW)

	vetoOps := zp.Veto && critical
	vetoLink := !pingOK || obs.NetRTTMs > p.NetRTTRef+p.VetoZ*p.NetRTTSigma
	pen := 1.0
	if len(ctx) > 0 {
		pen = math.Min(pen, zp.ContextPenalty)
	}
	if tr.Alarm && zp.TrendOn {
		pen = math.Min(pen, zp.TrendPenalty)
	}
	score := scoreRaw
	if !vetoOps {
		score = Round3(scoreRaw * pen)
	}
	accepted := score >= p.Theta && !vetoOps && !vetoLink
	anomaly := z > 2.0 || tI < 0.5 || critical || vetoLink
	validity := 0.0
	if accepted { // t* = SEI·ln(T/θ)/ln(1/θ)
		validity = Round3(p.SEIs * math.Log(score/p.Theta) / math.Log(1.0/p.Theta))
	}

	// ── mise à jour de l'état ────────────────────────────────────────────
	h.Tests++
	h.LastSession = st.NSessions
	if anomaly {
		h.Anom++
	} else {
		h.Succ++
	}
	if p.isValueCap(cap) && accepted && !anomaly {
		n := h.N
		if n == 0 {
			h.Mean = x
		} else {
			fn := float64(n)
			m := (fn*h.Mean + x) / (fn + 1)
			h.Var = math.Max((fn*h.Var+(x-m)*(x-m))/(fn+1), 0.01)
			h.Mean = m
		}
		h.N = n + 1
	}
	if p.isValueCap(cap) {
		vals := append(st.Values[cap], x)
		if len(vals) > 8 {
			vals = vals[len(vals)-8:]
		}
		st.Values[cap] = vals
	}
	if profile == "ip_camera" && contains(frameCaps, cap) {
		fhs, _ := get(a, "value").(string)
		st.Frames = append(st.Frames, fhs)
		if len(st.Frames) > 8 {
			st.Frames = st.Frames[len(st.Frames)-8:]
		}
	}
	st.NSessions++

	d := &Decision{
		SessionID: obs.SessionID, DeviceID: dev, CapID: cap, Zone: obs.Zone,
		SigOK: sigOK, PingOK: pingOK, NonceOK: nonceOK,
		TI: Round3(tI), TB: Round3(tB), TO: Round3(tO), TD: Round3(tD),
		TL: Round3(tL), TW: Round3(tW),
		FFunc: Round3(ff), FCtx: Round3(fc), FHealth: Round3(fh),
		Z: Round3(z), Observed: x, Ctx: ctx, CusumAlarm: tr.Alarm, Critical: critical,
		ScoreRaw: scoreRaw, Penalty: pen, Score: score,
		VetoOps: vetoOps, VetoLink: vetoLink, Accepted: accepted, Anomaly: anomaly,
		ValidityS: validity, PolicyHash: p.hash,
	}
	return d, st, nil
}
