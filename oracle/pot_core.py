"""
pot_core.py — PoT v7 : spécification UNIQUE de la décision de confiance.

Cette fonction pure est exécutée à l'identique par :
  * l'Oracle Gateway (chemin rapide, décision immédiate) ;
  * les validateurs Fabric (chaincode Go `potcore.Decide`, recalcul indépendant) ;
  * le banc de rejeu (évaluation).

    decide(obs, state, policy, registry) -> (decision, new_state)

- `obs`      : observation brute signée (réponse du device en octets bruts +
               signature Ed25519, pong signé, mesures de temps attestées par
               l'Oracle, zone, heure de contexte).
- `state`    : état du device (historiques, CUSUM, fenêtres de hachés et de
               valeurs). Il vit dans le ledger ; l'Oracle n'en a qu'une copie.
- `policy`   : politique versionnée (poids AHP, θ, zones IEC 62443, enveloppes,
               références TTP). Son haché est inscrit dans chaque décision.
- `registry` : clé publique et haché de catalogue enregistrés à l'enrôlement.

Règle de parité : aucune particularité propre à Python. Tout ce qui est fait
ici est refait ligne à ligne dans chaincode/potcore/decide.go ; le test
`go test` rejoue des milliers de vecteurs générés par ce module.

Changements v7 par rapport à v6 (tous documentés dans le papier) :
  1. Signatures Ed25519 vérifiées sur les octets bruts (plus de chaîne "INVALID").
  2. Nonce lié : une réponse dont le nonce diffère du challenge est un rejeu.
     Consigne physique aléatoire (angle PTZ, ouverture vanne) tirée par
     l'Oracle et comparée à la consigne COMMANDÉE (paramètres du challenge).
  3. Veto transport codé : pong non signé ou net_rtt > ref + z_veto·σ => rejet.
  4. Bornes physiques Γ_content = plage constructeur (et non une bande p5–p95).
  5. Règle « valeur figée » : K valeurs identiques consécutives d'une grandeur
     bruitée => violation de contexte (capteur gelé / données rejouées).
  6. IG v4 : la péremption augmente la priorité (couverture garantie).
  7. Pénalité de zone : contexte et tendance traités séparément.
  8. Apprentissage des statistiques seulement sur sessions acceptées et saines
     (anti-empoisonnement de la référence).
  9. T_D compare le haché de catalogue à celui enregistré à l'enrôlement.
 10. Validité de la décision par décroissement exponentiel lié au SEI MQTT v5
     (t* = SEI·ln(T/θ)/ln(1/θ)), recalculée elle aussi par les validateurs.
"""

import copy
import hashlib
import json
import math

POLICY_VERSION = "pot-policy-v7.0"

# ════════════════════════════════════════════════════════════════════════
# Politique : construite une fois depuis la calibration, puis figée en JSON
# ════════════════════════════════════════════════════════════════════════

VALUE_CAPS = [
    "read_temp", "read_temp_humidity", "read_co2_voc", "pressure_read",
    "read_consumption_kwh", "read_instantaneous_w",
    "get_position_pct", "get_flow_rate",
]

FUNCTION_CAPS = {
    "temperature_sensor": ["self_test"],
    "ip_camera": ["pan_to", "motion_event"],
    "air_quality": ["correlation_check"],
    "smart_meter": ["read_instantaneous_w"],
    "industrial_valve": ["micro_actuate"],
}

PRIORS = {
    "temperature_sensor": {
        "read_temp": [22.0, 25.0], "self_test": [1.0, 0.1],
        "neighbor_consistency": [22.0, 9.0], "liveness_check": [0.0, 1.0],
        "get_signed_identity": [0.0, 1.0]},
    "ip_camera": {
        "get_frame_hash": [0.0, 1.0], "motion_event": [0.3, 0.2],
        "get_signed_stream": [0.0, 1.0], "liveness_nonce": [0.0, 1.0],
        "check_ir_sensor": [1.0, 0.1], "pan_to": [0.0, 1.0]},
    "air_quality": {
        "read_temp_humidity": [21.0, 4.0], "read_co2_voc": [650.0, 900.0],
        "correlation_check": [0.92, 0.01], "pressure_read": [1013.0, 4.0],
        "liveness_check": [0.0, 1.0]},
    "smart_meter": {
        "read_consumption_kwh": [12500.0, 100.0],
        "read_instantaneous_w": [2200.0, 40000.0],
        "get_tariff_index": [0.0, 1.0], "tamper_detection": [0.0, 0.1],
        "signed_meter_read": [0.0, 1.0]},
    "industrial_valve": {
        "get_position_pct": [45.0, 4.0], "micro_actuate": [1.0, 0.1],
        "get_flow_rate": [85.0, 16.0], "self_test_seal": [0.99, 0.0001],
        "liveness_check": [0.0, 1.0]},
}

# Plages physiques constructeur (fiche technique) pour Γ_content.
PHYS_BOUNDS = {
    "temperature_sensor/read_temp": [-40.0, 150.0],        # PT100 industriel
    "air_quality/read_temp_humidity": [-40.0, 85.0],       # BME680
    "air_quality/read_co2_voc": [400.0, 5000.0],
    "air_quality/pressure_read": [300.0, 1100.0],
    "smart_meter/read_instantaneous_w": [0.0, 15000.0],
    "industrial_valve/get_position_pct": [0.0, 100.0],
}

LIVENESS_CAPS = ["liveness_check", "liveness_nonce"]
FRAME_CAPS = ["get_frame_hash", "get_signed_stream"]


def build_policy(calib: dict, theta: float = 0.83, veto_z: float = 3.5) -> dict:
    """Extrait de la calibration tout ce dont la décision a besoin.
    theta et veto_z par défaut = valeurs choisies sur les appareils de
    développement (0-19) du banc ; build_policy(calib, 0.85, 7.5) redonne la
    politique non calibrée."""
    tb = calib["ttp_baselines"]
    ping = tb["_network_ping"]
    opt = calib["operational_trust"]
    env = calib["contextual_envelopes"]
    gt = calib["gamma_trend"]
    zones = {}
    for z, p in calib["security_levels"]["zones"].items():
        zones[z] = {"sl_t": p["sl_t"], "context_penalty": p["context_penalty"],
                    "trend_penalty": p["trend_penalty"],
                    "trend_on": p["gamma_trend"] in ("on", "veto"),
                    "veto": p["veto"]}
    ttp_values = {}
    for prof, caps in tb["profiles"].items():
        for cap, b in caps.items():
            if "value_mu" in b:
                ttp_values[f"{prof}/{cap}"] = [float(b["value_mu"]), float(b["value_sigma"])]
    ops = {}
    for prof, p in opt["profiles"].items():
        h = p["health"]
        ops[prof] = {
            "tau_func": float(p["function"]["tau_func"]),
            "hw_metric": h["hw_metric"],
            "hw_nominal": [float(h["hw_nominal"][0]), float(h["hw_nominal"][1])],
            "hw_critical": float(h["hw_critical"]),
            "hw_low_is_bad": bool(h.get("hw_low_is_bad", False)),
            "essential_caps": list(p["essential_caps"]),
        }
    return {
        "version": POLICY_VERSION,
        "calibration_version": calib["meta"]["version"],
        "weights": [0.22, 0.20, 0.20, 0.13, 0.15, 0.10],   # T_I,T_B,T_O,T_D,T_L,T_W (AHP)
        "theta": theta,
        "zones": zones,
        "net_rtt_ref_ms": float(ping["net_rtt_ref_ms"]),
        "net_rtt_sigma_ms": float(ping["net_rtt_sigma_ms"]),
        "relay_detect_z": float(ping["relay_detect_z"]),
        "veto_z": veto_z,              # veto transport : net_rtt > ref + veto_z·σ
        "cusum_k": float(gt["k_sigma"]["value"]),
        "cusum_h": float(gt["h_sigma"]["value"]),
        "cusum_min": int(gt["min_history"]["value"]),
        "cusum_default_sigma": 0.33,
        "ttp_prior_n": 5,
        "freeze_repeat_max": 4,
        "frame_repeat_max": int(env["ip_camera"]["static_hash_repeat_max"]["value"]),
        "eps_floor": float(opt["epsilon_floor"]),
        "meter_cum_min_kwh": 8000.0,
        "latency_slow_ms": 3000.0,
        "sei_s": 3600.0,               # MQTT v5 Session Expiry Interval (paramètre de déploiement)
        "ig_alpha": 0.5,
        "ig_beta": 0.5,
        "ig_near_opt": 0.85,
        "function_boost": 1.6,
        "env": {
            "temp_band": [float(x) for x in env["temperature_sensor"]["base_band_c"]["value"]],
            "temp_diurnal": float(env["temperature_sensor"]["diurnal_amplitude_c"]["value"]),
            "temp_day": [int(x) for x in env["temperature_sensor"]["day_hours"]["value"]],
            "cam_day": [int(x) for x in env["ip_camera"]["day_hours"]["value"]],
            "cam_lum_thr": float(env["ip_camera"]["luminance_violation_threshold"]["value"]),
            "co2_occ": [float(x) for x in env["air_quality"]["co2_occupied_ppm"]["value"]],
            "co2_unocc": [float(x) for x in env["air_quality"]["co2_unoccupied_ppm"]["value"]],
            "occ_hours": [int(x) for x in env["air_quality"]["occupied_hours"]["value"]],
            "meter_valley": [int(x) for x in env["smart_meter"]["night_valley_hours"]["value"]],
            "meter_night_ratio": float(env["smart_meter"]["night_load_max_ratio"]["value"]),
            "meter_day_mean_w": 2200.0,
            "valve_fb_tol": float(env["industrial_valve"]["feedback_tolerance_pct"]["value"]),
            "valve_rt_viol": float(env["industrial_valve"]["response_time_violation_s"]["value"]),
        },
        "value_caps": list(VALUE_CAPS),
        "function_caps": copy.deepcopy(FUNCTION_CAPS),
        "priors": copy.deepcopy(PRIORS),
        "ttp_values": ttp_values,
        "phys_bounds": copy.deepcopy(PHYS_BOUNDS),
        "ops": ops,
    }


def policy_bytes(policy: dict) -> bytes:
    """Sérialisation canonique (clés triées, sans espaces)."""
    return json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()


def policy_hash(policy: dict) -> str:
    return hashlib.sha256(policy_bytes(policy)).hexdigest()


# ════════════════════════════════════════════════════════════════════════
# Primitives communes (mêmes définitions en Go)
# ════════════════════════════════════════════════════════════════════════

def sigma_dec(z: float) -> float:
    """σ décroissante : 1/(1+e^z) = σ(−z). Vaut 0.5 en z=0, tend vers 0 quand z croît."""
    if z > 700.0:
        return 0.0
    if z < -700.0:
        return 1.0
    return 1.0 / (1.0 + math.exp(z))


def clamp(v, lo, hi):
    return lo if v < lo else (hi if v > hi else v)


def round3(x: float) -> float:
    # Arrondi correct de la valeur binaire, égalités au pair (identique à
    # strconv.FormatFloat(x,'f',3,64) en Go).
    return float(f"{x:.3f}")


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _num(v, default=0.0):
    """Nombre JSON -> float ; booléen -> 1/0 ; autre -> défaut."""
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    return default


def _truthy(v):
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v != ""
    return True


def in_hours(h, rng):
    return rng[0] <= h < rng[1]


# ════════════════════════════════════════════════════════════════════════
# Signatures (Ed25519 sur octets bruts)
# ════════════════════════════════════════════════════════════════════════

def pong_message(device_id: str, ping_nonce: str) -> bytes:
    return f"PONG|{device_id}|{ping_nonce}".encode()


def verify_ed25519(pub_hex: str, msg: bytes, sig_hex: str) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ════════════════════════════════════════════════════════════════════════
# État du device
# ════════════════════════════════════════════════════════════════════════

def new_state(device_id: str) -> dict:
    return {"device_id": device_id, "n_sessions": 0, "caps": {},
            "cusum": {}, "frames": [], "values": {}}


def _cap_entry(state, policy, profile, cap):
    caps = state["caps"]
    if cap not in caps:
        key = f"{profile}/{cap}"
        if key in policy["ttp_values"]:
            mu, sg = policy["ttp_values"][key]
            mean, var, n = mu, sg * sg, policy["ttp_prior_n"]
        else:
            pr = policy["priors"].get(profile, {}).get(cap, [0.0, 25.0])
            mean, var, n = pr[0], pr[1], 0
        caps[cap] = {"mean": mean, "var": max(var, 0.01), "n": n,
                     "tests": 0, "anom": 0, "succ": 0, "last_session": -1}
    return caps[cap]


# ════════════════════════════════════════════════════════════════════════
# Sélection du challenge (IG v4, tirage seedé dans l'ensemble quasi-optimal)
# ════════════════════════════════════════════════════════════════════════

def ig_scores(state, policy, profile, catalog, risk, deadline, directed):
    """Retourne [(cap, ig)] triés (ig décroissant, puis id) des capabilities
    admissibles. directed=True restreint aux capabilities essentielles et
    rehausse les capabilities de fonction (zone SL-T>=3)."""
    ess = policy["ops"].get(profile, {}).get("essential_caps", [])
    fcaps = policy["function_caps"].get(profile, [])
    out = []
    for cap in sorted(catalog.keys()):
        props = catalog[cap]
        if float(props["cost"]) > deadline:
            continue
        if directed and cap not in ess:
            continue
        var = float(props["variance"])
        if directed and cap in fcaps:
            var = min(1.0, var * policy["function_boost"])
        e = state["caps"].get(cap)
        if e is not None and e["tests"] > 0:
            stale = state["n_sessions"] - e["last_session"]
            ar = e["anom"] / e["tests"]
        else:
            stale = state["n_sessions"]
            ar = 0.0
        ig = risk * var * (1.0 + policy["ig_alpha"] * ar) * (1.0 + policy["ig_beta"] * stale)
        out.append((cap, ig))
    out.sort(key=lambda t: (-t[1], t[0]))
    return out


def seeded_index(seed: str, n: int) -> int:
    h = hashlib.sha256(seed.encode()).digest()
    r = int.from_bytes(h[:8], "big")
    return r % n


def propose_challenge(state, policy, profile, zone, catalog, seed,
                      risk=0.9, deadline=3.5, strategy="pot"):
    """strategy='pot' : sélection adaptée à la zone (dirigée si SL-T>=3).
    Les autres stratégies servent de références dans l'évaluation."""
    if strategy == "pot":
        directed = policy["zones"][zone]["sl_t"] >= 3
    elif strategy == "directed":
        directed = True
    elif strategy == "ig":
        directed = False
    else:
        raise ValueError(strategy)
    sc = ig_scores(state, policy, profile, catalog, risk, deadline, directed)
    if not sc:
        sc = ig_scores(state, policy, profile, catalog, risk, deadline, False)
    igmax = sc[0][1]
    near = [t for t in sc if t[1] >= policy["ig_near_opt"] * igmax]
    cap, ig = near[seeded_index(seed, len(near))]
    return cap, ig, ("directed_essential" if directed else "ig_rotation")


# ════════════════════════════════════════════════════════════════════════
# Briques de score
# ════════════════════════════════════════════════════════════════════════

def extract_observed(ans: dict) -> float:
    for k in ("value", "co2", "temp", "my_value", "integrity"):
        if k in ans:
            return _num(ans[k], 0.0)
    return 0.0


def t_identity(sig_ok, nonce_ok, cap, ans, nonce):
    if not sig_ok:
        return 0.10
    if not nonce_ok:
        return 0.20                    # réponse signée mais pour un autre challenge : rejeu
    if cap in LIVENESS_CAPS:
        v = ans["value"] if "value" in ans else ans.get("nonce", "")
        return 0.95 if (isinstance(v, str) and v == nonce) else 0.20
    if cap == "get_frame_hash":
        fr = ans["fresh"] if "fresh" in ans else True
        return 0.90 if _truthy(fr) else 0.20
    return 0.95


def t_link(policy, net_rtt, ping_ok):
    if not ping_ok:
        return 0.10
    excess = max(0.0, net_rtt - policy["net_rtt_ref_ms"])
    z = excess / max(policy["net_rtt_sigma_ms"], 1.0)
    return clamp(0.05 + 0.90 * sigma_dec(z - policy["relay_detect_z"]), 0.05, 0.95)


def t_will(status):
    return {"clean": 1.0, "timeout": 0.50, "will_fired": 0.10}.get(status, 0.70)


def t_behaviour(policy, profile, cap, x, hist):
    if cap not in policy["value_caps"]:
        return 0.90, 0.0
    if hist["n"] < 2:
        tb, z = 0.70, 0.0
    else:
        sg = max(math.sqrt(hist["var"]), 0.001)
        z = abs(x - hist["mean"]) / sg
        tb = clamp(0.05 + 0.90 * sigma_dec(z - 2.0), 0.05, 0.95)
    b = policy["phys_bounds"].get(f"{profile}/{cap}")
    if b is not None and (x < b[0] or x > b[1]):
        tb = 0.05                      # Γ_content : physiquement impossible
    return tb, z


def gamma_context(policy, state, profile, cap, ans, prm, x, hour):
    E = policy["env"]
    v = []
    if profile == "temperature_sensor" and cap == "read_temp":
        lo, hi = E["temp_band"]
        if not in_hours(hour, E["temp_day"]):
            lo, hi = lo - E["temp_diurnal"], hi - E["temp_diurnal"]
        if not (lo <= x <= hi):
            v.append("temp_band")
    elif profile == "ip_camera" and cap in FRAME_CAPS:
        lum = ans.get("luminance")
        if _is_num(lum) and in_hours(hour, E["cam_day"]) and float(lum) < E["cam_lum_thr"]:
            v.append("black_frame_daytime")
        fh = ans.get("value")
        fh = fh if isinstance(fh, str) else ""
        k = policy["frame_repeat_max"]
        win = state["frames"][-(k - 1):] + [fh] if k > 1 else [fh]
        if len(win) >= k and all(h == fh for h in win):
            v.append("static_frame")
    elif profile == "air_quality" and cap == "read_co2_voc":
        band = E["co2_occ"] if in_hours(hour, E["occ_hours"]) else E["co2_unocc"]
        if not (band[0] <= x <= band[1]):
            v.append("co2_context")
    elif profile == "smart_meter" and cap == "read_instantaneous_w":
        if in_hours(hour, E["meter_valley"]) and x > E["meter_day_mean_w"] * E["meter_night_ratio"]:
            v.append("night_load")
    elif profile == "industrial_valve" and cap == "micro_actuate":
        rt = ans.get("response_time_s")
        if _is_num(rt) and float(rt) > E["valve_rt_viol"]:
            v.append("actuation_slow")
        fb, sp = ans.get("feedback_pct"), prm.get("setpoint_pct")
        if _is_num(fb) and _is_num(sp) and abs(float(fb) - float(sp)) > E["valve_fb_tol"]:
            v.append("feedback_gap")
    # Règle générique v7 : grandeur bruitée figée sur K lectures identiques
    if cap in policy["value_caps"]:
        k = policy["freeze_repeat_max"]
        prev = state["values"].get(cap, [])
        if len(prev) >= k - 1 and all(p == x for p in prev[-(k - 1):]):
            v.append("frozen_value")
    return v


def cusum_step(policy, state, profile, cap, x, hist):
    """CUSUM bilatéral à référence gelée. Modifie state['cusum'][cap]."""
    if cap not in policy["value_caps"]:
        return {"active": False, "sp": 0.0, "sm": 0.0, "alarm": False}
    st = state["cusum"].setdefault(cap, {"frozen": False, "mu0": 0.0, "sigma0": 1.0,
                                         "sp": 0.0, "sm": 0.0})
    if not st["frozen"]:
        if hist["n"] >= policy["cusum_min"]:
            st["mu0"] = hist["mean"]
            key = f"{profile}/{cap}"
            sig_ttp = policy["ttp_values"][key][1] if key in policy["ttp_values"] \
                else policy["cusum_default_sigma"]
            st["sigma0"] = max(math.sqrt(hist["var"]), sig_ttp, 0.1)
            st["frozen"] = True
        else:
            return {"active": False, "sp": 0.0, "sm": 0.0, "alarm": False}
    K, H = policy["cusum_k"], policy["cusum_h"]
    z = (x - st["mu0"]) / st["sigma0"]
    st["sp"] = max(0.0, st["sp"] + z - K)
    st["sm"] = max(0.0, st["sm"] - z - K)
    alarm = st["sp"] > H or st["sm"] > H
    if alarm:
        st["sp"], st["sm"] = 0.0, 0.0
    st["sp"] = min(st["sp"], 2 * H)
    st["sm"] = min(st["sm"], 2 * H)
    return {"active": True, "sp": st["sp"], "sm": st["sm"], "alarm": alarm}


def f_function(policy, profile, cap, ans, prm):
    """prm = paramètres du challenge émis par l'Oracle (consigne commandée).
    La consigne fait foi depuis le challenge, jamais depuis la réponse."""
    tau = policy["ops"].get(profile, {}).get("tau_func", 1.0)
    if profile == "ip_camera":
        if cap == "pan_to":
            sp, pos = prm.get("setpoint_deg"), ans.get("position_deg")
            if _is_num(sp) and _is_num(pos):
                f = math.exp(-abs(float(pos) - float(sp)) / max(tau, 1e-6))
                return f, f < 0.3
        if cap == "motion_event" and _truthy(ans.get("injected")):
            return (1.0, False) if _truthy(ans.get("value")) else (0.05, True)
    if profile == "industrial_valve" and cap == "micro_actuate":
        sp, fb = prm.get("setpoint_pct"), ans.get("feedback_pct")
        if _is_num(sp) and _is_num(fb):
            f = math.exp(-abs(float(fb) - float(sp)) / max(tau, 1e-6))
            return f, f < 0.3
    if profile == "temperature_sensor" and cap == "self_test":
        v = ans["value"] if "value" in ans else ans.get("status")
        ok = (_is_num(v) and float(v) == 1.0) or v is True or v == "PASS"
        return (1.0, False) if ok else (0.05, True)
    if profile == "air_quality" and cap == "correlation_check":
        if ans.get("consistent") is False:
            return 0.10, True
        sc = _num(ans["score"], 0.9) if "score" in ans else 0.9
        return clamp(sc, 0.05, 1.0), sc < 0.3
    if profile == "smart_meter" and cap == "read_instantaneous_w":
        cum, w = ans.get("cumulative_kwh"), ans.get("value")
        if _is_num(cum) and _is_num(w):
            if float(cum) < policy["meter_cum_min_kwh"]:
                return 0.15, True
            return 0.95, False
    return 1.0, False


def f_health(policy, profile, ans, alarm):
    spec = policy["ops"].get(profile)
    h_hw, crit_hw = 1.0, False
    if spec is not None:
        m = spec["hw_metric"]
        if m in ans and _is_num(ans[m]):
            val = float(ans[m])
            lo, hi = spec["hw_nominal"]
            crit = spec["hw_critical"]
            if m == "tamper_flag":
                h_hw, crit_hw = (1.0, False) if val == 0 else (0.0, True)
            elif spec["hw_low_is_bad"]:
                if val < crit:
                    h_hw, crit_hw = 0.05, True
                elif val < lo:
                    h_hw = max(0.3, (val - crit) / max(lo - crit, 1e-6))
            else:
                if val >= crit:
                    h_hw, crit_hw = 0.05, True
                elif val > hi:
                    h_hw = max(0.3, 1.0 - (val - hi) / max(crit - hi, 1e-6))
    h_tr = 0.05 if alarm else 1.0
    return min(h_hw, h_tr), (crit_hw or alarm)


# ════════════════════════════════════════════════════════════════════════
# DÉCISION
# ════════════════════════════════════════════════════════════════════════

def trust_validity_s(policy, score, accepted):
    """Décroissement exponentiel Trust(t) = e^{-λ(t-t0)}·T(t0), λ = ln(1/θ)/SEI.
    Durée pendant laquelle la décision reste valable sans nouveau challenge :
    t* = SEI·ln(T/θ)/ln(1/θ) ≤ SEI (0 si la session est refusée)."""
    if not accepted:
        return 0.0
    th = policy["theta"]
    return round3(policy["sei_s"] * math.log(score / th) / math.log(1.0 / th))


def decide(obs: dict, state: dict, policy: dict, registry: dict):
    """Décision pure. Ne modifie pas `state` : renvoie (decision, new_state)."""
    st = copy.deepcopy(state)
    dev = obs["device_id"]
    reg = registry[dev]
    profile, cap, zone = obs["profile"], obs["cap_id"], obs["zone"]
    hour = int(obs["ctx_hour"])
    zp = policy["zones"][zone]

    raw = obs["answer_raw"].encode()
    sig_ok = verify_ed25519(reg["pubkey"], raw, obs["answer_sig"])
    ping_ok = verify_ed25519(reg["pubkey"], pong_message(dev, obs["ping_nonce"]), obs["pong_sig"])
    ans = json.loads(obs["answer_raw"])
    if not isinstance(ans, dict):
        ans = {}
    prm = json.loads(obs["params"])
    if not isinstance(prm, dict):
        prm = {}
    nonce = prm.get("nonce", "")
    nonce_ok = isinstance(ans.get("nonce"), str) and ans.get("nonce") == nonce

    hist = _cap_entry(st, policy, profile, cap)
    x = extract_observed(ans)

    ctx = gamma_context(policy, st, profile, cap, ans, prm, x, hour)
    tr = cusum_step(policy, st, profile, cap, x, hist)

    t_i = t_identity(sig_ok, nonce_ok, cap, ans, nonce)
    t_b, z = t_behaviour(policy, profile, cap, x, hist)
    ch = ans.get("catalog_hash")
    t_d = 0.90 if (isinstance(ch, str) and ch == reg["catalog_hash"]) else 0.50
    t_l = t_link(policy, float(obs["net_rtt_ms"]), ping_ok)
    t_w = t_will(obs["will_status"])

    ff, crit_f = f_function(policy, profile, cap, ans, prm)
    if float(obs["latency_ms"]) > policy["latency_slow_ms"]:
        ff = min(ff, 0.5)
    fc, crit_c = (0.15, True) if ctx else (1.0, False)
    fh, crit_h = f_health(policy, profile, ans, tr["alarm"])
    e = policy["eps_floor"]
    t_o = (max(ff, e) * max(fc, e) * max(fh, e)) ** (1.0 / 3.0)
    critical = crit_f or crit_c or crit_h

    w = policy["weights"]
    score_raw = round3(w[0] * t_i + w[1] * t_b + w[2] * t_o + w[3] * t_d + w[4] * t_l + w[5] * t_w)

    veto_ops = bool(zp["veto"] and critical)
    veto_link = (not ping_ok) or (float(obs["net_rtt_ms"]) >
                                  policy["net_rtt_ref_ms"] + policy["veto_z"] * policy["net_rtt_sigma_ms"])
    pen = 1.0
    if ctx:
        pen = min(pen, zp["context_penalty"])
    if tr["alarm"] and zp["trend_on"]:
        pen = min(pen, zp["trend_penalty"])
    score = round3(score_raw * pen) if not veto_ops else score_raw
    accepted = (score >= policy["theta"]) and not veto_ops and not veto_link
    anomaly = (z > 2.0) or (t_i < 0.5) or critical or veto_link

    # ── mise à jour de l'état ────────────────────────────────────────────
    hist["tests"] += 1
    hist["last_session"] = st["n_sessions"]
    if anomaly:
        hist["anom"] += 1
    else:
        hist["succ"] += 1
    if cap in policy["value_caps"] and accepted and not anomaly:
        n = hist["n"]
        if n == 0:
            hist["mean"] = x
        else:
            m = (n * hist["mean"] + x) / (n + 1)
            hist["var"] = max((n * hist["var"] + (x - m) ** 2) / (n + 1), 0.01)
            hist["mean"] = m
        hist["n"] = n + 1
    if cap in policy["value_caps"]:
        vals = st["values"].setdefault(cap, [])
        vals.append(x)
        del vals[:-8]
    if profile == "ip_camera" and cap in FRAME_CAPS:
        frame_h = ans.get("value")
        st["frames"].append(frame_h if isinstance(frame_h, str) else "")
        del st["frames"][:-8]
    st["n_sessions"] += 1

    decision = {
        "session_id": obs["session_id"], "device_id": dev, "cap_id": cap, "zone": zone,
        "sig_ok": sig_ok, "ping_ok": ping_ok, "nonce_ok": nonce_ok,
        "T_I": round3(t_i), "T_B": round3(t_b), "T_O": round3(t_o), "T_D": round3(t_d),
        "T_L": round3(t_l), "T_W": round3(t_w),
        "f_func": round3(ff), "f_ctx": round3(fc), "f_health": round3(fh),
        "z": round3(z), "observed": x, "ctx": ctx,
        "cusum_alarm": tr["alarm"], "critical": critical,
        "score_raw": score_raw, "penalty": pen, "score": score,
        "veto_ops": veto_ops, "veto_link": veto_link,
        "accepted": accepted, "anomaly": anomaly,
        "validity_s": trust_validity_s(policy, score, accepted),
        "policy_hash": policy_hash(policy),
    }
    return decision, st


DIGEST_FLOATS = ["T_I", "T_B", "T_O", "T_D", "T_L", "T_W", "score_raw", "penalty", "score",
                 "validity_s"]
DIGEST_BOOLS = ["sig_ok", "ping_ok", "nonce_ok", "veto_ops", "veto_link",
                "accepted", "anomaly", "cusum_alarm"]


def decision_canonical(d: dict) -> str:
    """Forme canonique (indépendante du langage) de ce que les validateurs
    doivent retrouver à l'identique : flottants à 3 décimales, booléens 0/1."""
    parts = [d["session_id"], d["device_id"], d["cap_id"], d["zone"]]
    parts += ["%.3f" % d[k] for k in DIGEST_FLOATS]
    parts += ["1" if d[k] else "0" for k in DIGEST_BOOLS]
    parts += [",".join(d["ctx"]), d["policy_hash"]]
    return "|".join(parts)


def decision_digest(d: dict) -> str:
    return hashlib.sha256(decision_canonical(d).encode()).hexdigest()


if __name__ == "__main__":
    import sys
    calib = json.load(open(sys.argv[1]))
    pol = build_policy(calib)
    out = sys.argv[2] if len(sys.argv) > 2 else "policy_v7.json"
    open(out, "wb").write(policy_bytes(pol))
    print(f"policy -> {out}  sha256={policy_hash(pol)}")
