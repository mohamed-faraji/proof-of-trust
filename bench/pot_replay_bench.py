"""
pot_replay_bench.py — PoT v7 : banc de rejeu sans MQTT ni Fabric.

Rejoue des sessions complètes (sélection du challenge -> réponse signée du
device -> ping signé -> décision `pot_core.decide`) pour des milliers
d'appareils simulés, chacun avec son propre historique et sa graine.

Le temps réseau n'est pas inventé : (net_rtt, latence) sont tirés, par paires,
dans les 288 sessions non-relais mesurées sur la VM Fabric/EMQX (campagne v6).
Un relais ajoute un délai D à CHAQUE échange (ping et challenge).

Sorties : une ligne par session (CSV), et des vecteurs de parité Go/Python.
"""

import csv
import hashlib
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "oracle"))

import pot_core as C          # noqa: E402
import pot_devices as D       # noqa: E402

# Cellules (profil, zone) de la campagne v6, reprises à l'identique
CELLS = [("temperature_sensor", "SLT1"), ("temperature_sensor", "SLT3"),
         ("ip_camera", "SLT2"), ("ip_camera", "SLT4"),
         ("air_quality", "SLT2"), ("smart_meter", "SLT2"),
         ("industrial_valve", "SLT3"), ("industrial_valve", "SLT4")]

# Heure de contexte par (profil, mode) : comme la campagne v6
NIGHT_CTX = {("air_quality", "context_violation"), ("smart_meter", "context_violation")}
HOUR_DAY, HOUR_NIGHT = 12, 3

LIVENESS = {"temperature_sensor": "liveness_check", "ip_camera": "liveness_nonce",
            "air_quality": "liveness_check", "smart_meter": "signed_meter_read",  # pas de liveness au catalogue du compteur : lecture signée au nonce
            "industrial_valve": "liveness_check"}


def load_timing(metrics_path):
    s = json.load(open(metrics_path))
    return [(x["net_rtt_ms"], x["latency_ms"]) for x in s
            if x["mode"] not in ("relay", "compromised")]


def make_params(cap, rng):
    p = {"nonce": "%032x" % rng.getrandbits(128)}
    if cap == "pan_to":
        p["setpoint_deg"] = float(10 * rng.randrange(36))
    if cap == "micro_actuate":
        p["setpoint_pct"] = float(rng.randrange(20, 81))
    return p


def select(strategy, state, policy, profile, zone, catalog, seed, rng):
    if strategy in ("pot", "ig", "directed"):
        cap, ig, mode = C.propose_challenge(state, policy, profile, zone, catalog,
                                            seed, strategy=strategy)
        return cap, mode
    if strategy == "fixed":                     # priorité statique (catalogue seul)
        sc = sorted(((c, 0.9 * float(v["variance"])) for c, v in catalog.items()
                     if float(v["cost"]) <= 3.5), key=lambda t: (-t[1], t[0]))
        return sc[0][0], "fixed"
    if strategy == "random":
        caps = sorted(c for c, v in catalog.items() if float(v["cost"]) <= 3.5)
        return caps[rng.randrange(len(caps))], "random"
    if strategy == "liveness":
        return LIVENESS[profile], "liveness"
    raise ValueError(strategy)


class Unit:
    """Un appareil enrôlé : clé, catalogue, état (copie du ledger)."""

    def __init__(self, profile, zone, tag, seed):
        self.profile, self.zone = profile, zone
        self.device_id = f"{D.PROFILES[profile]['device_prefix']}-{tag}"
        # Flux aléatoires séparés : la stratégie de sélection ne perturbe ni les
        # temps réseau ni les paramètres -> comparaisons réellement appariées.
        self.rng = random.Random(seed)                 # paramètres du challenge, nonces
        self.rng_t = random.Random(seed ^ 0x7111E)     # temps réseau (rééchantillonnés)
        self.rng_s = random.Random(seed ^ 0x5E1EC7)    # stratégie « random »
        self.dev = D.Device(profile, self.device_id, random.Random(seed ^ 0x5EED))
        self.state = C.new_state(self.device_id)
        self.registry = {self.device_id: {"pubkey": D.public_key_hex(self.device_id),
                                          "catalog_hash": D.catalog_hash(profile)}}
        self.k = 0


def run_session(u, mode, policy, timing, strategy="pot", relay_ms=0.0,
                hour=None, record=None):
    rng = u.rng
    cat = D.PROFILES[u.profile]["catalog"]
    sid = f"S-{u.device_id}-{u.k:04d}"
    cap, sel_mode = select(strategy, u.state, policy, u.profile, u.zone, cat, sid, u.rng_s)
    prm = make_params(cap, rng)
    dev_mode = "nominal" if mode == "relay" else mode
    raw, sig = u.dev.respond(cap, prm, dev_mode)
    ping_nonce = "%016x" % rng.getrandbits(64)
    pong = u.dev.pong(ping_nonce, dev_mode)
    rtt, lat = timing[u.rng_t.randrange(len(timing))]
    add = relay_ms if mode == "relay" else 0.0
    if hour is None:
        hour = HOUR_NIGHT if (u.profile, mode) in NIGHT_CTX else HOUR_DAY
    obs = {"v": 7, "session_id": sid, "device_id": u.device_id, "profile": u.profile,
           "zone": u.zone, "ctx_hour": hour, "cap_id": cap,
           "params": json.dumps(prm, sort_keys=True),
           "answer_raw": raw, "answer_sig": sig,
           "ping_nonce": ping_nonce, "pong_sig": pong,
           "net_rtt_ms": round(rtt + add, 1), "latency_ms": round(lat + add, 1),
           "will_status": "clean"}
    pre = u.state
    dec, post = C.decide(obs, pre, policy, u.registry)
    if record is not None:
        record.append({"obs": obs, "pre": pre, "registry": u.registry[u.device_id],
                       "decision": dec, "post": post,
                       "canonical": C.decision_canonical(dec),
                       "selection": {"strategy": strategy, "cap": cap, "seed": sid,
                                     "catalog": cat}})
    u.state = post
    u.k += 1
    dec["selection"] = sel_mode
    dec["net_rtt_ms"] = obs["net_rtt_ms"]
    dec["latency_ms"] = obs["latency_ms"]
    return dec


def auth_ping_accept(dec, policy):
    """Référence « authentification + présence » : signature, nonce, pong
    signé et RTT sous le seuil de veto. Pas de vérification du contenu."""
    return bool(dec["sig_ok"] and dec["nonce_ok"] and dec["ping_ok"] and not dec["veto_link"])


ROW_KEYS = ["exp", "strategy", "profile", "zone", "mode", "unit", "phase", "k",
            "relay_ms", "cap_id", "selection", "sig_ok", "ping_ok", "nonce_ok",
            "T_I", "T_B", "T_O", "T_D", "T_L", "T_W", "f_func", "f_ctx", "f_health",
            "z", "observed", "ctx", "cusum_alarm", "critical", "score_raw", "penalty",
            "score", "veto_ops", "veto_link", "accepted", "anomaly", "auth_ping_accept",
            "net_rtt_ms", "latency_ms"]


def run_unit(exp, strategy, profile, zone, mode, unit_idx, policy, timing,
             warmup=10, test=8, relay_ms=0.0, base_seed=0, record=None):
    tag = f"{zone}-{mode}-{unit_idx}"      # identique pour toutes les stratégies
    seed = int(hashlib.sha256(f"{base_seed}|{profile}|{zone}|{mode}|{unit_idx}".encode())
               .hexdigest()[:12], 16)
    # La graine ne dépend PAS de la stratégie : comparaisons appariées.
    u = Unit(profile, zone, tag.replace("|", "-"), seed)
    rows = []
    for phase, n, m in (("warmup", warmup, "nominal"), ("test", test, mode)):
        for k in range(n):
            dec = run_session(u, m, policy, timing, strategy=strategy,
                              relay_ms=relay_ms, record=record)
            row = {"exp": exp, "strategy": strategy, "profile": profile, "zone": zone,
                   "mode": mode, "unit": unit_idx, "phase": phase, "k": k,
                   "relay_ms": relay_ms if m == "relay" else 0.0,
                   "auth_ping_accept": auth_ping_accept(dec, policy)}
            for key in ROW_KEYS:
                if key not in row and key in dec:
                    v = dec[key]
                    row[key] = "+".join(v) if isinstance(v, list) else v
            rows.append(row)
    return rows, u


def write_rows(path, rows):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=ROW_KEYS,
                           extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerows(rows)
