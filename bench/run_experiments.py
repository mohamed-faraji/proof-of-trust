"""
run_experiments.py — PoT v7 : les expériences du papier, depuis le banc de rejeu.

  E_main   PoT (sélection adaptée à la zone), 8 cellules × 10 modes × 40 appareils
           (relais 150 ms). Appareils 0–19 = développement, 20–39 = test.
  E_sel    Sélection du challenge, À NOMBRE DE SONDES ÉGAL (1 challenge/session) :
           pot, ig (rotation IG), directed (essentielles), fixed (priorité statique),
           random (uniforme), liveness (vivacité seule). Mêmes graines (apparié).
  E_relay  Relais de 0 à 300 ms ajoutés à chaque échange.

Chaque appareil : 10 sessions nominales d'enrôlement puis 8 sessions dans le mode.
Une ligne par session dans sessions_<exp>.csv.gz.
"""
import csv
import gzip
import json
import os
import sys
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "oracle"))
import pot_replay_bench as B  # noqa: E402

MODES_ALL = ["nominal", "compromised", "relay", "function_fault", "health_degraded",
             "context_violation", "drift", "kr_frozen", "kr_replay", "kr_mimic"]
MODES_SEL = ["nominal", "function_fault", "health_degraded", "context_violation", "drift",
             "kr_frozen", "kr_replay", "kr_mimic"]
STRATS = ["pot", "ig", "directed", "fixed", "random", "liveness"]
RELAYS = [0, 5, 10, 20, 30, 50, 75, 100, 125, 150, 200, 300]

_POL = _TIM = None


def _init(policy_path, metrics_path):
    global _POL, _TIM
    _POL = json.load(open(policy_path))
    _TIM = B.load_timing(metrics_path)


def _job(args):
    exp, strat, prof, zone, mode, ui, relay = args
    rows, _ = B.run_unit(exp, strat, prof, zone, mode, ui, _POL, _TIM,
                         relay_ms=relay, base_seed=2027)
    return rows


def jobs(exp, units=40):
    out = []
    if exp == "main":
        for prof, zone in B.CELLS:
            for m in MODES_ALL:
                for ui in range(units):
                    out.append(("main", "pot", prof, zone, m, ui, 150.0 if m == "relay" else 0.0))
    elif exp == "sel":
        for s in STRATS:
            for prof, zone in B.CELLS:
                for m in MODES_SEL:
                    for ui in range(units):
                        out.append(("sel", s, prof, zone, m, ui, 0.0))
    elif exp == "relay":
        for d in RELAYS:
            for prof, zone in B.CELLS:
                for ui in range(20, 40):          # appareils réservés au test
                    out.append(("relay", "pot", prof, zone, "relay", ui, float(d)))
    return out


def run(exp, policy_path, metrics_path, out_path, procs=2, units=40):
    js = jobs(exp, units)
    n = 0
    with Pool(procs, initializer=_init, initargs=(policy_path, metrics_path)) as pool, \
            gzip.open(out_path, "wt", newline="") as f:
        w = csv.DictWriter(f, fieldnames=B.ROW_KEYS, extrasaction="ignore")
        w.writeheader()
        for rows in pool.imap(_job, js, chunksize=8):
            w.writerows(rows)
            n += len(rows)
    return n
