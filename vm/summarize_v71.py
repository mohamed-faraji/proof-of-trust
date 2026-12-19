"""summarize_v71.py — résumé des mesures VM v7.1 (python3 standard, sans pandas).
Usage : python3 summarize_v71.py ~/pot-poc/results_v71"""
import csv, glob, os, statistics as st, sys
from collections import Counter

D = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/pot-poc/results_v71")

def rd(p):
    with open(p, newline="") as f:
        return list(csv.DictReader(f))

def q(vals, p):
    v = sorted(float(x) for x in vals if x not in ("", None))
    if not v:
        return float("nan")
    k = (len(v) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)

def fmt(vals):
    return f"{q(vals, .5):8.1f} {q(vals, .95):8.1f}"

print(f"Dossier : {D}\n")
print("Côté device (sessions hors warm-up) — médiane / p95 en ms")
print(f"{'fichier':16s} {'n':>4s} {'prouvé%':>8s} {'TIMEOUT':>7s} {'1re décision':>17s} {'statut final':>17s}")
lat = {}
dev_files = [p for p in glob.glob(f"{D}/l*_*.csv") if not p.endswith(".metrics.csv")
             and os.path.basename(p).startswith(("lat_", "load_"))]
order = lambda p: (os.path.basename(p).startswith("load_"),
                   int(os.path.basename(p)[5:-4]) if os.path.basename(p)[5:-4].isdigit() else 0, p)
for p in sorted(dev_files, key=order):
    rows = [r for r in rd(p) if r.get("warmup", "0") == "0"]
    name = os.path.basename(p)[:-4]
    lat[name] = {r["session_id"] for r in rows}
    n = len(rows)
    ok = sum(r["final"] in ("CONFIRMED", "DENIED_CONFIRMED") for r in rows)
    to = sum(r["final"] == "TIMEOUT" for r in rows)
    print(f"{name:16s} {n:4d} {100*ok/max(n,1):8.1f} {to:7d} {fmt([r['t_first_ms'] for r in rows])} "
          f"{fmt([r['t_final_ms'] for r in rows])}")

print("\nCôté Oracle (mêmes sessions) — médiane / p95 en ms")
keys = [("t_ping_ms", "ping"), ("t_ledger_read_ms", "lecture 2 pairs"), ("t_decide_ms", "décision"),
        ("t_to_decision_ms", "jusqu'à décision"), ("t_endorse_ms", "endossement"),
        ("t_order_commit_ms", "ordre+commit"), ("t_commit_ms", "preuve totale"), ("net_rtt_ms", "RTT mesuré")]
for name, sids in lat.items():
    mp = f"{D}/{name}.metrics.csv"
    if not os.path.exists(mp):
        continue
    m = [r for r in rd(mp) if r["session_id"] in sids]
    if not m:
        continue
    veto = sum(r.get("veto_link") == "True" for r in m)
    st_c = Counter(r["status"] for r in m)
    print(f"-- {name}  (n={len(m)}, veto transport {veto}, statuts {dict(st_c)})")
    for k, lab in keys:
        vals = [r.get(k, "") for r in m]
        if any(v not in ("", None) for v in vals):
            print(f"   {lab:18s} {fmt(vals)}")

print("\nFonctionnels — statuts finals côté Oracle")
for name in ("relay", "function_fault", "compromised", "endorser_down", "lying"):
    mp = f"{D}/{name}.metrics.csv"
    if os.path.exists(mp):
        m = rd(mp)
        errs = Counter((r.get("commit_error") or "")[:50] for r in m if r.get("commit_error"))
        print(f"{name:15s} {dict(Counter(r['status'] for r in m))}  erreurs={dict(errs)}")
ed = f"{D}/endorser_down.csv"
if os.path.exists(ed):
    rows = rd(ed)
    print(f"endosseur absent, côté device : {dict(Counter(r['final'] for r in rows))}, "
          f"statut final médian {q([r['t_final_ms'] for r in rows], .5):.0f} ms")
