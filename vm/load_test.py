"""load_test.py — charge concurrente : K devices simulés, S sessions mesurées chacun.
Chaque session force un nouveau challenge (pas de GRANTED_CACHED) : décision locale
puis recalcul par les deux pairs Fabric. Les W premières sessions de chaque device
(historique vide, T_B = 0,70) sont marquées warmup=1.
Mesure côté device : temps jusqu'à la 1re décision (chemin rapide) et jusqu'au statut final.
Usage : python3 load_test.py --devices 10 --sessions 5 --warmup 2 --out load_10.csv"""
import argparse, csv, multiprocessing as mp, os, random, sys, threading, time
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)                                   # paquet PC : tout dans un dossier
sys.path.insert(0, os.path.join(_HERE, "..", "oracle"))     # arborescence pot_v7
from multi_profile_simulator_v7 import MqttDevice

PROFILES = [("temperature_sensor", "SLT1"), ("ip_camera", "SLT2"), ("air_quality", "SLT2"),
            ("smart_meter", "SLT2"), ("industrial_valve", "SLT3")]
PROVEN = ("CONFIRMED", "DENIED_CONFIRMED")

def worker(i, a, rows, lock, tag):
    prof, zone = PROFILES[i % len(PROFILES)]
    time.sleep(i * a.stagger_ms / 1000)                    # démarrage étalé
    d = MqttDevice(prof, a.mode, zone=zone, hour=12, suffix=f"{tag}-{i}", seed=1000 + i)
    d.force = not a.allow_cache
    d.start()
    if not getattr(d, "connected", True):
        print(f"[{d.device_id}] ATTENTION : pas connecté au broker MQTT")
    rnd = random.Random(i)
    for s in range(a.warmup + a.sessions):
        t0 = time.time()
        sid, dec, msgs = d.run_session(timeout=a.timeout)
        t_end = time.time()
        first = msgs[0] if msgs else None
        with lock:
            rows.append({"devices": a.devices, "device": d.device_id, "profile": prof, "zone": zone,
                         "session": s, "warmup": int(s < a.warmup), "session_id": sid,
                         "first": first["decision"] if first else "TIMEOUT",
                         "final": dec.get("decision") if dec else "TIMEOUT",
                         "t_first_ms": round((first["_rx"] - t0) * 1000, 1) if first else "",
                         "t_final_ms": round((t_end - t0) * 1000, 1),
                         "reason": (dec or {}).get("reason", "")[:80]})
        if a.think_ms:
            time.sleep(rnd.uniform(0.5, 1.5) * a.think_ms / 1000)
    d.stop()

def run_chunk(idx, a, tag):
    """Un processus : un fil par device de idx (évite le verrou global de Python
    quand des dizaines de devices signent et répondent en même temps)."""
    rows, lock = [], threading.Lock()
    th = [threading.Thread(target=worker, args=(i, a, rows, lock, tag)) for i in idx]
    [t.start() for t in th]; [t.join() for t in th]
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--devices", type=int, default=1)
    ap.add_argument("--sessions", type=int, default=5)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--mode", default="nominal")
    ap.add_argument("--timeout", type=float, default=40)
    ap.add_argument("--stagger-ms", type=float, default=100)
    ap.add_argument("--think-ms", type=float, default=0)
    ap.add_argument("--allow-cache", action="store_true", help="ne pas forcer le challenge")
    ap.add_argument("--tag", default="")
    ap.add_argument("--procs", type=int, default=1, help="processus générateurs (devices répartis)")
    ap.add_argument("--out", default="load.csv")
    a = ap.parse_args()
    tag = a.tag or f"L{a.devices}"
    t0 = time.time()
    P = max(1, min(a.procs, a.devices))
    if P == 1:
        rows = run_chunk(list(range(a.devices)), a, tag)
    else:
        chunks = [list(range(a.devices))[k::P] for k in range(P)]
        with mp.Pool(P) as pool:
            rows = [r for part in pool.starmap(run_chunk, [(c, a, tag) for c in chunks]) for r in part]
    dur = time.time() - t0
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    meas = [r for r in rows if not r["warmup"]]
    ok = sum(r["final"] in PROVEN for r in meas)
    to = sum(r["final"] == "TIMEOUT" for r in meas)
    print(f"{len(meas)} sessions mesurées (+{len(rows)-len(meas)} warm-up) en {dur:.1f}s — "
          f"prouvées par le ledger {ok}, TIMEOUT {to}, débit {len(rows)/dur:.2f} sessions/s — {a.out}")

if __name__ == "__main__":
    main()
