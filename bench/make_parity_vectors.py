"""Génère les vecteurs de parité Go/Python : toutes cellules, tous modes,
toutes stratégies, relais de 0 à 300 ms. Chaque ligne = (observation, état
avant, enregistrement, décision Python, état après, forme canonique)."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "..", "oracle"))
import pot_replay_bench as B

MODES = ["nominal", "compromised", "relay", "function_fault", "health_degraded",
         "context_violation", "drift", "kr_frozen", "kr_replay", "kr_mimic"]
STRATS = ["pot", "ig", "directed", "fixed", "random", "liveness"]

def main(out, metrics, units=2):
    pol = json.load(open(os.path.join(HERE, "..", "oracle", "policy_v7.json")))
    tim = B.load_timing(metrics)
    n = 0
    with open(out, "w") as f:
        for strat in STRATS:
            for prof, zone in B.CELLS:
                for m in MODES:
                    for ui in range(units):
                        rec = []
                        relay = [5, 50, 120, 300][ui % 4] if m == "relay" else 0.0
                        B.run_unit("parity", strat, prof, zone, m, ui, pol, tim,
                                   relay_ms=relay, base_seed=777, record=rec)
                        for r in rec:
                            f.write(json.dumps(r, sort_keys=True) + "\n"); n += 1
    print(f"{n} vecteurs -> {out}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 2)
