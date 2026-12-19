#!/usr/bin/env bash
# vm_phase2.sh — PoT v7.1, phase 2 : latence locale après BatchTimeout, puis Oracle
# en attente pendant que le PC Windows génère la charge (devices hors de la VM).
# Lancement (PuTTY) : bash ~/pot-poc/pot_v7/vm/vm_phase2.sh 2>&1 | tee ~/pot-poc/results_v72_run.log
set -uo pipefail
POT=$HOME/pot-poc; V7=$POT/pot_v7; OUT=$POT/results_v72; mkdir -p "$OUT"
. "$POT/fabric_env.sh"
RUN=$(date +%H%M); PAT=multi_profile_oracle_v7.py
cleanup() { pkill -f "$PAT" 2>/dev/null; [ -f "$OUT/potgw.pid" ] && kill "$(cat "$OUT/potgw.pid")" 2>/dev/null; }
trap cleanup EXIT
pkill -f "$PAT" 2>/dev/null; sleep 2
pgrep -f "$PAT" >/dev/null && { echo "ARRÊT : un Oracle tourne encore"; exit 1; }
{ nproc; free -m | head -2; } > "$OUT/env.txt"

( cd "$V7/gateway" && GOFLAGS=-mod=vendor GOPROXY=off go build -o "$POT/potgw" . ) > "$OUT/potgw_build.log" 2>&1 \
  || { echo "ECHEC compilation potgw"; tail -5 "$OUT/potgw_build.log"; exit 1; }
"$POT/potgw" >> "$OUT/potgw.log" 2>&1 & echo $! > "$OUT/potgw.pid"
for _ in $(seq 1 20); do curl -sf http://127.0.0.1:7071/health >/dev/null && break; sleep 0.5; done

start_oracle() {
  local name=$1; shift
  pkill -f "$PAT" 2>/dev/null; sleep 2
  ( cd "$V7/oracle" && exec env POT_FABRIC=gateway POT_METRICS="$OUT/$name.metrics.csv" "$@" \
      python3 -u "$PAT" ) > "$OUT/$name.oracle.log" 2>&1 &
  sleep 3
  [ "$(pgrep -fc "$PAT")" = "1" ] || { echo "ARRÊT : nombre d'Oracles différent de 1"; exit 1; }
}

echo "== A. Latence 1 device sur la VM (30 sessions)"
start_oracle lat_gw_bt
python3 "$V7/vm/load_test.py" --devices 1 --sessions 30 --warmup 2 --tag B1-$RUN --out "$OUT/lat_gw_bt.csv"

echo "== B. Oracle prêt pour la charge depuis le PC (devices hors VM)"
start_oracle remote
echo "   >>> Lance maintenant run_pc_load.bat sur le PC Windows."
echo "   >>> Quand il affiche « Terminé », reviens ici et appuie sur Entrée."
read -r _
pkill -f "$PAT"; sleep 1
echo "== Terminé. Dossier à renvoyer : $OUT"
ls -la "$OUT"
