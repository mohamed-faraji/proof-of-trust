#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
# vm_e2e_test.sh — PoT v7.1 : mesures de bout en bout sur la VM (Fabric + EMQX)
#
# Nouveautés v7.1 (après le run du 18/12) :
#  - accès au ledger par potgw (Go, Fabric Gateway, connexions gRPC permanentes)
#    au lieu d'un processus `peer` par appel ;
#  - un Oracle neuf par étape, arrêt vérifié (plus d'Oracle orphelin) ;
#  - test de charge : challenge forcé à chaque session, warm-up marqué ;
#  - SKIP_DEPLOY=1 (défaut) : le chaincode potcc 7.0 déjà déployé est réutilisé ;
#  - comparaison CLI `peer` vs potgw sur 1 device.
#
# Lancement :  bash ~/pot-poc/pot_v7/vm/vm_e2e_test.sh
#   (re-déploiement éventuel : SKIP_DEPLOY=0 CCS=<séquence+1> bash ...)
# Résultats : ~/pot-poc/results_v71/  (aucun secret dedans) + résumé à l'écran.
# ═══════════════════════════════════════════════════════════════════════════
set -uo pipefail
POT=$HOME/pot-poc
V7=$POT/pot_v7
OUT=$POT/results_v71
TN=$HOME/fabric-samples/test-network
SKIP_DEPLOY=${SKIP_DEPLOY:-1}
RUN=${RUN:-$(date +%H%M)}           # suffixe des devices : état neuf à chaque run
mkdir -p "$OUT"
. "$POT/fabric_env.sh"
ORACLE_PAT=multi_profile_oracle_v7.py

cleanup() {
  pkill -f "$ORACLE_PAT" 2>/dev/null
  [ -f "$OUT/potgw.pid" ] && kill "$(cat "$OUT/potgw.pid")" 2>/dev/null
  docker start peer0.org2.example.com >/dev/null 2>&1
}
trap cleanup EXIT

echo "== 0. Environnement" | tee "$OUT/env.txt"
{ peer version | head -3; go version; python3 --version; nproc; free -m | head -2;
  docker ps --format '{{.Names}} {{.Image}}' | grep -E 'peer|orderer|emqx' || true; } >> "$OUT/env.txt" 2>&1
echo "RUN=$RUN" >> "$OUT/env.txt"

# Aucun Oracle ne doit tourner avant de commencer
pkill -f "$ORACLE_PAT" 2>/dev/null; sleep 2
if pgrep -f "$ORACLE_PAT" >/dev/null; then echo "ARRÊT : un Oracle tourne encore (pgrep -af $ORACLE_PAT)"; exit 1; fi

if [ "$SKIP_DEPLOY" = "0" ]; then
  CCS=${CCS:?indiquer CCS = séquence actuelle + 1}
  echo "== 1. Parité Go/Python"
  ( cd "$V7/chaincode" && go mod tidy >/dev/null 2>&1 && go test ./potcore/ -v 2>&1 | tail -8 ) | tee "$OUT/go_test.txt"
  echo "== 2. Déploiement potcc 7.0 séquence $CCS"
  BUILD=$POT/potcc_v7_build
  rm -rf "$BUILD" && mkdir -p "$BUILD/potcore"
  cp "$V7/chaincode/go.mod" "$V7/chaincode/main.go" "$BUILD/"
  cp "$V7/chaincode/potcore/decide.go" "$BUILD/potcore/"
  ( cd "$BUILD" && go mod tidy >/dev/null 2>&1 && go build ./... ) || { echo "ECHEC compilation"; exit 1; }
  ( cd "$TN" && ./network.sh deployCC -c potchannel -ccn potcc -ccp "$BUILD" -ccl go \
      -ccv 7.0 -ccs "$CCS" -ccep "AND('Org1MSP.peer','Org2MSP.peer')" ) > "$OUT/deploy.log" 2>&1
  grep -q "Chaincode definition committed" "$OUT/deploy.log" || { echo "ECHEC déploiement"; exit 1; }
else
  echo "== 1-3. Déploiement sauté (SKIP_DEPLOY=1) — chaincode installé :"
  peer lifecycle chaincode querycommitted -C potchannel -n potcc 2>&1 | grep -i version | tee "$OUT/chaincode.txt"
fi

echo "== 4. Construction et démarrage de potgw (Fabric Gateway)"
( cd "$V7/gateway" && GOFLAGS=-mod=vendor GOPROXY=off go build -o "$POT/potgw" . ) > "$OUT/potgw_build.log" 2>&1 \
  || { echo "ECHEC compilation potgw : voir $OUT/potgw_build.log"; tail -5 "$OUT/potgw_build.log"; exit 1; }
start_potgw() {
  [ -f "$OUT/potgw.pid" ] && kill "$(cat "$OUT/potgw.pid")" 2>/dev/null; sleep 1
  "$POT/potgw" >> "$OUT/potgw.log" 2>&1 &
  echo $! > "$OUT/potgw.pid"
  for _ in $(seq 1 20); do curl -sf http://127.0.0.1:7071/health >/dev/null && return 0; sleep 0.5; done
  echo "ECHEC démarrage potgw : voir $OUT/potgw.log"; tail -5 "$OUT/potgw.log"; exit 1
}
start_potgw
R=$(curl -s -XPOST http://127.0.0.1:7071/evaluate -d '{"org":"org2","fn":"GetDeviceState","args":["DEVICE-INEXISTANT"]}')
echo "   test lecture org2 : ${R:0:160}"

# start_oracle <nom> [VAR=valeur ...] — un Oracle neuf, vérifié unique
start_oracle() {
  local name=$1; shift
  stop_oracle
  ( cd "$V7/oracle" && exec env POT_FABRIC=gateway POT_METRICS="$OUT/$name.metrics.csv" "$@" \
      python3 -u "$ORACLE_PAT" ) > "$OUT/$name.oracle.log" 2>&1 &
  echo $! > "$OUT/oracle.pid"
  sleep 3
  local n; n=$(pgrep -fc "$ORACLE_PAT")
  [ "$n" = "1" ] || { echo "ARRÊT : $n Oracles en marche au lieu de 1"; exit 1; }
}
stop_oracle() {
  pkill -f "$ORACLE_PAT" 2>/dev/null
  for _ in $(seq 1 20); do pgrep -f "$ORACLE_PAT" >/dev/null || return 0; sleep 0.5; done
  pkill -9 -f "$ORACLE_PAT" 2>/dev/null; sleep 1
}
LT="python3 $V7/vm/load_test.py"
SIM="python3 $V7/oracle/multi_profile_simulator_v7.py"

echo "== 5. Latence 1 device : potgw (30 sessions) puis CLI peer (10 sessions)"
start_oracle lat_gw
$LT --devices 1 --sessions 30 --warmup 2 --tag G1-$RUN --out "$OUT/lat_gw.csv"
start_oracle lat_cli POT_FABRIC=peer
$LT --devices 1 --sessions 10 --warmup 2 --tag C1-$RUN --out "$OUT/lat_cli.csv"

echo "== 6. Charge : 5, 10, 25, 50 devices (5 sessions mesurées + 2 warm-up chacun)"
for K in 5 10 25 50; do
  start_oracle "load_$K"
  $LT --devices $K --sessions 5 --warmup 2 --tag L$K-$RUN --out "$OUT/load_$K.csv"
  sleep 5
done

echo "== 7. Fonctionnels (Oracle neuf pour chacun)"
start_oracle relay
( cd "$V7/oracle" && $SIM industrial_valve relay --zone SLT3 --relay-ms 150 --suffix rl$RUN --units 3 --seed 11 --force )
start_oracle function_fault
( cd "$V7/oracle" && $SIM industrial_valve function_fault --zone SLT3 --suffix ff$RUN --units 3 --seed 12 --force )
start_oracle compromised
( cd "$V7/oracle" && $SIM ip_camera compromised --zone SLT2 --suffix cp$RUN --units 3 --seed 13 --force )

echo "== 8. Endosseur absent (peer0.org2 arrêté) -> REVOKED / DENIED_UNPROVEN attendus"
start_oracle endorser_down
docker stop peer0.org2.example.com >/dev/null
$LT --devices 2 --sessions 3 --warmup 0 --timeout 30 --tag ED-$RUN --out "$OUT/endorser_down.csv"
docker start peer0.org2.example.com >/dev/null; sleep 10

echo "== 9. Oracle falsifié sur devices sains -> REVOKED (DECISION_MISMATCH) attendu"
start_oracle lying POT_TEST_LIE=1
( cd "$V7/oracle" && $SIM temperature_sensor nominal --zone SLT1 --suffix lie$RUN --units 3 --seed 14 --force )
stop_oracle

echo "== 10. Résumé"
python3 "$V7/vm/summarize_v71.py" "$OUT" | tee "$OUT/summary.txt"
echo "== Terminé. Dossier à renvoyer : $OUT"
