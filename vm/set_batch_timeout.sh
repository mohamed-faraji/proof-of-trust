#!/usr/bin/env bash
# set_batch_timeout.sh — change le BatchTimeout de l'orderer sur potchannel (défaut 250ms).
# Mise à jour de configuration de canal signée par l'admin de l'organisation orderer
# (politique /Channel/Orderer/Admins du réseau de test). Ne touche ni au chaincode ni au ledger
# applicatif. Retour arrière : bash set_batch_timeout.sh 2s
# Demande une confirmation « oui » avant d'envoyer la mise à jour.
set -euo pipefail
NEW=${1:-250ms}
CH=potchannel
. "$HOME/pot-poc/fabric_env.sh"
TN=$HOME/fabric-samples/test-network
W=$HOME/pot-poc/cfgupdate_$(date +%Y%m%d_%H%M%S); mkdir -p "$W"; cd "$W"
export CORE_PEER_TLS_ENABLED=true
export CORE_PEER_LOCALMSPID=OrdererMSP
export CORE_PEER_MSPCONFIGPATH=$TN/organizations/ordererOrganizations/example.com/users/Admin@example.com/msp
ORD=(-o localhost:7050 --ordererTLSHostnameOverride orderer.example.com --tls --cafile "$ORDERER_CA")

peer channel fetch config config_block.pb -c "$CH" "${ORD[@]}" 2> fetch.log || { tail -3 fetch.log; exit 1; }
configtxlator proto_decode --input config_block.pb --type common.Block --output config_block.json
jq '.data.data[0].payload.data.config' config_block.json > config.json
CUR=$(jq -r '.channel_group.groups.Orderer.values.BatchTimeout.value.timeout' config.json)
MMC=$(jq -r '.channel_group.groups.Orderer.values.BatchSize.value.max_message_count' config.json)
echo "Canal $CH : BatchTimeout actuel = $CUR ; MaxMessageCount = $MMC (copie : $W/config.json)"
[ "$CUR" = "$NEW" ] && { echo "Déjà à $NEW, rien à faire."; exit 0; }
read -r -p "Appliquer BatchTimeout $CUR -> $NEW ? (oui/non) " R
[ "$R" = "oui" ] || { echo "Annulé."; exit 1; }

jq --arg t "$NEW" '.channel_group.groups.Orderer.values.BatchTimeout.value.timeout = $t' config.json > modified.json
configtxlator proto_encode --input config.json   --type common.Config --output config.pb
configtxlator proto_encode --input modified.json --type common.Config --output modified.pb
configtxlator compute_update --channel_id "$CH" --original config.pb --updated modified.pb --output update.pb
configtxlator proto_decode --input update.pb --type common.ConfigUpdate --output update.json
jq -n --arg ch "$CH" --slurpfile u update.json \
  '{payload:{header:{channel_header:{channel_id:$ch,type:2}},data:{config_update:$u[0]}}}' > envelope.json
configtxlator proto_encode --input envelope.json --type common.Envelope --output envelope.pb
peer channel update -f envelope.pb -c "$CH" "${ORD[@]}" 2>&1 | tail -2

sleep 3
peer channel fetch config check.pb -c "$CH" "${ORD[@]}" 2>/dev/null
configtxlator proto_decode --input check.pb --type common.Block --output check.json
echo "Vérification : BatchTimeout = $(jq -r '.data.data[0].payload.data.config.channel_group.groups.Orderer.values.BatchTimeout.value.timeout' check.json)"
