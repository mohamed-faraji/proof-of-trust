# PoT v7.1 — relance des mesures VM (tableau 2)

## Ce qui change par rapport au run du 18/12
1. **potgw** (`gateway/`, Go) : passerelle locale vers Fabric par le SDK officiel Fabric Gateway.
   Deux connexions gRPC gardées ouvertes (peer0.org1, peer0.org2) au lieu d'un processus
   `peer` lancé à chaque appel. Écoute uniquement sur 127.0.0.1:7071. Lit les chemins MSP/TLS
   depuis `fabric_env.sh` (aucun secret copié). L'Oracle l'utilise avec `POT_FABRIC=gateway`.
2. **Oracle** : mode `gateway` ; statut final toujours envoyé au device (DENIED_UNPROVEN
   n'était jamais publié) ; temps d'endossement et d'ordonnancement séparés dans les métriques ;
   TCP_NODELAY sur la connexion MQTT.
3. **Script** : un Oracle neuf par étape, arrêt vérifié (le bug `$!` laissait des Oracles
   orphelins) ; déploiement sauté par défaut ; comparaison CLI `peer` / potgw ; résumé final.
4. **Test de charge** : challenge forcé à chaque session (plus de GRANTED_CACHED), 2 sessions
   de warm-up par device marquées à part, démarrage étalé, temps jusqu'à la 1re décision.
5. **Oracle falsifié** : testé sur des capteurs sains -> doit donner REVOKED (DECISION_MISMATCH).

## Commandes (dans PuTTY)
```
pgrep -af multi_profile_oracle_v7          # doit être vide
cd ~/pot-poc && unzip -o ~/pot_v71_vm.zip  # écrase pot_v7/oracle, vm, gateway
bash ~/pot-poc/pot_v7/vm/vm_e2e_test.sh 2>&1 | tee ~/pot-poc/results_v71_run.log
```
Durée estimée : 10 à 20 minutes. Le chaincode et la politique déjà sur le ledger ne sont pas touchés.
Renvoyer ensuite le dossier `~/pot-poc/results_v71/` (ou seulement `summary.txt` + les CSV).
