"""
multi_profile_oracle_v7.py — PoT Oracle Gateway v7 (Oracle vérifiable, mode hybride sûr).

Chemin d'une session :
  trust_request -> ping signé (net_rtt) -> sélection du challenge (les 2 peers
  proposent via ProposeChallenge ; l'Oracle vérifie qu'ils retrouvent sa propre
  sélection) -> challenge (nonce + consigne physique aléatoire) -> réponse signée
  -> DÉCISION LOCALE (pot_core.decide)
  -> notification immédiate : GRANTED_PENDING_PROOF ou DENIED
  -> SubmitDecision(observation, empreinte) : chaque peer RECALCULE la décision
  -> si la transaction est validée : CONFIRMED, valable t* = SEI·ln(T/θ)/ln(1/θ)
     secondes ; une nouvelle demande dans ce délai reçoit GRANTED_CACHED sans
     nouveau challenge (User Property force_challenge=1 pour l'imposer)
     sinon (désaccord, endosseur absent, délai dépassé) : REVOKED + resynchronisation
     de l'état depuis le ledger.

Modes Fabric (variable POT_FABRIC) :
  gateway: service local potgw (Go, Fabric Gateway, connexions gRPC permanentes)
           sur POT_GW (défaut http://127.0.0.1:7071)            [recommandé]
  peer   : CLI `peer` du réseau test (un processus par appel)  [défaut historique]
  mock   : ledger en mémoire, validateurs simulés qui recalculent en Python
           (POT_MOCK_FAIL=0.1 -> 10 % d'échecs ; POT_MOCK_DOWN=1 -> endosseur absent ;
            ...)
  POT_TEST_LIE=1 (tous modes) : l'Oracle annonce une décision falsifiée -> doit être REVOKED

Métriques : ~/pot-poc/metrics_v7.csv (une ligne par session, temps détaillés).
Aucun secret n'est lu ni écrit par ce script ; les chemins MSP/TLS viennent
de fabric_env.sh sur la VM.
"""

import csv
import http.client
import json
import socket
import os
import random
import shlex
import subprocess
import sys
import threading
import time
import uuid

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

import pot_core as C

HOME = os.path.expanduser("~")
POT_DIR = os.environ.get("POT_DIR", f"{HOME}/pot-poc")
FABRIC_ENV = os.environ.get("POT_FABRIC_ENV", f"{POT_DIR}/fabric_env.sh")
POLICY_PATH = os.environ.get("POT_POLICY", os.path.join(os.path.dirname(__file__), "policy_v7.json"))
METRICS_PATH = os.environ.get("POT_METRICS", f"{POT_DIR}/metrics_v7.csv")
BROKER_HOST = os.environ.get("POT_BROKER", "localhost")
BROKER_PORT = int(os.environ.get("POT_BROKER_PORT", "1883"))
FABRIC_MODE = os.environ.get("POT_FABRIC", "peer")
PROOF_TIMEOUT_S = float(os.environ.get("POT_PROOF_TIMEOUT", "15"))
ENROLL_TEST = os.environ.get("POT_ENROLL_TEST_DEVICES", "1") == "1"
ORACLE_ID = os.environ.get("POT_ORACLE_ID", "oracle-gw-1")
GW_URL = os.environ.get("POT_GW", "http://127.0.0.1:7071")

DEFAULT_ZONE = {"temperature_sensor": "SLT1", "air_quality": "SLT2", "smart_meter": "SLT2",
                "ip_camera": "SLT2", "industrial_valve": "SLT3"}

METRIC_KEYS = ["ts", "session_id", "device_id", "profile", "mode", "zone", "cap_id",
               "selection_agree", "accepted", "score", "veto_link", "veto_ops", "status",
               "commit_ok", "commit_error", "t_ping_ms", "t_select_ms", "t_challenge_ms",
               "t_decide_ms", "t_to_decision_ms", "t_commit_ms", "t_endorse_ms", "t_order_commit_ms",
               "t_ledger_read_ms", "t_total_ms",
               "net_rtt_ms", "latency_ms", "digest"]


# ════════════════════════════════════════════════════════════════════════
# Passerelle Fabric
# ════════════════════════════════════════════════════════════════════════

PEERS = [("Org1MSP", "localhost:7051", "PEER0_ORG1_CA", "ORG1_ADMIN_MSP"),
         ("Org2MSP", "localhost:9051", "PEER0_ORG2_CA", "ORG2_ADMIN_MSP")]


class PeerCliFabric:
    """Appels via la CLI `peer`. fabric_env.sh doit exporter PATH, FABRIC_CFG_PATH,
    ORDERER_CA, PEER0_ORG1_CA, PEER0_ORG2_CA, ORG1_ADMIN_MSP, ORG2_ADMIN_MSP."""

    def _run(self, body, timeout=30):
        cmd = f". {shlex.quote(FABRIC_ENV)} && {body}"
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              executable="/bin/bash", timeout=timeout)

    def _query(self, peer, func, args):
        msp, addr, ca, adm = peer
        cc = json.dumps({"function": func, "Args": [str(a) for a in args]})
        body = (f'CORE_PEER_TLS_ENABLED=true CORE_PEER_LOCALMSPID={msp} '
                f'CORE_PEER_ADDRESS={addr} CORE_PEER_TLS_ROOTCERT_FILE="${ca}" '
                f'CORE_PEER_MSPCONFIGPATH="${adm}" '
                f'peer chaincode query -C potchannel -n potcc -c {shlex.quote(cc)}')
        try:
            r = self._run(body, timeout=12)
        except subprocess.TimeoutExpired:
            return None
        if r.returncode != 0:
            return None
        try:
            return json.loads(r.stdout.strip())
        except json.JSONDecodeError:
            return r.stdout.strip()

    def propose(self, device_id, zone, catalog_json, seed):
        out = [None, None]

        def call(i, p):
            out[i] = self._query(p, "ProposeChallenge", [device_id, zone, catalog_json, seed, 0.9, 3.5])
        th = [threading.Thread(target=call, args=(i, p)) for i, p in enumerate(PEERS)]
        [t.start() for t in th]
        [t.join() for t in th]
        return out

    def get_state(self, device_id):
        r = self._query(PEERS[0], "GetDeviceState", [device_id])
        if isinstance(r, dict):
            return r
        try:
            return json.loads(r) if r else None
        except (TypeError, json.JSONDecodeError):
            return None

    def get_device(self, device_id):
        return None   # registre lu par l'Oracle depuis son cache d'enrôlement

    def enroll(self, device_id, profile, pubkey, cat_hash, slc=1):
        return self.invoke("EnrollDevice", [device_id, profile, pubkey, cat_hash, slc])[0]

    def invoke(self, func, args):
        cc = json.dumps({"function": func, "Args": [str(a) for a in args]})
        body = ('CORE_PEER_TLS_ENABLED=true CORE_PEER_LOCALMSPID=Org1MSP '
                'CORE_PEER_ADDRESS=localhost:7051 CORE_PEER_TLS_ROOTCERT_FILE="$PEER0_ORG1_CA" '
                'CORE_PEER_MSPCONFIGPATH="$ORG1_ADMIN_MSP" '
                'peer chaincode invoke -o localhost:7050 --ordererTLSHostnameOverride orderer.example.com '
                '--tls --cafile "$ORDERER_CA" -C potchannel -n potcc '
                '--peerAddresses localhost:7051 --tlsRootCertFiles "$PEER0_ORG1_CA" '
                '--peerAddresses localhost:9051 --tlsRootCertFiles "$PEER0_ORG2_CA" '
                f'--waitForEvent --waitForEventTimeout {int(PROOF_TIMEOUT_S)}s '
                f'-c {shlex.quote(cc)}')
        t0 = time.time()
        try:
            r = self._run(body, timeout=PROOF_TIMEOUT_S + 5)
        except subprocess.TimeoutExpired:
            return False, "timeout", (time.time() - t0) * 1000, {}
        ok = "committed with status (VALID)" in r.stderr or (
            r.returncode == 0 and "invoke successful" in r.stderr)
        err = "" if ok else (r.stderr.strip().splitlines() or ["?"])[-1][-300:]
        return ok, err, (time.time() - t0) * 1000, {}

    def submit(self, obs_json, digest):
        return self.invoke("SubmitDecision", [obs_json, digest, ORACLE_ID])


class GatewayFabric:
    """Appels via potgw (gateway/main.go) : deux connexions gRPC permanentes
    (peer0.org1, peer0.org2), aucun processus lancé par appel. Même interface
    que PeerCliFabric ; renvoie aussi le temps d'endossement et d'ordonnancement."""

    def __init__(self, url=GW_URL):
        u = url.split("://", 1)[-1].rstrip("/")
        self.host, _, port = u.partition(":")
        self.port = int(port or 80)
        self.local = threading.local()

    def _post(self, path, body, timeout):
        data = json.dumps(body)
        for attempt in (0, 1):                 # une reconnexion si la connexion gardée est tombée
            conn = getattr(self.local, "conn", None)
            if conn is None:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
                self.local.conn = conn
            try:
                conn.timeout = timeout
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
                conn.request("POST", path, data, {"Content-Type": "application/json"})
                return json.loads(conn.getresponse().read().decode())
            except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:
                conn.close()
                self.local.conn = None
                if attempt == 1 or isinstance(e, TimeoutError):
                    return {"ok": False, "err": f"potgw: {type(e).__name__}: {e}"[:300]}
        return {"ok": False, "err": "potgw: injoignable"}

    def _evaluate(self, org, func, args):
        r = self._post("/evaluate", {"org": org, "fn": func, "args": [str(a) for a in args]}, 12)
        if not r.get("ok"):
            return None
        out = r.get("result", "")
        try:
            return json.loads(out)
        except (TypeError, json.JSONDecodeError):
            return out

    def propose(self, device_id, zone, catalog_json, seed):
        out = [None, None]

        def call(i, org):
            out[i] = self._evaluate(org, "ProposeChallenge", [device_id, zone, catalog_json, seed, 0.9, 3.5])
        th = [threading.Thread(target=call, args=(i, o)) for i, o in enumerate(("org1", "org2"))]
        [t.start() for t in th]
        [t.join() for t in th]
        return out

    def get_state(self, device_id):
        r = self._evaluate("org1", "GetDeviceState", [device_id])
        if isinstance(r, dict):
            return r
        try:
            return json.loads(r) if r else None
        except (TypeError, json.JSONDecodeError):
            return None

    def get_device(self, device_id):
        return None

    def enroll(self, device_id, profile, pubkey, cat_hash, slc=1):
        return self.invoke("EnrollDevice", [device_id, profile, pubkey, cat_hash, slc])[0]

    def invoke(self, func, args):
        t0 = time.time()
        r = self._post("/submit", {"fn": func, "args": [str(a) for a in args],
                                   "timeout_s": PROOF_TIMEOUT_S}, PROOF_TIMEOUT_S + 5)
        ms = (time.time() - t0) * 1000
        extra = {k: r[k] for k in ("t_endorse_ms", "t_commit_ms") if k in r}
        return bool(r.get("ok")), ("" if r.get("ok") else str(r.get("err", "?"))[-300:]), ms, extra

    def submit(self, obs_json, digest):
        return self.invoke("SubmitDecision", [obs_json, digest, ORACLE_ID])


class MockFabric:
    """Ledger en mémoire ; les « validateurs » recalculent avec pot_core
    (en production : le chaincode Go, dont la parité est prouvée par go test)."""

    def __init__(self, policy):
        self.policy = policy
        self.states, self.registry, self.records = {}, {}, {}
        self.fail = float(os.environ.get("POT_MOCK_FAIL", "0"))
        self.down = os.environ.get("POT_MOCK_DOWN", "0") == "1"
        self.delay = float(os.environ.get("POT_MOCK_COMMIT_MS", "800")) / 1000
        self.lock = threading.Lock()

    def propose(self, device_id, zone, catalog_json, seed):
        st = self.states.get(device_id) or C.new_state(device_id)
        prof = self.registry.get(device_id, {}).get("profile")
        if prof is None:
            return [None, None]
        cap, ig, _ = C.propose_challenge(st, self.policy, prof, zone, json.loads(catalog_json), seed)
        p = {"capability_id": cap, "ig_score": C.round3(ig)}
        return [dict(p), dict(p)]

    def get_state(self, device_id):
        return json.loads(json.dumps(self.states[device_id])) if device_id in self.states else None

    def get_device(self, device_id):
        return self.registry.get(device_id)

    def enroll(self, device_id, profile, pubkey, cat_hash, slc=1):
        with self.lock:
            if device_id not in self.registry:
                self.registry[device_id] = {"profile": profile, "pubkey": pubkey, "catalog_hash": cat_hash}
                self.states[device_id] = C.new_state(device_id)
        return True

    def submit(self, obs_json, digest):
        t0 = time.time()
        time.sleep(self.delay)
        if self.down:
            return False, "endorsement failure: peer0.org2 unavailable", (time.time() - t0) * 1000, {}
        if random.random() < self.fail:
            return False, "simulated ordering failure", (time.time() - t0) * 1000, {}
        obs = json.loads(obs_json)
        with self.lock:
            reg = self.registry[obs["device_id"]]
            st = self.states[obs["device_id"]]
            d, post = C.decide(obs, st, self.policy, {obs["device_id"]: reg})
            if C.decision_digest(d) != digest:
                return False, "DECISION_MISMATCH", (time.time() - t0) * 1000, {}
            self.records[obs["session_id"]] = d
            self.states[obs["device_id"]] = post
        return True, "", (time.time() - t0) * 1000, {}


# ════════════════════════════════════════════════════════════════════════
# Oracle
# ════════════════════════════════════════════════════════════════════════

class OracleV7:
    def __init__(self):
        self.policy = json.load(open(POLICY_PATH))
        self.phash = C.policy_hash(self.policy)
        self.fabric = (MockFabric(self.policy) if FABRIC_MODE == "mock" else
                       GatewayFabric() if FABRIC_MODE == "gateway" else PeerCliFabric())
        self.cache = {}             # device -> état (copie du ledger)
        self.registry = {}          # device -> {profile, pubkey, catalog_hash}
        self.dev_locks = {}
        self.waiters = {}           # clé -> (Event, slot)
        self.lock = threading.Lock()
        self.csv_lock = threading.Lock()
        self.lie = os.environ.get("POT_TEST_LIE", "0") == "1"
        # Décision confirmée encore valable : device -> (t0, validité_s, zone, empreinte)
        self.valid = {}
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"pot-{ORACLE_ID}",
                                  protocol=mqtt.MQTTv5)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        os.makedirs(os.path.dirname(METRICS_PATH), exist_ok=True)

    # ── MQTT ────────────────────────────────────────────────────────────
    def _on_connect(self, client, userdata, flags, rc, props):
        try:                                   # pas d'algorithme de Nagle : sinon +40 ms sur les petits messages QoS 1
            client.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, AttributeError):
            pass
        for t in ("trust_request", "answer", "pong", "will"):
            client.subscribe(f"pot/+/{t}", qos=1)
        print(f"[Oracle v7] connecté — politique {self.policy['version']} sha256={self.phash[:12]} "
              f"— Fabric={FABRIC_MODE} θ={self.policy['theta']}")

    def _on_message(self, client, userdata, msg):
        try:
            p = json.loads(msg.payload.decode())
        except Exception:
            return
        t = msg.topic
        if t.endswith("/trust_request"):
            threading.Thread(target=self._session, args=(p, msg.properties), daemon=True).start()
        elif t.endswith("/pong"):
            self._release(("pong", p.get("nonce")), (time.time(), p))
        elif t.endswith("/answer"):
            self._release(("answer", p.get("session_id")), (time.time(), p))
        elif t.endswith("/will"):
            self._release(("will", t.split("/")[1]), (time.time(), p))

    def _wait(self, key, timeout):
        ev, slot = threading.Event(), {}
        with self.lock:
            self.waiters[key] = (ev, slot)
        ok = ev.wait(timeout)
        with self.lock:
            self.waiters.pop(key, None)
        return slot.get("v") if ok else None

    def _release(self, key, value):
        with self.lock:
            w = self.waiters.get(key)
        if w:
            w[1]["v"] = value
            w[0].set()

    def _publish(self, topic, obj, corr=None, props_list=None):
        pr = Properties(PacketTypes.PUBLISH)
        if corr:
            pr.CorrelationData = corr.encode()
        if props_list:
            pr.UserProperty = props_list
        pr.MessageExpiryInterval = 30
        self.client.publish(topic, json.dumps(obj), qos=1, properties=pr)

    # ── registre / état ─────────────────────────────────────────────────
    def _registry(self, device_id, profile):
        if device_id in self.registry:
            return self.registry[device_id]
        reg = self.fabric.get_device(device_id)
        if reg is None and ENROLL_TEST:
            import pot_devices as D   # clés de TEST uniquement
            reg = {"profile": profile, "pubkey": D.public_key_hex(device_id),
                   "catalog_hash": D.catalog_hash(profile)}
            self.fabric.enroll(device_id, profile, reg["pubkey"], reg["catalog_hash"])
        if reg is not None:
            self.registry[device_id] = reg
        return reg

    def _state(self, device_id):
        if device_id not in self.cache:
            self.cache[device_id] = self.fabric.get_state(device_id) or C.new_state(device_id)
        return self.cache[device_id]

    # ── session ─────────────────────────────────────────────────────────
    def _session(self, req, props):
        t0 = time.time()
        dev, sid = req["device_id"], req["session_id"]
        profile = req.get("profile_type", "unknown")
        up = dict(props.UserProperty) if getattr(props, "UserProperty", None) else {}
        zone = up.get("sl_zone", DEFAULT_ZONE.get(profile, "SLT2"))
        if zone not in self.policy["zones"]:
            zone = DEFAULT_ZONE.get(profile, "SLT2")
        hour = int(up.get("context_hour", time.localtime().tm_hour))
        with self.lock:
            dl = self.dev_locks.setdefault(dev, threading.Lock())
        with dl:                                      # une session à la fois par device
            m = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "session_id": sid,
                 "device_id": dev, "profile": profile, "mode": req.get("mode", "?"), "zone": zone}
            # 0) Confiance encore valable (décroissement lié au SEI) : pas de nouveau
            #    challenge tant que Trust(t) >= θ, sauf demande explicite.
            v = self.valid.get(dev)
            if v and up.get("force_challenge") != "1" and v[2] == zone:
                remaining = v[1] - (time.time() - v[0])
                if remaining > 0:
                    self._publish(f"pot/{dev}/decision", {"session_id": sid, "decision": "GRANTED_CACHED",
                                                          "valid_for_s": round(remaining, 1),
                                                          "based_on": v[3]}, corr=sid)
                    m.update({"status": "CACHED", "accepted": True, "digest": v[3][:16],
                              "t_to_decision_ms": round((time.time() - t0) * 1000, 1),
                              "t_total_ms": round((time.time() - t0) * 1000, 1)})
                    self._metric(m)
                    print(f"  [Oracle v7] {profile} {zone}: confiance valable encore {remaining:.0f} s -> GRANTED_CACHED")
                    return
                self.valid.pop(dev, None)
            reg = self._registry(dev, profile)
            if reg is None:
                self._publish(f"pot/{dev}/decision", {"session_id": sid, "decision": "DENIED",
                                                      "reason": "device_not_enrolled"}, corr=sid)
                return
            state = self._state(dev)

            # 1) ping signé
            tp = time.time()
            pn = uuid.uuid4().hex[:16]
            self._publish(f"pot/{dev}/ping", {"nonce": pn, "ts": tp})
            got = self._wait(("pong", pn), 3.0)
            net_rtt = (got[0] - tp) * 1000 if got else 3000.0
            pong_sig = got[1].get("pong_sig", "") if got else ""
            m["t_ping_ms"] = round((time.time() - tp) * 1000, 1)

            # 2) sélection : locale + propositions des deux peers
            ts_ = time.time()
            cat = req.get("catalog", {})
            if not isinstance(cat, dict) or not cat:   # requête mal formée : refus explicite, pas de plantage
                self._publish(f"pot/{dev}/decision", {"session_id": sid, "decision": "DENIED",
                                                      "reason": "empty_catalog"}, corr=sid)
                return
            cat_json = json.dumps(cat, sort_keys=True)
            cap, ig, _ = C.propose_challenge(state, self.policy, profile, zone, cat, sid)
            tl = time.time()
            props_peers = self.fabric.propose(dev, zone, cat_json, sid)
            m["t_ledger_read_ms"] = round((time.time() - tl) * 1000, 1)
            caps = [p.get("capability_id") for p in props_peers if isinstance(p, dict)]
            agree = len(caps) == 2 and caps[0] == caps[1] == cap
            if caps and not agree:
                print(f"  [Oracle v7] sélection divergente {caps} vs locale {cap} -> resync état")
                self.cache.pop(dev, None)
                state = self._state(dev)
                cap, ig, _ = C.propose_challenge(state, self.policy, profile, zone, cat, sid)
            m["selection_agree"] = agree
            m["t_select_ms"] = round((time.time() - ts_) * 1000, 1)

            # 3) challenge
            rng = random.Random(sid)
            prm = {"nonce": uuid.uuid4().hex}
            if cap == "pan_to":
                prm["setpoint_deg"] = float(10 * rng.randrange(36))
            if cap == "micro_actuate":
                prm["setpoint_pct"] = float(rng.randrange(20, 81))
            params = json.dumps(prm, sort_keys=True)
            tc = time.time()
            self._publish(f"pot/{dev}/challenge", {"session_id": sid, "capability_id": cap,
                                                   "params": params, "ig_score": C.round3(ig),
                                                   "response_topic": f"pot/{dev}/answer"}, corr=sid)
            ans = self._wait(("answer", sid), 10.0)
            latency = (ans[0] - tc) * 1000 if ans else 10000.0
            m["t_challenge_ms"] = round((time.time() - tc) * 1000, 1)
            ap = ans[1] if ans else {"answer_raw": "{}", "answer_sig": ""}

            # 4) décision locale
            td = time.time()
            obs = {"v": 7, "session_id": sid, "device_id": dev, "profile": profile, "zone": zone,
                   "ctx_hour": hour, "cap_id": cap, "params": params,
                   "answer_raw": ap.get("answer_raw", "{}"), "answer_sig": ap.get("answer_sig", ""),
                   "ping_nonce": pn, "pong_sig": pong_sig,
                   "net_rtt_ms": round(net_rtt, 1), "latency_ms": round(latency, 1),
                   "will_status": "clean" if ans else "timeout"}
            dec, post = C.decide(obs, state, self.policy, {dev: reg})
            digest = C.decision_digest(dec)
            if self.lie:                               # test : Oracle qui ment
                dec = dict(dec, accepted=True, score=0.99)
                digest = C.decision_digest(dec)
            m["t_decide_ms"] = round((time.time() - td) * 1000, 3)

            # 5) notification immédiate (chemin rapide)
            status = "GRANTED_PENDING_PROOF" if dec["accepted"] else "DENIED"
            self._publish(f"pot/{dev}/decision", {"session_id": sid, "decision": status,
                                                  "score": dec["score"], "digest": digest,
                                                  "valid_for_s": dec.get("validity_s", 0),
                                                  "zone": zone}, corr=sid)
            m["t_to_decision_ms"] = round((time.time() - t0) * 1000, 1)

            # 6) preuve : recalcul par les validateurs (chemin différé, borné)
            ok, err, t_commit, fx = self.fabric.submit(json.dumps(obs, sort_keys=True), digest)
            if "t_endorse_ms" in fx:
                m["t_endorse_ms"] = round(fx["t_endorse_ms"], 1)
            if "t_commit_ms" in fx:
                m["t_order_commit_ms"] = round(fx["t_commit_ms"], 1)
            if ok:
                self.cache[dev] = post
                final = "CONFIRMED" if dec["accepted"] else "DENIED_CONFIRMED"
                if dec["accepted"] and dec.get("validity_s", 0) > 0:
                    self.valid[dev] = (t0, float(dec["validity_s"]), zone, digest)
                else:
                    self.valid.pop(dev, None)
            else:
                self.cache.pop(dev, None)              # le ledger fait foi : resynchronisation
                self.valid.pop(dev, None)
                final = "REVOKED" if dec["accepted"] else "DENIED_UNPROVEN"
            if True:                                    # statut final toujours publié (v7.1)
                self._publish(f"pot/{dev}/decision", {"session_id": sid, "decision": final,
                                                      "score": dec["score"], "digest": digest,
                                                      "reason": err[:120]}, corr=sid)
            m.update({"cap_id": cap, "accepted": dec["accepted"], "score": dec["score"],
                      "veto_link": dec["veto_link"], "veto_ops": dec["veto_ops"], "status": final,
                      "commit_ok": ok, "commit_error": err[:120], "t_commit_ms": round(t_commit, 1),
                      "t_total_ms": round((time.time() - t0) * 1000, 1),
                      "net_rtt_ms": obs["net_rtt_ms"], "latency_ms": obs["latency_ms"],
                      "digest": digest[:16]})
            self._metric(m)
            print(f"  [Oracle v7] {profile}/{m['mode']} {zone} cap={cap} score={dec['score']} "
                  f"-> {status} -> {final} (décision {m['t_to_decision_ms']} ms, "
                  f"preuve {m['t_commit_ms']} ms){' ERR=' + err[:60] if err else ''}")

    def _metric(self, m):
        with self.csv_lock:
            new = not os.path.exists(METRICS_PATH)
            with open(METRICS_PATH, "a", newline="") as f:
                w = csv.DictWriter(f, fieldnames=METRIC_KEYS, extrasaction="ignore")
                if new:
                    w.writeheader()
                w.writerow(m)

    def start(self):
        self.client.connect(BROKER_HOST, BROKER_PORT, 60)
        self.client.loop_start()

    def stop(self):
        self.client.loop_stop()
        self.client.disconnect()


if __name__ == "__main__":
    o = OracleV7()
    o.start()
    print("[Oracle v7] en attente (Ctrl+C pour arrêter)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        o.stop()
        sys.exit(0)
