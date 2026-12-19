"""
multi_profile_simulator_v7.py — device simulé sur MQTT v5 (VM / banc réel).

Couche MQTT mince au-dessus de pot_devices.Device (mêmes réponses que le banc
de rejeu). Compatible avec run_campaign : mêmes arguments --zone --hour --sn
--suffix, plus :
  --relay-ms D   relais : délai D ms ajouté à CHAQUE échange (ping ET challenge)
  --units N      nombre de sessions successives pour le même device (historique)

Modes : nominal, compromised, relay, function_fault, health_degraded,
context_violation, drift, kr_frozen, kr_replay, kr_mimic.

Changements v7 :
  * le relais retarde tous les messages (v6 : seulement le ping) ;
  * signatures Ed25519 (clés de TEST déterministes — en produit, élément sécurisé) ;
  * consigne physique lue dans les paramètres du challenge ;
  * calibration intégrée (plus besoin de calibration_loader.py).
"""

import json
import os
import socket
import random
import sys
import time
import uuid

import paho.mqtt.client as mqtt
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

import pot_devices as D

BROKER_HOST = os.environ.get("POT_BROKER", "localhost")
BROKER_PORT = int(os.environ.get("POT_BROKER_PORT", "1883"))


class MqttDevice:
    def __init__(self, profile, mode, zone=None, hour=None, suffix=None, relay_ms=0.0, seed=None):
        self.profile, self.mode = profile, mode
        did = f"{D.PROFILES[profile]['device_prefix']}-001"
        if suffix:
            did = f"{did}-{suffix}"
        self.device_id = did
        self.dev = D.Device(profile, did, random.Random(seed))
        self.zone, self.hour = zone, hour
        self.relay_s = (relay_ms if mode == "relay" else 0.0) / 1000.0
        self.dev_mode = "nominal" if mode == "relay" else mode
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                                  client_id=f"{did}-{uuid.uuid4().hex[:6]}",
                                  protocol=mqtt.MQTTv5)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self.connected = False
        self.decisions = {}       # session_id -> [messages de décision]

    def _on_connect(self, client, userdata, flags, rc, props):
        try:                                   # pas d'algorithme de Nagle : sinon +40 ms sur les petits messages QoS 1
            client.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except (OSError, AttributeError):
            pass
        if rc == 0:
            self.connected = True
            for t in ("challenge", "ping", "decision"):
                client.subscribe(f"pot/{self.device_id}/{t}", qos=1)

    def _relay_delay(self):
        if self.relay_s > 0:
            time.sleep(self.relay_s)

    def _on_message(self, client, userdata, msg):
        try:
            p = json.loads(msg.payload.decode())
            if msg.topic.endswith("/ping"):
                self._relay_delay()
                pong = {"nonce": p["nonce"], "device_id": self.device_id,
                        "pong_sig": self.dev.pong(p["nonce"], self.dev_mode)}
                client.publish(f"pot/{self.device_id}/pong", json.dumps(pong), qos=1)
            elif msg.topic.endswith("/challenge"):
                self._relay_delay()
                params = json.loads(p.get("params", "{}"))
                raw, sig = self.dev.respond(p["capability_id"], params, self.dev_mode)
                env = {"session_id": p["session_id"], "device_id": self.device_id,
                       "answer_raw": raw, "answer_sig": sig}
                props = Properties(PacketTypes.PUBLISH)
                props.CorrelationData = p["session_id"].encode()
                client.publish(p.get("response_topic", f"pot/{self.device_id}/answer"),
                               json.dumps(env), qos=1, properties=props)
            elif msg.topic.endswith("/decision"):
                p["_rx"] = time.time()
                self.decisions.setdefault(p.get("session_id"), []).append(p)
        except Exception as e:
            print(f"[Device {self.device_id}] erreur: {e}")

    FINAL = ("CONFIRMED", "REVOKED", "DENIED_CONFIRMED", "DENIED_UNPROVEN", "GRANTED_CACHED", "DENIED")

    def run_session(self, timeout=25):
        sid = f"SESSION-{uuid.uuid4().hex[:8].upper()}"
        req = {"device_id": self.device_id, "session_id": sid, "profile_type": self.profile,
               "mode": self.mode, "catalog": D.PROFILES[self.profile]["catalog"],
               "catalog_hash": D.catalog_hash(self.profile)}
        props = Properties(PacketTypes.PUBLISH)
        props.ResponseTopic = f"pot/{self.device_id}/answer"
        props.CorrelationData = sid.encode()
        up = [("risk_level", "0.9")]
        if getattr(self, "force", False):
            up.append(("force_challenge", "1"))
        if self.zone:
            up.append(("sl_zone", self.zone))
        if self.hour is not None:
            up.append(("context_hour", str(self.hour)))
        props.UserProperty = up
        self.client.publish(f"pot/{self.device_id}/trust_request", json.dumps(req),
                            qos=1, properties=props)
        t0 = time.time()
        while time.time() - t0 < timeout:
            msgs = self.decisions.get(sid, [])
            fin = [m for m in msgs if m.get("decision") in self.FINAL[:5]]
            if fin:
                return sid, fin[-1], msgs
            if msgs and msgs[-1].get("decision") == "DENIED" and time.time() - t0 > timeout - 1:
                break
            time.sleep(0.02)
        msgs = self.decisions.get(sid, [])
        return sid, (msgs[-1] if msgs else None), msgs

    def start(self):
        self.client.connect(BROKER_HOST, BROKER_PORT, 60)
        self.client.loop_start()
        for _ in range(50):
            if self.connected:
                break
            time.sleep(0.1)

    def stop(self):
        self.client.loop_stop()
        self.client.disconnect()


def _arg(name, cast=str, default=None):
    if name in sys.argv:
        i = sys.argv.index(name)
        if i + 1 < len(sys.argv):
            return cast(sys.argv[i + 1])
    return default


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python3 multi_profile_simulator_v7.py <profil> <mode> "
              "[--zone SLT3] [--hour 12] [--suffix x] [--relay-ms 120] [--units 1] [--seed 1]")
        sys.exit(1)
    prof, mode = sys.argv[1], sys.argv[2]
    dev = MqttDevice(prof, mode, zone=_arg("--zone"), hour=_arg("--hour", int),
                     suffix=_arg("--suffix"), relay_ms=_arg("--relay-ms", float, 0.0),
                     seed=_arg("--seed", int))
    dev.force = "--force" in sys.argv
    dev.start()
    for _ in range(_arg("--units", int, 1)):
        sid, dec, msgs = dev.run_session()
        path = " -> ".join(m.get("decision", "?") for m in msgs) or "TIMEOUT"
        print(f"{sid}: {path}  score={dec.get('score') if dec else '-'}"
              f"{'  raison=' + dec.get('reason') if dec and dec.get('reason') else ''}")
    dev.stop()
