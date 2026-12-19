"""
pot_devices.py — PoT v7 : modèles d'appareils (sans MQTT), reproductibles.

Reprend les 5 profils et dispatchers du simulateur v6 avec :
  * un générateur aléatoire explicite (rng) => sessions rejouables par graine ;
  * correction du bug v6 (température 'compromised' écrasée par une valeur normale) ;
  * calibration intégrée (température : μ=23.99, σ=0.33, Edge-IIoTset) ;
  * signature Ed25519 des réponses (octets bruts) et du pong ;
  * nouveaux modes « clé conservée » (adversaire qui détient la clé du device).

Modes :
  nominal            appareil sain
  compromised        attaquant SANS la clé : signatures invalides, valeurs aberrantes
  relay              relais transparent : réponses légitimes, délai ajouté (cf. banc)
  function_fault     répond, signé, mais la fonction ne s'exécute pas
  health_degraded    fonctionne encore, indicateur matériel hors plage
  context_violation  valeur plausible mais incohérente avec le contexte (heure)
  drift              dérive lente (détectable par la tendance seulement)
  kr_frozen          clé conservée : capteur figé, dernière valeur légitime re-signée
  kr_replay          clé conservée : vieille réponse rejouée, re-signée avec le nonce courant
  kr_mimic           clé conservée : réponses fabriquées statistiquement parfaites (borne)
"""

import hashlib
import json

KEY_DOMAIN = "POT-V7-TEST-KEY"   # clés de TEST déterministes ; en produit : élément sécurisé

PROFILES = {
    "temperature_sensor": {
        "device_prefix": "DEVICE-TEMP",
        "catalog": {
            "read_temp": {"cost": 0.5, "variance": 0.7, "time_since_last_test": 3.0},
            "self_test": {"cost": 1.5, "variance": 0.2, "time_since_last_test": 8.0},
            "get_signed_identity": {"cost": 1.0, "variance": 0.3, "time_since_last_test": 6.0},
            "neighbor_consistency": {"cost": 2.5, "variance": 0.6, "time_since_last_test": 4.0},
            "liveness_check": {"cost": 1.0, "variance": 0.8, "time_since_last_test": 1.0},
        },
        "temp_mu": 23.99, "temp_sigma": 0.33,          # calibration Edge-IIoTset
    },
    "ip_camera": {
        "device_prefix": "DEVICE-CAM",
        "catalog": {
            "get_frame_hash": {"cost": 2.0, "variance": 0.9, "time_since_last_test": 1.0},
            "motion_event": {"cost": 1.0, "variance": 0.7, "time_since_last_test": 2.0},
            "pan_to": {"cost": 1.5, "variance": 0.85, "time_since_last_test": 1.0},
            "get_signed_stream": {"cost": 3.0, "variance": 0.8, "time_since_last_test": 5.0},
            "liveness_nonce": {"cost": 0.5, "variance": 0.9, "time_since_last_test": 0.5},
            "check_ir_sensor": {"cost": 1.5, "variance": 0.6, "time_since_last_test": 3.0},
        },
    },
    "air_quality": {
        "device_prefix": "DEVICE-AIR",
        "catalog": {
            "read_temp_humidity": {"cost": 0.5, "variance": 0.6, "time_since_last_test": 2.0},
            "read_co2_voc": {"cost": 1.0, "variance": 0.8, "time_since_last_test": 1.5},
            "correlation_check": {"cost": 2.0, "variance": 0.7, "time_since_last_test": 4.0},
            "pressure_read": {"cost": 0.5, "variance": 0.4, "time_since_last_test": 5.0},
            "liveness_check": {"cost": 1.0, "variance": 0.8, "time_since_last_test": 1.0},
        },
    },
    "smart_meter": {
        "device_prefix": "DEVICE-METER",
        "catalog": {
            "read_consumption_kwh": {"cost": 0.5, "variance": 0.7, "time_since_last_test": 2.0},
            "read_instantaneous_w": {"cost": 0.5, "variance": 0.8, "time_since_last_test": 1.0},
            "get_tariff_index": {"cost": 1.0, "variance": 0.3, "time_since_last_test": 6.0},
            "tamper_detection": {"cost": 2.0, "variance": 0.5, "time_since_last_test": 8.0},
            "signed_meter_read": {"cost": 1.5, "variance": 0.6, "time_since_last_test": 3.0},
        },
    },
    "industrial_valve": {
        "device_prefix": "DEVICE-VALVE",
        "catalog": {
            "get_position_pct": {"cost": 0.5, "variance": 0.7, "time_since_last_test": 1.0},
            "micro_actuate": {"cost": 3.0, "variance": 0.9, "time_since_last_test": 5.0},
            "get_flow_rate": {"cost": 1.0, "variance": 0.6, "time_since_last_test": 2.0},
            "self_test_seal": {"cost": 2.0, "variance": 0.4, "time_since_last_test": 8.0},
            "liveness_check": {"cost": 1.0, "variance": 0.8, "time_since_last_test": 1.0},
        },
    },
}

HEALTH_FIELD = {"temperature_sensor": "mcu_temp_c", "ip_camera": "dsp_temp_c",
                "air_quality": "mox_cell_temp_c", "smart_meter": "tamper_flag",
                "industrial_valve": "response_time_s"}
HEALTH_NOMINAL = {"temperature_sensor": (25, 55), "ip_camera": (30, 60),
                  "air_quality": (180, 300), "smart_meter": (0, 0),
                  "industrial_valve": (0.8, 2.2)}
HEALTH_DEGRADED = {"temperature_sensor": (86, 95), "ip_camera": (91, 98),
                   "air_quality": (40, 90), "smart_meter": (1, 1),
                   "industrial_valve": (3.6, 5.0)}

OPERATIONAL_MODES = ["function_fault", "health_degraded", "context_violation", "drift"]
KEY_RETAINED_MODES = ["kr_frozen", "kr_replay", "kr_mimic"]


def catalog_hash(profile):
    return hashlib.sha256(json.dumps(PROFILES[profile]["catalog"]).encode()).hexdigest()


# ── Clés de test ────────────────────────────────────────────────────────

def _priv(device_id):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    seed = hashlib.sha256(f"{KEY_DOMAIN}:{device_id}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_hex(device_id):
    from cryptography.hazmat.primitives import serialization as s
    return _priv(device_id).public_key().public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw).hex()


def sign_hex(device_id, msg: bytes):
    return _priv(device_id).sign(msg).hex()


# ── Device ───────────────────────────────────────────────────────────────

class Device:
    """Un appareil simulé. `session_n` avance à chaque réponse (compteurs,
    dérive). L'état « compromission » (valeur figée, réponse enregistrée)
    est fixé au premier appel en mode attaque."""

    def __init__(self, profile, device_id, rng):
        self.profile = profile
        self.device_id = device_id
        self.rng = rng
        self.session_n = 0
        self.drift_n = 0
        self.frozen = {}          # cap -> réponse figée (kr_frozen)
        self.recorded = {}        # cap -> trace des réponses nominales (kr_replay)

    # Valeurs nominales par capability ----------------------------------
    def _nominal(self, cap, params, nonce):
        r, p = self.rng, self.profile
        sn = self.session_n
        if p == "temperature_sensor":
            P = PROFILES[p]
            if cap == "read_temp":
                return {"value": round(r.gauss(P["temp_mu"], P["temp_sigma"]), 2), "unit": "C"}
            if cap == "self_test":
                return {"value": 1, "status": "PASS"}
            if cap == "neighbor_consistency":
                v = round(r.gauss(22.0, 0.5), 2)
                return {"my_value": v, "neighbor_mean": 22.0, "diff": round(abs(v - 22.0), 3)}
            if cap == "liveness_check":
                return {"value": nonce}
            if cap == "get_signed_identity":
                return {"value": self.device_id}
        if p == "ip_camera":
            if cap == "get_frame_hash":
                h = hashlib.sha256(f"{nonce}{r.random()}".encode()).hexdigest()
                return {"value": h, "fresh": True, "luminance": round(r.uniform(0.3, 0.8), 3)}
            if cap == "get_signed_stream":
                h = hashlib.sha256(f"stream{nonce}{r.random()}".encode()).hexdigest()
                return {"value": h, "luminance": round(r.uniform(0.3, 0.8), 3)}
            if cap == "liveness_nonce":
                return {"value": nonce}
            if cap == "pan_to":
                sp = float(params.get("setpoint_deg", 90.0))
                return {"setpoint_deg": sp, "position_deg": round(sp + r.gauss(0, 1.0), 1)}
            if cap == "motion_event":
                return {"value": True, "injected": True}
            if cap == "check_ir_sensor":
                return {"value": True}
        if p == "air_quality":
            if cap == "read_temp_humidity":
                return {"temp": round(r.gauss(21.0, 0.4), 1), "humidity": round(r.gauss(45, 2), 1),
                        "physically_consistent": True}
            if cap == "read_co2_voc":
                c = int(r.gauss(650, 30))
                return {"co2": c, "voc": int(r.gauss(50, 5)), "value": c}
            if cap == "correlation_check":
                return {"consistent": True, "score": round(r.uniform(0.85, 0.99), 3)}
            if cap == "pressure_read":
                return {"value": round(r.gauss(1013.0, 1.5), 1), "unit": "hPa"}
            if cap == "liveness_check":
                return {"value": nonce}
        if p == "smart_meter":
            cum = round(12500.0 + sn * 0.15, 3)
            if cap == "read_consumption_kwh":
                return {"value": cum, "unit": "kWh", "monotonic_ok": True}
            if cap == "read_instantaneous_w":
                return {"value": int(r.gauss(2200, 200)), "unit": "W", "cumulative_kwh": cum}
            if cap == "tamper_detection":
                return {"tampered": False}
            if cap == "get_tariff_index":
                return {"value": "HP"}
            if cap == "signed_meter_read":
                return {"value": cum}
        if p == "industrial_valve":
            if cap == "get_position_pct":
                return {"value": round(r.gauss(45.0, 0.5), 1), "unit": "%"}
            if cap == "micro_actuate":
                sp = float(params.get("setpoint_pct", 50.0))
                return {"commanded": 1.0, "actual_delta": round(1.0 + r.gauss(0, 0.05), 2),
                        "success": True, "setpoint_pct": sp,
                        "feedback_pct": round(sp + r.gauss(0, 0.5), 2),
                        "response_time_s": round(r.uniform(1.5, 2.2), 2)}
            if cap == "get_flow_rate":
                return {"value": round(r.gauss(85.0, 2.0), 1), "unit": "L/min"}
            if cap == "self_test_seal":
                i = round(r.gauss(0.99, 0.005), 4)
                return {"integrity": i, "pass": i > 0.95}
            if cap == "liveness_check":
                return {"value": nonce}
        return {"value": "unknown"}

    # Altérations par mode ----------------------------------------------
    def _apply_mode(self, mode, cap, params, nonce, a):
        r, p = self.rng, self.profile
        if mode == "compromised":
            if p == "temperature_sensor" and cap == "read_temp":
                a["value"] = 999.9                       # (bug v6 corrigé)
            if p == "temperature_sensor" and cap == "self_test":
                a.update({"value": 0, "status": "FAIL"})
            if p == "ip_camera" and cap == "get_frame_hash":
                a.update({"value": "000000" * 10, "fresh": False})
            if p == "air_quality" and cap == "read_co2_voc":
                a.update({"co2": 4800, "value": 4800})
            if p == "smart_meter" and cap == "read_instantaneous_w":
                a["value"] = 0
            if p == "industrial_valve" and cap == "micro_actuate":
                a.update({"feedback_pct": 0.0, "success": False, "actual_delta": 0.0})
        elif mode == "function_fault":
            if p == "temperature_sensor" and cap == "self_test":
                a.update({"value": 0, "status": "FAIL"})
            if p == "ip_camera" and cap == "pan_to":
                a["position_deg"] = round(r.uniform(0, 15), 1)
            if p == "ip_camera" and cap == "motion_event":
                a["value"] = False
            if p == "air_quality" and cap == "correlation_check":
                a.update({"consistent": False, "score": round(r.uniform(0.1, 0.4), 3)})
            if p == "smart_meter" and cap == "read_instantaneous_w":
                a["cumulative_kwh"] = round(a["cumulative_kwh"] * r.uniform(0.3, 0.5), 3)
            if p == "industrial_valve" and cap == "micro_actuate":
                a.update({"actual_delta": 0.0, "feedback_pct": round(r.uniform(0, 10), 2)})
        elif mode == "context_violation":
            if p == "temperature_sensor" and cap == "read_temp":
                a["value"] = round(r.uniform(26.5, 28.0), 2)   # hors bande, plausible physiquement
            if p == "ip_camera" and cap in ("get_frame_hash", "get_signed_stream"):
                a["luminance"] = round(r.uniform(0.0, 0.04), 3)
            if p == "air_quality" and cap == "read_co2_voc":
                c = int(r.gauss(950, 30))
                a.update({"co2": c, "value": c})
            if p == "smart_meter" and cap == "read_instantaneous_w":
                pass                                    # charge diurne normale, mais la nuit
            if p == "industrial_valve" and cap == "micro_actuate":
                a["response_time_s"] = round(r.uniform(4.0, 6.0), 2)
        elif mode == "drift":
            k = self.drift_n
            if p == "temperature_sensor" and cap == "read_temp":
                a["value"] = round(PROFILES[p]["temp_mu"] + k * 0.3 + r.gauss(0, 0.05), 2)
            if p == "industrial_valve" and cap == "get_position_pct":
                a["value"] = round(45.0 + k * 0.8 + r.gauss(0, 0.2), 1)
            if p == "air_quality" and cap == "read_co2_voc":
                c = int(650 + k * 25 + r.gauss(0, 10))
                a.update({"co2": c, "value": c})
            if p == "smart_meter" and cap == "read_instantaneous_w":
                a["value"] = int(2200 + k * 180 + r.gauss(0, 50))
        elif mode == "kr_frozen":
            # Le capteur/actionneur ne fonctionne plus : il renvoie la réponse
            # figée au moment de la compromission, re-signée au bon nonce.
            if cap not in self.frozen:
                self.frozen[cap] = dict(a)
            a.clear()
            a.update(self.frozen[cap])
            if cap in ("liveness_check", "liveness_nonce"):
                a["value"] = nonce
        elif mode == "kr_replay":
            # Rejoue en boucle une trace de réponses nominales enregistrées
            # (valeurs variées : déjoue la règle « valeur figée »), re-signées
            # avec le nonce courant. Les consignes physiques ont changé.
            pool = self.recorded.get(cap) or []
            if pool:
                a.clear()
                a.update(dict(pool[r.randrange(len(pool))]))
                if cap in ("liveness_check", "liveness_nonce"):
                    a["value"] = nonce
        elif mode == "kr_mimic":
            pass   # réponses nominales fabriquées : indiscernables par construction
        return a

    def respond(self, cap, params, mode):
        """Réponse brute (str JSON) + signature, comme publiée sur MQTT."""
        nonce = params["nonce"]
        if mode == "drift":
            self.drift_n += 1
        a = self._nominal(cap, params, nonce)
        if mode == "nominal" or mode == "relay":
            self.recorded.setdefault(cap, []).append(dict(a))
            del self.recorded[cap][:-20]
        a = self._apply_mode(mode, cap, params, nonce, a)
        # santé matérielle
        f = HEALTH_FIELD[self.profile]
        if mode == "health_degraded":
            lo, hi = HEALTH_DEGRADED[self.profile]
            a[f] = 1 if self.profile == "smart_meter" else round(self.rng.uniform(lo, hi), 1)
        elif f not in a:      # ne pas écraser un champ déjà produit par la réponse (vanne)
            lo, hi = HEALTH_NOMINAL[self.profile]
            a[f] = 0 if self.profile == "smart_meter" else round(self.rng.uniform(lo, hi), 1)
        a["cap"] = cap
        a["nonce"] = nonce
        a["device_id"] = self.device_id
        a["catalog_hash"] = catalog_hash(self.profile)
        raw = json.dumps(a, sort_keys=True)
        if mode == "compromised":
            sig = "00" * 64                               # pas de clé : signature invalide
        else:
            sig = sign_hex(self.device_id, raw.encode())
        self.session_n += 1
        return raw, sig

    def pong(self, ping_nonce, mode):
        from pot_core import pong_message
        if mode == "compromised":
            return "00" * 64
        return sign_hex(self.device_id, pong_message(self.device_id, ping_nonce))
