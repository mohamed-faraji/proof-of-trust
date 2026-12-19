"""diag_mqtt.py — test MQTT depuis le PC vers EMQX de la VM (aucun secret).
Usage : python diag_mqtt.py <broker-ip>"""
import sys, time, uuid
import paho.mqtt.client as mqtt
host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
got = []
def on_connect(c, u, f, rc, p):
    print("CONNACK :", rc)
    if not rc.is_failure:
        c.subscribe("pot/diag/#", qos=1)
def on_message(c, u, m):
    got.append(m.payload.decode()); print("reçu :", m.topic, m.payload.decode())
c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="pot-diag-" + uuid.uuid4().hex[:6],
                protocol=mqtt.MQTTv5)
c.on_connect, c.on_message = on_connect, on_message
try:
    c.connect(host, 1883, 30)
except Exception as e:
    print("connexion TCP/MQTT impossible :", e); sys.exit(1)
c.loop_start(); time.sleep(2)
c.publish("pot/diag/x", "bonjour", qos=1); time.sleep(2)
# un vrai device : demande de confiance, l'Oracle doit répondre par un ping
dev = "DEVICE-TEMP-001-DIAG"
c.subscribe(f"pot/{dev}/#", qos=1); time.sleep(0.5)
c.publish(f"pot/{dev}/trust_request", '{"device_id":"%s","session_id":"SESSION-DIAG","profile_type":"temperature_sensor","mode":"nominal"}' % dev, qos=1)
time.sleep(4); c.loop_stop()
print("aller-retour broker :", "OK" if "bonjour" in got else "ÉCHEC")
print("réponse de l'Oracle :", "OK" if any("nonce" in g or "decision" in g for g in got) else "AUCUNE (Oracle arrêté ou pas sur ce broker)")
