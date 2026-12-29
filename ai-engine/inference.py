import json
import time
from datetime import datetime, timezone
import numpy as np
from kafka import KafkaConsumer
from sklearn.ensemble import IsolationForest
from elasticsearch import Elasticsearch

es = Elasticsearch("http://elasticsearch:9200")
while not es.ping():
    time.sleep(3)

def map_to_mitre(dst_port, status):
    if status == "NORMAL":
        return None
    if dst_port == 21 or dst_port == 22 or dst_port == 23 or dst_port == 3389:
        return {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": ["TA0006"], "name": ["Credential Access"]},
            "technique": {"id": ["T1110"], "name": ["Brute Force"]}
        }
    elif dst_port == 80 or dst_port == 443 or dst_port == 8080:
        return {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": ["TA0001"], "name": ["Initial Access"]},
            "technique": {"id": ["T1190"], "name": ["Exploit Public-Facing Application"]}
        }
    else:
        return {
            "framework": "MITRE ATT&CK",
            "tactic": {"id": ["TA0043"], "name": ["Reconnaissance"]},
            "technique": {"id": ["T1595"], "name": ["Active Scanning"]}
        }

X_baseline = np.array([
    [0.15, 80, 5, 845],
    [0.05, 443, 4, 512],
    [0.20, 80, 6, 1024],
    [0.10, 53, 2, 180],
    [0.12, 80, 5, 900]
])
model = IsolationForest(contamination=0.1, random_state=42)
model.fit(X_baseline)

consumer = KafkaConsumer(
    'zeek-logs',
    bootstrap_servers=['kafka:29092'],
    auto_offset_reset='latest',
    enable_auto_commit=True,
    group_id='ids-ai-final-group',
    value_deserializer=lambda x: json.loads(x.decode('utf-8'))
)

print("[AI Engine] SIAP MENERIMA LOG BARU...")

for message in consumer:
    log = message.value
    try:
        src_ip = str(log.get('id.orig_h', '0.0.0.0'))
        dst_ip = str(log.get('id.resp_h', '0.0.0.0'))
        resp_p = int(log.get('id.resp_p', 0))
        proto = str(log.get('proto', 'unknown'))
        duration = float(log.get('duration', 0.0))
        resp_pkts = int(log.get('resp_pkts', 0))
        resp_bytes = int(log.get('resp_ip_bytes', 0))

        features = np.array([[duration, resp_p, resp_pkts, resp_bytes]])
        prediction = model.predict(features)[0]
        score = float(model.decision_function(features)[0])
        status = "NORMAL" if prediction == 1 else "ANOMALY"
        risk_score = round(min(99.0, (abs(score) * 500) + (50 if resp_bytes > 500000 else (25 if resp_bytes > 100000 else 0)) + (20 if resp_p == 22 else 0)), 2)

        doc = {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "source": {"ip": src_ip},
            "destination": {"ip": dst_ip, "port": resp_p},
            "network": {"transport": proto, "bytes": resp_bytes, "packets": resp_pkts},
            "event": {
                "kind": "alert" if status == "ANOMALY" else "event",
                "category": ["network", "intrusion_detection"],
                "outcome": status.lower(),
                "risk_score": risk_score
            }
        }

        mitre_data = map_to_mitre(resp_p, status)
        if mitre_data:
            doc["threat"] = mitre_data

        es.index(index="ids-alerts-mitre", document=doc)
        print(f"[{status}] {src_ip} -> {dst_ip}:{resp_p} | Risk: {risk_score}")
    except Exception as e:
        print(f"[Error] {e}")
