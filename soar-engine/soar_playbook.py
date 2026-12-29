import time
import subprocess
from datetime import datetime, timezone
from elasticsearch import Elasticsearch

# 1. Koneksi ke Elasticsearch (Layer 4)
es = Elasticsearch("http://elasticsearch:9200", request_timeout=60, max_retries=3, retry_on_timeout=True)
while not es.ping():
    print("[Layer 5 - SOAR] Menunggu Elasticsearch siap...")
    time.sleep(5)
print("[Layer 5 - SOAR] Terhubung ke Elasticsearch. Memulai Playbook Automated Response...")

# 2. Konfigurasi Perlindungan Whitelisting (IP Aman yang Tidak Boleh Diblokir)
WHITELIST_IPS = {"127.0.0.1", "0.0.0.0", "172.18.0.1", "172.17.0.1"}
BLOCKED_IPS = set()
PROCESSED_IDS = set()

# 3. Fungsi Eksekusi Firewall (iptables)
def block_ip_firewall(ip_address):
    if ip_address in BLOCKED_IPS:
        return "ALREADY_BLOCKED"
    try:
        # Menambahkan aturan DROP pada iptables untuk memblokir IP penyerang
        subprocess.run(["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)
        BLOCKED_IPS.add(ip_address)
        return "BLOCKED_VIA_IPTABLES"
    except Exception as e:
        return f"FIREWALL_SIMULATED ({e})"

# 4. Playbook Graduated Response
def execute_playbook(alert_id, alert_doc):
    src_ip = alert_doc.get("source", {}).get("ip", "0.0.0.0")
    risk_score = float(alert_doc.get("event", {}).get("risk_score", 0))
    mitre_tech = alert_doc.get("threat", {}).get("technique", {}).get("name", ["Unknown"])[0]

    # TAHAP A: Perlindungan Whitelisting
    if src_ip in WHITELIST_IPS:
        action = "WHITELISTED_BYPASS"
        detail = f"IP {src_ip} berada dalam daftar Whitelist. Pemblokiran dibatalkan."

    # TAHAP B: Graduated Response Berdasarkan Tingkat Risiko (Risk Score)
    elif risk_score > 75.0:
        fw_status = block_ip_firewall(src_ip)
        action = "TIER_3_BLOCK_IP"
        detail = f"Risiko Tinggi ({risk_score}). IP {src_ip} diblokir via Firewall [{fw_status}]."

    elif 40.0 <= risk_score <= 75.0:
        action = "TIER_2_ESCALATE_TO_ANALYST"
        detail = f"Risiko Menengah ({risk_score}). Tiket eskalasi dibuat untuk investigasi analis SOC."

    else:
        action = "TIER_1_LOG_ONLY"
        detail = f"Risiko Rendah ({risk_score}). Aktivitas dicatat ke audit log tanpa intervensi."

    # Simpan jejak eksekusi SOAR ke indeks 'soar-responses' di Elasticsearch
    response_record = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "alert_id": alert_id,
        "source_ip": src_ip,
        "risk_score": risk_score,
        "mitre_technique": mitre_tech,
        "soar_action": action,
        "detail": detail
    }
    es.index(index="soar-responses", document=response_record)
    print(f"[SOAR EXEC] {action} | Src: {src_ip} | MITRE: {mitre_tech} -> {detail}")

# 5. Loop Pemantauan Alert Baru dari Layer 4
while True:
    try:
        if es.indices.exists(index="ids-alerts-mitre"):
            query = {"query": {"term": {"event.kind": "alert"}}}
            res = es.search(index="ids-alerts-mitre", body=query, size=50)
            for hit in res["hits"]["hits"]:
                alert_id = hit["_id"]
                if alert_id not in PROCESSED_IDS:
                    PROCESSED_IDS.add(alert_id)
                    execute_playbook(alert_id, hit["_source"])
    except Exception as e:
        print(f"[SOAR Polling Info] Menunggu dokumen alert: {e}")

    time.sleep(5)
