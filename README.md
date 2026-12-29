# End-to-End AI Security System

Prototipe sistem deteksi dan respons intrusi berbasis AI untuk Tugas 4, mata kuliah PJ065 Cyber Security (S2 Informatika PJJ).

- **Dosen:** Melwin Syafrizal, S.Kom., M.Eng., Ph.D.
- **Kelompok:** Sulastri Riris Manurung, Muhammad Nuryahya, Allrido Simandjuntak
- **Video demo (unlisted):** [LINK VIDIO](https://drive.google.com/file/d/1JkL3LmCC5Qppu6ZO7P7hc8W0i5Ozwui8/view?usp=sharing) 

> **Peringatan:** hanya untuk lab terisolasi. Jangan menjalankan Nmap atau Hydra terhadap sistem tanpa izin. Elasticsearch di lab ini tanpa autentikasi.

## Arsitektur

```mermaid
flowchart LR
  A[L1: Zeek] -->|conn.log JSON| B[L2: Kafka zeek-logs]
  B --> C[L3: Isolation Forest]
  C -->|ECS + MITRE| D[L4: Elasticsearch / Kibana]
  D -->|polling 5 detik| E[L5: SOAR Python]
  E --> F[iptables / soar-responses]
```

Alur Zeek ke Kafka saat ini masih **manual**. Pengujian yang tercatat menginjeksi log JSON sintetis langsung ke Kafka.

## Komponen

| Kontainer | Fungsi | Port host |
|---|---|---|
| `zeek` | Pengumpulan telemetri | - |
| `ids-kafka` | Message broker (KRaft) | 9092 |
| `ids-ai-engine` | Inferensi dan pemetaan MITRE | - |
| `ids-elasticsearch` | Penyimpanan alert (8.15.0) | 9200 |
| `ids-kibana` | Dashboard (8.15.0) | 5601 |
| `ids-soar-engine` | Playbook respons | - |
| `ids-attacker` | Kali Linux (Nmap, Hydra) | - |
| `ids-target` | OpenSSH server (port 2222) | - |

## Struktur Repositori

```text
.
├── docker-compose.yml
├── ai-engine/
│   ├── inference.py
│   └── requirements.txt      # kafka-python-ng, scikit-learn, numpy, elasticsearch==8.15.0
├── soar-engine/
│   ├── soar_playbook.py
│   └── requirements.txt      # elasticsearch==8.15.0
├── pcap/
└── logs/
```

## Prasyarat

- Windows dengan Docker Desktop (backend WSL2)
- PowerShell
- Koneksi internet saat pertama dijalankan (unduh image dan paket)

## Menjalankan

```powershell
docker compose up -d
docker compose exec kafka /opt/kafka/bin/kafka-topics.sh --create --if-not-exists --topic zeek-logs --bootstrap-server localhost:9092 --partitions 1 --replication-factor 1
docker compose logs --tail 20 ai-engine
docker compose logs --tail 20 soar-engine
```

Tunggu sampai instalasi paket selesai. Kibana tersedia di `http://localhost:5601`; buat data view `ids-alerts-mitre`.

## Model AI

- **Algoritma:** Isolation Forest (`contamination=0.1`, `random_state=42`)
- **Fitur:** `duration`, `id.resp_p`, `resp_pkts`, `resp_ip_bytes`
- **Data latih:** 5 sampel trafik normal buatan
- **Risk score** (maksimum 99): `abs(score) * 500`, ditambah 50 jika byte > 500.000 (atau 25 jika > 100.000), ditambah 20 jika port 22

### Pemetaan MITRE ATT&CK (berbasis port, hanya untuk anomali)

| Port tujuan | Teknik |
|---|---|
| 22, 21, 23, 3389 | T1110 Brute Force |
| 80, 443, 8080 | T1190 Exploit Public-Facing Application |
| 53 | T1071.004 Application Layer Protocol: DNS |
| Lainnya | T1595 Active Scanning |

## Playbook SOAR

SOAR hanya memproses dokumen dengan `event.kind = "alert"`.

| Tier | Risk score | Tindakan |
|---|---|---|
| 1 | < 40 | Catat ke audit log |
| 2 | 40 sampai 75 | Catat sebagai eskalasi ke analis |
| 3 | > 75 | `iptables -A INPUT -s <IP> -j DROP` |

Whitelist: `127.0.0.1`, `0.0.0.0`, `172.17.0.1`, `172.18.0.1`. Riwayat tindakan disimpan di indeks `soar-responses`.

## Pengujian

### 1. Injeksi log sintetis

```powershell
@'
{"ts":1798264001,"id.orig_h":"172.18.0.1","id.resp_h":"10.0.0.5","id.resp_p":22,"proto":"tcp","duration":95.0,"resp_pkts":5000,"resp_ip_bytes":950000}
{"ts":1798264002,"id.orig_h":"192.168.1.50","id.resp_h":"10.0.0.5","id.resp_p":8080,"proto":"tcp","duration":5.0,"resp_pkts":50,"resp_ip_bytes":8000}
{"ts":1798264003,"id.orig_h":"10.10.10.99","id.resp_h":"10.0.0.5","id.resp_p":443,"proto":"tcp","duration":45.0,"resp_pkts":1200,"resp_ip_bytes":350000}
{"ts":1798264004,"id.orig_h":"45.33.32.156","id.resp_h":"10.0.0.5","id.resp_p":22,"proto":"tcp","duration":120.0,"resp_pkts":9000,"resp_ip_bytes":1500000}
'@ | docker compose exec -T kafka /opt/kafka/bin/kafka-console-producer.sh --topic zeek-logs --bootstrap-server localhost:9092
```

### 2. Simulasi serangan

```powershell
docker compose up -d attacker target
docker compose exec attacker apt-get update
docker compose exec attacker apt-get install -y nmap hydra
docker compose exec attacker nmap -sS -p 22,80,443,2222 target
docker compose exec attacker bash -c "printf '123456\nadmin\npassword\nroot\ntest123\n' > /tmp/pass.txt && hydra -l linuxserver.io -P /tmp/pass.txt ssh://target:2222/"
```

### 3. Verifikasi

```powershell
docker compose logs --tail 25 ai-engine
docker compose logs --tail 25 soar-engine
docker compose exec soar-engine iptables -L INPUT -n
```

## Hasil Pengujian (26 Desember 2026)

| Sumber / skenario | Hasil |
|---|---|
| `192.168.1.50:8080` (sintetis) | ANOMALY, risk 4,54, Tier 1 |
| `10.10.10.99:443` (sintetis) | ANOMALY, risk 29,54, Tier 1 |
| `172.18.0.1:22` (sintetis) | NORMAL, risk 98,19, tidak diproses SOAR |
| `45.33.32.156:22` (sintetis) | NORMAL, risk 98,19, tidak diproses SOAR |
| Nmap ke target | Port 2222 terbuka; tidak terdeteksi pipeline |
| Hydra ke target | Password lab ditemukan; tidak terdeteksi pipeline |
| Tier 2 dan Tier 3 | Belum terbukti; `iptables` kosong |

**Metrik:** Precision, Recall, F1-Score, FPR, MTTD, dan MTTR **belum diukur** dari keluaran sistem. Uji evasion juga belum dilakukan.

## Keterbatasan

- Data latih hanya 5 sampel.
- `abs(score)` memberi risk tinggi juga pada prediksi yang sangat normal.
- Trafik serangan belum dialirkan dari Zeek ke Kafka.
- Aturan iptables berlaku di kontainer SOAR, bukan di target.
- Whitelist belum mencakup gateway jaringan lab `172.19.x.x` (perlu diverifikasi).
- Belum ada Explainable AI, anonimisasi IP, atau persetujuan analis yang interaktif.
- SOAR beberapa kali mengalami `Connection timed out` ke Elasticsearch.

## Tata Kelola dan Privasi

Alamat IP dapat tergolong data pribadi menurut UU PDP No. 27/2022. Sebelum dipakai di luar lab, terapkan pseudonimisasi IP, batas retensi, kontrol akses, dan penilaian dampak (DPIA).

## Menghentikan Lab

```powershell
docker compose down
```
# cybersecurity-tugas4
# cybersecurity-tugas4
