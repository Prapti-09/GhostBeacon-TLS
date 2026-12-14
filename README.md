# GhostBeacon-TLS (V3.0): Metadata & TLS Side-Channel Detector for Encrypted C2 & DNS Tunneling

GhostBeacon-TLS is a lightweight network security analytics engine that detects Command-and-Control (C2) malware beacons, DNS tunneling exfiltration, and Domain Generation Algorithm (DGA) implants over encrypted TLS/HTTPS flows without payload decryption—relying purely on Inter-Arrival Time (IAT) jitter, packet-size variance, subdomain Shannon entropy, and TLS ClientHello (JA3) cipher-suite fingerprinting.

## Architecture & Core Modules

• traffic_flows.json / create_data.py (Benchmark Dataset): 23 labeled encrypted network flows across 5 classes: Static C2 Beacons, Jitter-Evading C2 Beacons (±10–15% sleep randomization), DNS Tunneling Exfiltration, DGA + Anomalous TLS Handshakes, and Benign Human HTTPS Browsing.

• detector_engine.py (Multi-Rule Side-Channel Engine):

	• URL Normalization (normalize_domain): Strips http://, https://, and URI paths before subdomain inspection.
	• Rule A — DNS Tunneling Detection: Flags high-entropy (H > 3.8), long (length >= 24) exfiltration subdomains using Shannon entropy (\(H = -\sum p_i \log_2 p_i\)).
	• Rule B — C2 Heartbeat Beacon Detection: Flags low-jitter (jitter_ratio < 0.20), uniform-packet-size (stdev < 25.0B) periodic callbacks.
	• Rule C — DGA + TLS ClientHello (JA3) Anomaly Detection: Flags short, high-entropy DGA domains (H > 3.2, length >= 8) paired with non-browser TLS ClientHello cipher suites (is_anomalous_ja3).
	
• benchmark.py (Automated Evaluator): Benchmarks True Positive Rate (TPR), False Positive Rate (FPR), and per-flow latency, outputting ghostbeacon_report.json and detection_chart.png.

• interactive_probe.py (Live Red-Team CLI): Enables real-time testing of custom domains, packet arrival timestamps, and byte-size sequences.


## Version Evolution (V1 to V3)


### Version 1 (V1) — Static Beacon & DNS Entropy Baseline

• Built the initial flow-metadata analyzer (detector_engine.py) detecting strict periodic C2 heartbeats and high-entropy DNS tunneling subdomains without payload decryption.


### Version 2 (V2) — Jitter-Evading C2 & URL Prefix Normalization

• Added normalize_domain() so http:// and https:// prefixes do not distort subdomain entropy calculations.

• Relaxed IAT jitter thresholds (jitter_ratio < 0.20) paired with packet-size standard deviation (< 25.0B) to catch ±10–15% randomized jitter-evading C2 beacons.


### Version 3 (V3) — DGA Domain Entropy & TLS ClientHello (JA3) Fingerprinting

• Added is_anomalous_ja3() and Rule C in detector_engine.py to catch short DGA malware domains (x9k2p7q8z4.com) that randomize packet timing and byte sizes to evade beacon rules, using non-standard TLS ClientHello cipher-suite fingerprints.

• Expanded create_data.py to 23 flows including DGA + TLS JA3 implants and verified 0.1897 ms per-flow detection speed.


## Benchmark Results (V3.0)

| Metric | Result | Notes |
| :--- | :---: | :--- |
| **Malware Detection Rate (TPR)** | **94.4%** (17/18) | Catches Static C2, Jitter C2, DNS Tunneling, and DGA + TLS JA3 |
| **False Positive Rate (FPR)** | **0.0%** (0/5) | Zero false alerts on normal human HTTPS traffic |
| **Avg Per-Flow Latency** | **0.1897 ms** | Real-time inline wire-speed telemetry |

![GhostBeacon-TLS Chart](detection_chart.png)




## Quickstart

```bash
pip install matplotlib
python create_data.py
python benchmark.py
python interactive_probe.py
Use code with caution.
```


## Limitations & Iterative Resolutions Across Versions

• V1 Limitation → Solved in V2: V1 missed C2 beacons that added ±10–15% sleep jitter and miscalculated entropy when URLs included https://. V2 resolved both with URL prefix stripping and joint IAT-jitter + packet-size variance rules.

• V2 Limitation → Solved in V3: V2 could be bypassed by malware using short DGA domains (length < 24) combined with randomized packet intervals and sizes. V3 resolved this by correlating subdomain entropy with non-browser TLS ClientHello (JA3) cipher fingerprints.

• Current V3 Limitation: Low-entropy, dictionary-based DNS tunneling domains (such as FLOW-15, stealth-drop.com) can still evade single-flow entropy thresholds when query frequency over time is not tracked.


## Future Scope (V4)


• DNS Query-Rate & N-Gram Modeling: Track per-domain query frequency bursts and character N-gram rarity to catch low-entropy dictionary DNS tunnels (FLOW-15).

• Full JA4 / TLS Extension Fingerprinting: Extend is_anomalous_ja3() to parse ALPN, SNI, and supported elliptic-curve extensions for finer client differentiation.

• Live PCAP / eBPF Telemetry Ingestion: Add live packet capture support to evaluate flows directly from network interfaces.
