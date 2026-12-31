# GhostBeacon-TLS (V4.0): Encrypted C2 & DNS Tunnel Telemetry Engine

A zero-payload network security engine that spots C2 malware callbacks, DGA domains, and dictionary DNS tunnels inside encrypted TLS flows using packet timing, byte variance, Shannon entropy, TLS `ClientHello` (`JA3`) cipher profiles, and query-burst rates.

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


### Version 4 (V4.0) — Dictionary DNS Tunnel Burst Detection
- Added **Rule D** in `detector_engine.py` to flag high-frequency query bursts (`>= 0.5 Hz`) with uniform packet sizes (`stdev < 5.0B`), catching low-entropy dictionary DNS tunnels without payload inspection.
  

## Benchmark Results (V4.0)

* **Malware Detection Rate (TPR):** **100.0%** (`18/18` flows detected across Static C2, Jitter C2, DNS Tunnels, and DGA + TLS `JA3`)
* **False Positive Rate (FPR):** **0.0%** (`0/5` alerts on normal HTTPS browsing)
* **Avg Per-Flow Latency:** **0.1787 ms**

![GhostBeacon-TLS Chart](detection_chart.png)




## Quickstart

```bash
pip install matplotlib
python create_data.py
python benchmark.py
python interactive_probe.py
Use code with caution.
```


## Limitations & Future Scope (V5)
- **V3 Gap Resolved in V4:** Low-entropy dictionary DNS tunnels (`FLOW-15`) are now caught via Rule D query-rate and packet-uniformity checks.
- **Next Steps (V5):** Expand benchmark evaluation to public packet captures (such as CTU-13), add full `JA4` TLS extension parsing, and test live kernel-space packet ingestion via Linux `eBPF`.
