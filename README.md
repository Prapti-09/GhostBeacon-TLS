\# GhostBeacon-TLS: Metadata \& Timing Side-Channel Detector for Encrypted C2 \& DNS Tunneling



\*\*GhostBeacon-TLS\*\* is a lightweight network security analytics engine that detects Command-and-Control (C2) malware beacons and DNS tunneling exfiltration over encrypted TLS/HTTPS flows \*\*without payload decryption\*\*, relying purely on statistical timing jitter, packet-size variance, and subdomain Shannon entropy.



\## Architecture \& Core Modules



\* \*\*`traffic\_flows.json` / `create\_data.py` (Benchmark Dataset):\*\* 20 labeled network flows across 4 classes: Static C2 Beacons, Jitter-Evading C2 Beacons (±10–15% sleep randomization), DNS Tunneling Exfiltration, and Benign Human HTTPS Browsing.

\* \*\*`detector\_engine.py` (Side-Channel Detection Engine):\*\* Normalizes URL prefixes, computes Inter-Arrival Time (IAT) jitter ratios, packet-size standard deviations, and Shannon entropy ($H = -\\sum p\_i \\log\_2 p\_i$) of DNS subdomains.

\* \*\*`benchmark.py` (Automated Evaluator):\*\* Benchmarks detection accuracy, False Positive Rate (FPR), and per-flow latency, outputting `ghostbeacon\_report.json` and `detection\_chart.png`.

\* \*\*`interactive\_probe.py` (Live Red-Team CLI):\*\* Allows real-time testing of custom domains, packet arrival timestamps, and byte-size sequences.



\## Benchmark Results



| Metric | Result | Notes |

| :--- | :---: | :--- |

| \*\*Malware Detection Rate (TPR)\*\* | \*\*100.0%\*\* (15/15) | Catches Static C2, Jitter-Evading C2, and DNS Tunneling |

| \*\*False Positive Rate (FPR)\*\* | \*\*0.0%\*\* (0/5) | Zero false alerts on normal human HTTPS traffic |

| \*\*Avg Per-Flow Latency\*\* | \*\*0.275 ms\*\* | Real-time inline wire speed |



!\[GhostBeacon-TLS Detection Performance](detection\_chart.png)



\## Quickstart



```bash

pip install matplotlib

python create\_data.py

python benchmark.py

python interactive\_probe.py

```



