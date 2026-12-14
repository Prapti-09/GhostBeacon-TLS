import json
import time
import matplotlib.pyplot as plt
from detector_engine import analyze_flow

def run_benchmark():
    with open("traffic_flows.json", "r") as f:
        flows = json.load(f)

    malicious = [fl for fl in flows if fl["type"] == "malicious"]
    benign = [fl for fl in flows if fl["type"] == "benign"]

    detected_hits = 0
    false_positives = 0
    latencies_ms = []
    logs = []

    print("Running GhostBeacon-TLS v3.0 Encrypted Traffic Benchmark...\n")
    for fl in flows:
        t0 = time.perf_counter()
        is_mal, reason, metrics = analyze_flow(
            fl["domain"],
            fl["timestamps"],
            fl["packet_sizes"],
            ja3_string=fl.get("ja3_string")
        )
        t1 = time.perf_counter()
        latencies_ms.append((t1 - t0) * 1000)

        if fl["type"] == "malicious" and is_mal:
            detected_hits += 1
        elif fl["type"] == "benign" and is_mal:
            false_positives += 1

        print(f"[{fl['id']}] {fl['category']:<15} | Flagged: {str(is_mal):<5} | {reason}")
        logs.append({"id": fl["id"], "category": fl["category"], "flagged": is_mal, "reason": reason, "metrics": metrics})

    tpr = (detected_hits / len(malicious)) * 100
    fpr = (false_positives / len(benign)) * 100
    avg_lat = sum(latencies_ms) / len(latencies_ms)

    with open("ghostbeacon_report.json", "w") as f:
        json.dump({"detection_rate_percent": tpr, "false_positive_rate_percent": fpr, "avg_latency_ms": round(avg_lat, 4), "logs": logs}, f, indent=2)

    # Generate Chart
    labels = ["Malware Detection Rate\n(True Positive Rate)", "False Positive Rate\n(Benign HTTPS)"]
    vals = [tpr, fpr]
    plt.figure(figsize=(7, 4.5))
    bars = plt.bar(labels, vals, color=["#2ecc71", "#e74c3c"], width=0.45)
    plt.ylim(0, 115)
    plt.ylabel("Percentage (%)")
    plt.title(f"GhostBeacon-TLS (V3.0) Encrypted Traffic Analysis (Latency: {avg_lat:.4f} ms)")
    for b, v in zip(bars, vals):
        plt.text(b.get_x() + b.get_width()/2, v + 2, f"{v:.1f}%", ha="center", fontweight="bold")
    plt.tight_layout()
    plt.savefig("detection_chart.png", dpi=300)

    print("\n================ GHOSTBEACON-TLS SUMMARY ================")
    print(f"Malware Detection Rate (TPR) : {tpr:.1f}% ({detected_hits}/{len(malicious)})")
    print(f"False Positive Rate (FPR)    : {fpr:.1f}% ({false_positives}/{len(benign)})")
    print(f"Avg Per-Flow Latency         : {avg_lat:.4f} ms")

if __name__ == "__main__":
    run_benchmark()
