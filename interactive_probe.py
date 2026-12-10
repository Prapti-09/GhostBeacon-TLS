import time
from detector_engine import analyze_flow

def run_interactive():
    print("==========================================================")
    print("   GhostBeacon-TLS: Live Encrypted Traffic Side-Channel   ")
    print("   Test any domain & packet timing sequence in real time  ")
    print("==========================================================\n")

    while True:
        domain = input("Enter target domain (or 'exit' to quit): ").strip()
        if domain.lower() in ["exit", "quit"]:
            break

        ts_raw = input("Enter packet arrival timestamps (comma-separated, e.g. 0, 5.01, 10.0, 15.02): ").strip()
        sz_raw = input("Enter packet sizes in bytes (comma-separated, e.g. 128, 128, 130, 128): ").strip()

        try:
            timestamps = [float(x.strip()) for x in ts_raw.split(",")]
            sizes = [int(x.strip()) for x in sz_raw.split(",")]
        except ValueError:
            print("Invalid numbers! Try again.\n")
            continue

        t0 = time.perf_counter()
        is_mal, reason, metrics = analyze_flow(domain, timestamps, sizes)
        t1 = time.perf_counter()

        print(f"\n[Verdict]   Malicious: {is_mal} | Latency: {(t1 - t0)*1000:.4f} ms")
        print(f"[Reason]    {reason}")
        print(f"[Telemetry] {metrics}")
        print("----------------------------------------------------------\n")

if __name__ == "__main__":
    run_interactive()
