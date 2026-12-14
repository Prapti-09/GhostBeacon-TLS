import json

flows = [
    {"id": "FLOW-01", "type": "malicious", "category": "Static C2", "domain": "cdn-update.cloudsync.net", "timestamps": [0.0, 5.01, 10.00, 15.02, 20.01, 25.00], "packet_sizes": [128, 128, 130, 128, 128, 128]},
    {"id": "FLOW-02", "type": "malicious", "category": "Static C2", "domain": "api.telemetry-metrics.org", "timestamps": [0.0, 10.05, 20.02, 30.08, 40.01, 50.04], "packet_sizes": [256, 256, 256, 258, 256, 256]},
    {"id": "FLOW-03", "type": "malicious", "category": "Static C2", "domain": "https://ms-edge-update.com", "timestamps": [0.0, 3.00, 6.01, 9.00, 12.02, 15.01], "packet_sizes": [96, 96, 96, 96, 98, 96]},
    {"id": "FLOW-04", "type": "malicious", "category": "Static C2", "domain": "auth.github-assets-cdn.io", "timestamps": [0.0, 15.01, 30.00, 45.02, 60.01, 75.00], "packet_sizes": [512, 512, 512, 512, 512, 512]},
    {"id": "FLOW-05", "type": "malicious", "category": "Static C2", "domain": "healthcheck.aws-east.net", "timestamps": [0.0, 2.50, 5.01, 7.50, 10.02, 12.51], "packet_sizes": [64, 64, 66, 64, 64, 64]},
    {"id": "FLOW-06", "type": "malicious", "category": "Jitter C2", "domain": "cdn-node4.akamai-edge.net", "timestamps": [0.0, 5.4, 10.1, 15.8, 20.3, 25.9], "packet_sizes": [128, 136, 124, 132, 128, 140]},
    {"id": "FLOW-07", "type": "malicious", "category": "Jitter C2", "domain": "metrics.cloud-telemetry.io", "timestamps": [0.0, 9.2, 19.8, 28.9, 39.7, 50.1], "packet_sizes": [256, 248, 260, 252, 264, 256]},
    {"id": "FLOW-08", "type": "malicious", "category": "Jitter C2", "domain": "push.notify-service.org", "timestamps": [0.0, 4.3, 8.1, 12.6, 16.2, 20.8], "packet_sizes": [112, 118, 108, 116, 112, 120]},
    {"id": "FLOW-09", "type": "malicious", "category": "Jitter C2", "domain": "https://cdn-static-assets.com", "timestamps": [0.0, 11.4, 21.6, 33.1, 43.5, 55.0], "packet_sizes": [320, 312, 328, 316, 324, 320]},
    {"id": "FLOW-10", "type": "malicious", "category": "Jitter C2", "domain": "status.api-gateway.net", "timestamps": [0.0, 6.6, 12.5, 19.2, 25.1, 31.8], "packet_sizes": [160, 168, 156, 164, 160, 166]},
    {"id": "FLOW-11", "type": "malicious", "category": "DNS Tunneling", "domain": "a9f82c10e7b4d91a8f0c3b2e19d8a7c6.exfil-gw.net", "timestamps": [0.0, 0.4, 1.9, 2.1, 5.5, 6.0], "packet_sizes": [210, 215, 208, 220, 212, 218]},
    {"id": "FLOW-12", "type": "malicious", "category": "DNS Tunneling", "domain": "7x9k2m8p4q1w6z3v5n0b8c7d2f4g6h8j.tunnel-ops.org", "timestamps": [0.0, 1.2, 3.8, 4.1, 9.2, 11.0], "packet_sizes": [190, 195, 188, 192, 201, 194]},
    {"id": "FLOW-13", "type": "malicious", "category": "DNS Tunneling", "domain": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9.c2-dns.xyz", "timestamps": [0.0, 0.8, 2.3, 4.9, 5.2, 8.7], "packet_sizes": [230, 228, 232, 229, 231, 230]},
    {"id": "FLOW-14", "type": "malicious", "category": "DNS Tunneling", "domain": "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6.shadow-net.io", "timestamps": [0.0, 2.0, 2.4, 6.1, 7.3, 12.0], "packet_sizes": [180, 184, 182, 185, 181, 183]},
    {"id": "FLOW-15", "type": "malicious", "category": "DNS Tunneling", "domain": "https://stealth-drop.com", "timestamps": [0.0, 0.3, 1.7, 3.9, 4.0, 7.8], "packet_sizes": [240, 242, 238, 241, 239, 240]},
    {"id": "FLOW-16", "type": "malicious", "category": "DGA + TLS JA3", "domain": "x9k2p7q8z4.com", "timestamps": [0.0, 4.2, 11.9, 25.1, 31.4, 48.0], "packet_sizes": list((140, 890, 310, 1200, 450, 980)), "ja3_string": "771,47-53-5-10"},
    {"id": "FLOW-17", "type": "malicious", "category": "DGA + TLS JA3", "domain": "m4v8n2c6w1q9.net", "timestamps": [0.0, 2.1, 9.8, 14.3, 29.7, 41.2], "packet_sizes": list((220, 640, 180, 1100, 390, 850)), "ja3_string": "769,49171-49172-47-53"},
    {"id": "FLOW-18", "type": "malicious", "category": "DGA + TLS JA3", "domain": "https://r7t3y9u5i2o8.org", "timestamps": [0.0, 6.4, 15.2, 22.8, 38.5, 52.1], "packet_sizes": list((310, 920, 270, 1340, 510, 760)), "ja3_string": "771,49161-49162-10"},
    {"id": "FLOW-19", "type": "benign", "category": "Normal HTTPS", "domain": "https://google.com", "timestamps": [0.0, 0.15, 1.80, 7.45, 8.10, 24.30], "packet_sizes": list((540, 1420, 320, 1420, 890, 210)), "ja3_string": "771,4865-4866-4867-49195"},
    {"id": "FLOW-20", "type": "benign", "category": "Normal HTTPS", "domain": "trustlab.iitb.ac.in", "timestamps": [0.0, 0.22, 3.10, 14.60, 15.05, 42.80], "packet_sizes": list((410, 1380, 1420, 290, 1150, 640)), "ja3_string": "771,4865-4866-4867-49199"},
    {"id": "FLOW-21", "type": "benign", "category": "Normal HTTPS", "domain": "github.com", "timestamps": [0.0, 0.08, 0.95, 5.20, 19.40, 21.15], "packet_sizes": list((620, 1420, 1420, 510, 1290, 340)), "ja3_string": "771,4865-4866-4867-49195"},
    {"id": "FLOW-22", "type": "benign", "category": "Normal HTTPS", "domain": "https://youtube.com", "timestamps": [0.0, 0.05, 0.12, 4.80, 12.30, 31.50], "packet_sizes": list((1420, 1420, 1420, 480, 1420, 920)), "ja3_string": "771,49195-49199-4865"},
    {"id": "FLOW-23", "type": "benign", "category": "Normal HTTPS", "domain": "https://google.com", "timestamps": [0.0, 0.40, 6.75, 18.20, 19.00, 55.40], "packet_sizes": list((720, 1420, 810, 1390, 460, 1120)), "ja3_string": "771,4865-4866-4867-49195"}
]

with open("traffic_flows.json", "w") as f:
    json.dump(flows, f, indent=2)

print("Generated 23-flow V3.0 benchmark dataset!")
