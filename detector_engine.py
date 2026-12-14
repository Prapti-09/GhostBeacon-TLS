import math
import statistics

# Known legitimate browser/OS TLS ClientHello JA3 prefixes (Chrome, Firefox, Safari, Edge)
TRUSTED_JA3_PREFIXES = (
    "771,4865-4866-4867",  # Modern TLS 1.3 Chrome/Edge/Firefox
    "771,49195-49199",     # Standard Safari / iOS TLS
)

def shannon_entropy(text: str) -> float:
    """Calculates Shannon Entropy (randomness in bits/char) of a string."""
    if not text:
        return 0.0
    freq = {ch: text.count(ch) / len(text) for ch in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())

def normalize_domain(raw_domain: str) -> str:
    """Strips http://, https://, and URL paths before extracting subdomain."""
    cleaned = raw_domain.lower().strip()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]
    return cleaned.split("/")[0]

def is_anomalous_ja3(ja3_string: str | None) -> bool:
    """Flags custom/untrusted TLS ClientHello cipher suites not matching standard browsers."""
    if not ja3_string:
        return False
    return not ja3_string.startswith(TRUSTED_JA3_PREFIXES)

def analyze_flow(
    domain: str,
    timestamps: list[float],
    packet_sizes: list[int],
    ja3_string: str | None = None
) -> tuple[bool, str, dict]:
    """
    Analyzes encrypted flow metadata without payload decryption.
    Detects DNS Tunneling, Static/Jitter-Evading C2 Beacons, and DGA + TLS ClientHello Anomalies.
    """
    clean_dom = normalize_domain(domain)
    subdomain = clean_dom.split(".")[0]
    entropy = shannon_entropy(subdomain)
    sub_len = len(subdomain)
    ja3_anomaly = is_anomalous_ja3(ja3_string)

    iats = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
    mean_iat = statistics.mean(iats) if iats else 0.0
    iat_stdev = statistics.stdev(iats) if len(iats) > 1 else 0.0
    jitter_ratio = (iat_stdev / mean_iat) if mean_iat > 0 else 1.0

    size_stdev = statistics.stdev(packet_sizes) if len(packet_sizes) > 1 else 0.0

    metrics = {
        "normalized_domain": clean_dom,
        "subdomain_entropy": round(entropy, 3),
        "subdomain_length": sub_len,
        "iat_jitter_ratio": round(jitter_ratio, 4),
        "packet_size_stdev": round(size_stdev, 2),
        "ja3_anomaly": ja3_anomaly,
    }

    # Rule A: High-entropy, long subdomain -> DNS Tunneling Exfiltration
    if entropy > 3.8 and sub_len >= 24:
        return True, f"DNS Tunneling Detected (Entropy={entropy:.2f}, Len={sub_len})", metrics

    # Rule B: Low/Moderate Jitter (<20%) + Uniform Packet Sizes -> Static or Jitter-Evading C2 Beacon
    if jitter_ratio < 0.20 and size_stdev < 25.0:
        beacon_type = "Static C2 Beacon" if jitter_ratio < 0.05 else "Jitter-Evading C2 Beacon"
        return True, f"{beacon_type} Detected (Jitter={jitter_ratio:.4f}, SizeStd={size_stdev:.1f}B)", metrics

    # Rule C: Short DGA Domain (high entropy) + Non-Browser TLS ClientHello Fingerprint
    if entropy > 3.2 and sub_len >= 8 and ja3_anomaly:
        return True, f"DGA + Anomalous TLS Handshake Detected (Entropy={entropy:.2f}, JA3_Anomaly=True)", metrics

    return False, "Benign Encrypted Traffic", metrics
