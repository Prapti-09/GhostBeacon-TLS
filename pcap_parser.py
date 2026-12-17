import struct
from detector_engine import analyze_flow

PCAP_GLOBAL_HEADER_LEN = 24
PCAP_PACKET_HEADER_LEN = 16


def create_sample_pcap(filepath: str, timestamps: list, packet_sizes: list):
    # Standard 24-byte PCAP Global Header (Magic 0xa1b2c3d4, v2.4, Ethernet linktype=1)
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    with open(filepath, "wb") as f:
        f.write(global_header)
        for ts, size in zip(timestamps, packet_sizes):
            ts_sec = int(ts)
            ts_usec = int(round((ts - ts_sec) * 1_000_000))
            dummy_payload = b"\x00" * size
            pkt_header = struct.pack("<IIII", ts_sec, ts_usec, size, size)
            f.write(pkt_header)
            f.write(dummy_payload)


def read_pcap_metadata(filepath: str):
    timestamps = []
    packet_sizes = []

    with open(filepath, "rb") as f:
        global_header = f.read(PCAP_GLOBAL_HEADER_LEN)
        if len(global_header) < PCAP_GLOBAL_HEADER_LEN:
            raise ValueError("Invalid or empty PCAP file")

        while True:
            pkt_header = f.read(PCAP_PACKET_HEADER_LEN)
            if len(pkt_header) < PCAP_PACKET_HEADER_LEN:
                break

            ts_sec, ts_usec, incl_len, orig_len = struct.unpack("<IIII", pkt_header)
            timestamps.append(ts_sec + ts_usec / 1_000_000)
            packet_sizes.append(orig_len)
            f.seek(incl_len, 1)

    return timestamps, packet_sizes


if __name__ == "__main__":
    test_pcap = "sample_beacon.pcap"
    create_sample_pcap(
        test_pcap,
        timestamps=[0.0, 5.01, 10.00, 15.02, 20.01, 25.00],
        packet_sizes=[128, 128, 130, 128, 128, 128],
    )
    extracted_ts, extracted_sizes = read_pcap_metadata(test_pcap)
    is_mal, reason, metrics = analyze_flow(
        "cdn-update.cloudsync.net", extracted_ts, extracted_sizes
    )
    print(f"PCAP File : {test_pcap}")
    print(f"Packets   : {len(extracted_ts)}")
    print(f"Detected  : {is_mal} | {reason}")
