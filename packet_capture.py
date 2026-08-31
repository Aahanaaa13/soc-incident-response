from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
from datetime import datetime
import threading
import time
import logging

logger = logging.getLogger(__name__)

# Flow tracker — groups packets into flows like CICIDS does
flow_table = defaultdict(lambda: {
    "start_time": None,
    "end_time": None,
    "fwd_packets": 0,
    "bwd_packets": 0,
    "fwd_bytes": 0,
    "bwd_bytes": 0,
    "syn_count": 0,
    "fin_count": 0,
    "psh_count": 0,
    "packet_times": [],
    "packet_lengths": [],
    "src_ip": "",
    "dst_ip": "",
    "src_port": 0,
    "dst_port": 0,
    "protocol": 0,
})

completed_flows = []
flow_lock = threading.Lock()
FLOW_TIMEOUT = 5  # seconds — close flow if no packets for 5s

def get_flow_key(packet):
    """Create a unique key for each network flow"""
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst
        proto = packet[IP].proto

        if TCP in packet:
            sport = packet[TCP].sport
            dport = packet[TCP].dport
        elif UDP in packet:
            sport = packet[UDP].sport
            dport = packet[UDP].dport
        else:
            sport, dport = 0, 0

        # Normalize direction — same flow regardless of direction
        if (src, sport) < (dst, dport):
            return (src, sport, dst, dport, proto)
        else:
            return (dst, dport, src, sport, proto)
    return None

def process_packet(packet):
    """Called for every captured packet"""
    if not IP in packet:
        return

    key = get_flow_key(packet)
    if key is None:
        return

    with flow_lock:
        flow = flow_table[key]
        now = time.time()

        # Initialize flow
        if flow["start_time"] is None:
            flow["start_time"] = now
            flow["src_ip"]   = packet[IP].src
            flow["dst_ip"]   = packet[IP].dst
            flow["dst_port"] = packet[TCP].dport if TCP in packet else (packet[UDP].dport if UDP in packet else 0)
            flow["protocol"] = packet[IP].proto

        flow["end_time"] = now
        pkt_len = len(packet)

        # Determine direction
        is_forward = packet[IP].src == flow["src_ip"]

        if is_forward:
            flow["fwd_packets"] += 1
            flow["fwd_bytes"]   += pkt_len
        else:
            flow["bwd_packets"] += 1
            flow["bwd_bytes"]   += pkt_len

        # TCP flags
        if TCP in packet:
            flags = packet[TCP].flags
            if flags & 0x02: flow["syn_count"] += 1  # SYN
            if flags & 0x01: flow["fin_count"] += 1  # FIN
            if flags & 0x08: flow["psh_count"] += 1  # PSH

        flow["packet_times"].append(now)
        flow["packet_lengths"].append(pkt_len)

def flow_to_log(key, flow):
    """Convert a completed flow into the format your ML model expects"""
    duration = (flow["end_time"] - flow["start_time"]) * 1e6  # microseconds
    total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]
    total_pkts  = flow["fwd_packets"] + flow["bwd_packets"]

    flow_bytes_per_sec = total_bytes / max(duration / 1e6, 0.001)
    flow_pkts_per_sec  = total_pkts  / max(duration / 1e6, 0.001)

    # Calculate inter-arrival time mean
    times = flow["packet_times"]
    if len(times) > 1:
        iats = [times[i+1] - times[i] for i in range(len(times)-1)]
        fwd_iat_mean = (sum(iats) / len(iats)) * 1e6  # microseconds
    else:
        fwd_iat_mean = 0

    pkt_length_mean = (sum(flow["packet_lengths"]) / len(flow["packet_lengths"])
                       if flow["packet_lengths"] else 0)

    return {
        "src_ip":             flow["src_ip"],
        "dst_ip":             flow["dst_ip"],
        "dst_port":           flow["dst_port"],
        "flow_duration":      duration,
        "fwd_packets":        flow["fwd_packets"],
        "bwd_packets":        flow["bwd_packets"],
        "flow_bytes_per_sec": flow_bytes_per_sec,
        "flow_pkts_per_sec":  flow_pkts_per_sec,
        "syn_flag":           flow["syn_count"],
        "fin_flag":           flow["fin_count"],
        "psh_flag":           flow["psh_count"],
        "fwd_iat_mean":       fwd_iat_mean,
        "pkt_length_mean":    pkt_length_mean,
        "timestamp":          datetime.now().isoformat(),
        "ground_truth":       "LIVE",
        "is_attack":          -1,   # unknown — ML will decide
        "attack_class":       "LIVE"
    }

def expire_old_flows():
    """Background thread — closes flows that haven't seen packets recently"""
    while True:
        now = time.time()
        with flow_lock:
            expired_keys = [
                k for k, v in flow_table.items()
                if v["end_time"] and (now - v["end_time"]) > FLOW_TIMEOUT
            ]
            for key in expired_keys:
                flow = flow_table.pop(key)
                if flow["fwd_packets"] + flow["bwd_packets"] >= 2:
                    log = flow_to_log(key, flow)
                    completed_flows.append(log)
                    if len(completed_flows) > 500:
                        completed_flows.pop(0)
        time.sleep(1)

def start_capture(interface=None):
    """
    Start live packet capture.
    interface=None means capture on all interfaces.
    On Windows use interface name like 'Ethernet' or 'Wi-Fi'
    """
    # Start flow expiry thread
    t = threading.Thread(target=expire_old_flows, daemon=True)
    t.start()

    logger.info("Starting live capture on interface: %s", interface or "all")
    logger.info("Press Ctrl+C to stop")

    sniff(
        iface=interface,
        prn=process_packet,
        store=False,        # Don't store in memory
        filter="ip"         # Only IP packets
    )

def get_latest_flows(n=10):
    """Get the most recent completed flows for dashboard"""
    return completed_flows[-n:]