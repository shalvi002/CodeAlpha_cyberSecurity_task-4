# CodeAlpha_cyberSecurity_task-4
Task_4

from scapy.all import sniff, IP, TCP, ICMP
from collections import defaultdict
import time

# Thresholds
PORT_SCAN_THRESHOLD = 10     # ports in short time
ICMP_THRESHOLD = 20          # pings per time window
TIME_WINDOW = 10             # seconds

# Data tracking
port_scan_tracker = defaultdict(list)
icmp_tracker = defaultdict(list)

def detect_intrusion(packet):
    current_time = time.time()

    if IP in packet:
        src_ip = packet[IP].src

        # ---------- PORT SCAN DETECTION ----------
        if TCP in packet:
            dst_port = packet[TCP].dport
            flags = packet[TCP].flags

            port_scan_tracker[src_ip].append((dst_port, current_time))

            # Remove old entries
            port_scan_tracker[src_ip] = [
                p for p in port_scan_tracker[src_ip]
                if current_time - p[1] <= TIME_WINDOW
            ]

            scanned_ports = {p[0] for p in port_scan_tracker[src_ip]}

            if len(scanned_ports) >= PORT_SCAN_THRESHOLD:
                print(f"[ALERT] Possible Port Scan from {src_ip}")
                port_scan_tracker[src_ip].clear()

            # Suspicious TCP flags
            if flags == 0:
                print(f"[ALERT] Suspicious TCP NULL scan from {src_ip}")

        # ---------- ICMP FLOOD DETECTION ----------
        if ICMP in packet:
            icmp_tracker[src_ip].append(current_time)

            icmp_tracker[src_ip] = [
                t for t in icmp_tracker[src_ip]
                if current_time - t <= TIME_WINDOW
            ]

            if len(icmp_tracker[src_ip]) >= ICMP_THRESHOLD:
                print(f"[ALERT] Possible ICMP Flood Attack from {src_ip}")
                icmp_tracker[src_ip].clear()

def start_ids():
    print("Starting Network Intrusion Detection System...")
    print("Press CTRL+C to stop\n")
    sniff(prn=detect_intrusion, store=False)

if __name__ == "__main__":
    start_ids()

**OYTPUT:-**
<img width="871" height="242" alt="image" src="https://github.com/user-attachments/assets/275092c7-150d-4f6c-937d-ad540356efa5" />
