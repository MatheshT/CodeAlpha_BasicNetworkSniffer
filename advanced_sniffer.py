from scapy.all import *
from datetime import datetime
import csv
import os

LOG_FILE = "packet_logs.txt"
CSV_FILE = "packets.csv"

# Packet Counters
tcp_count = 0
udp_count = 0
icmp_count = 0

# Create CSV file with header
if not os.path.exists(CSV_FILE):
    with open(CSV_FILE, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            "Timestamp",
            "Source IP",
            "Destination IP",
            "Protocol",
            "Packet Size"
        ])

def packet_callback(packet):
    global tcp_count, udp_count, icmp_count

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    protocol = "OTHER"

    if IP in packet:

        print("\n" + "=" * 60)
        print(f"Time             : {timestamp}")
        print(f"Source IP        : {packet[IP].src}")
        print(f"Destination IP   : {packet[IP].dst}")

        if TCP in packet:
            protocol = "TCP"
            tcp_count += 1

            print(f"Protocol         : {protocol}")
            print(f"Source Port      : {packet[TCP].sport}")
            print(f"Destination Port : {packet[TCP].dport}")

        elif UDP in packet:
            protocol = "UDP"
            udp_count += 1

            print(f"Protocol         : {protocol}")
            print(f"Source Port      : {packet[UDP].sport}")
            print(f"Destination Port : {packet[UDP].dport}")

        elif ICMP in packet:
            protocol = "ICMP"
            icmp_count += 1

            print(f"Protocol         : {protocol}")

        print(f"Packet Size      : {len(packet)} bytes")

        print("\nStatistics")
        print(f"TCP Packets      : {tcp_count}")
        print(f"UDP Packets      : {udp_count}")
        print(f"ICMP Packets     : {icmp_count}")

        # Save to TXT log
        with open(LOG_FILE, "a") as log:
            log.write(
                f"{timestamp} | "
                f"{packet[IP].src} -> {packet[IP].dst} | "
                f"{protocol} | "
                f"{len(packet)} bytes\n"
            )

        # Save to CSV
        with open(CSV_FILE, "a", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                timestamp,
                packet[IP].src,
                packet[IP].dst,
                protocol,
                len(packet)
            ])

print("=" * 60)
print("      ADVANCED NETWORK SNIFFER")
print("      Press CTRL + C to Stop")
print("=" * 60)

sniff(prn=packet_callback, store=False)
