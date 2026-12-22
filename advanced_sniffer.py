#!/usr/bin/env python3
"""
Advanced Network Sniffer using Python and Scapy.
Author: Mathesh T
"""
import argparse
import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

DEFAULT_LOG_FILE = "packet_logs.txt"
DEFAULT_CSV_FILE = "packets.csv"
CSV_HEADERS = [
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Packet Size",
]


@dataclass
class PacketStats:
    """Running counters for captured IP packets."""
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    other: int = 0
    total_bytes: int = 0

    @property
    def total_packets(self) -> int:
        return self.tcp + self.udp + self.icmp + self.other

    def record(self, protocol: str, size: int) -> None:
        if protocol == "TCP":
            self.tcp += 1
        elif protocol == "UDP":
            self.udp += 1
        elif protocol == "ICMP":
            self.icmp += 1
        else:
            self.other += 1
        self.total_bytes += max(0, size)

    def format_summary(self) -> str:
        return (
            f"Total: {self.total_packets} packets ({self.total_bytes} bytes) | "
            f"TCP: {self.tcp} | UDP: {self.udp} | ICMP: {self.icmp} | OTHER: {self.other}"
        )


def extract_packet_info(packet: Any, ip_layer: Any = None, tcp_layer: Any = None, udp_layer: Any = None, icmp_layer: Any = None) -> Optional[Dict[str, Any]]:
    """Extract normalized packet metadata from a Scapy packet or compatible object.

    Returns None when the packet does not contain an IP layer.
    """
    if ip_layer is None or tcp_layer is None or udp_layer is None or icmp_layer is None:
        from scapy.all import ICMP, IP, TCP, UDP  # type: ignore[import-not-found]
        ip_layer = ip_layer or IP
        tcp_layer = tcp_layer or TCP
        udp_layer = udp_layer or UDP
        icmp_layer = icmp_layer or ICMP

    if not packet.haslayer(ip_layer):
        return None

    ip_pkt = packet[ip_layer]
    protocol = "OTHER"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    if packet.haslayer(tcp_layer):
        protocol = "TCP"
        src_port = int(packet[tcp_layer].sport)
        dst_port = int(packet[tcp_layer].dport)
    elif packet.haslayer(udp_layer):
        protocol = "UDP"
        src_port = int(packet[udp_layer].sport)
        dst_port = int(packet[udp_layer].dport)
    elif packet.haslayer(icmp_layer):
        protocol = "ICMP"

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip": str(ip_pkt.src),
        "dst_ip": str(ip_pkt.dst),
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "size": len(packet),
    }


def format_txt_entry(info: Dict[str, Any]) -> str:
    """Format a single packet record for the TXT log file."""
    ports = ""
    if info["src_port"] is not None and info["dst_port"] is not None:
        ports = f" ({info['src_port']} -> {info['dst_port']})"
    return (
        f"{info['timestamp']} | "
        f"{info['src_ip']} -> {info['dst_ip']}{ports} | "
        f"{info['protocol']} | "
        f"{info['size']} bytes\n"
    )


def ensure_csv_header(csv_path: Path) -> None:
    """Create the CSV file with header columns if missing or empty."""
    if csv_path.exists() and csv_path.stat().st_size > 0:
        return
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerow(CSV_HEADERS)


def append_csv_row(csv_path: Path, info: Dict[str, Any]) -> None:
    """Append a normalized packet dictionary to the CSV file."""
    with csv_path.open("a", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerow([
            info["timestamp"],
            info["src_ip"],
            info["dst_ip"],
            info["protocol"],
            "" if info["src_port"] is None else info["src_port"],
            "" if info["dst_port"] is None else info["dst_port"],
            info["size"],
        ])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Capture and log live IP packets with Scapy.")
    parser.add_argument("-i", "--interface", default=None, help="Network interface to capture on (default: Scapy default).")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = unlimited).")
    parser.add_argument("-f", "--filter", dest="bpf_filter", default=None, help="Optional BPF capture filter (e.g., 'tcp or icmp').")
    parser.add_argument("--log", default=DEFAULT_LOG_FILE, help=f"Path to TXT log file (default: {DEFAULT_LOG_FILE}).")
    parser.add_argument("--csv", default=DEFAULT_CSV_FILE, help=f"Path to CSV export file (default: {DEFAULT_CSV_FILE}).")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress per-packet stdout output.")
    return parser


def run_sniffer(args: argparse.Namespace) -> int:
    from scapy.all import sniff  # type: ignore[import-not-found]

    log_path = Path(args.log)
    csv_path = Path(args.csv)
    ensure_csv_header(csv_path)
    stats = PacketStats()

    def packet_callback(packet: Any) -> None:
        info = extract_packet_info(packet)
        if info is None:
            return
        stats.record(info["protocol"], info["size"])
        txt_line = format_txt_entry(info)
        with log_path.open("a", encoding="utf-8") as log:
            log.write(txt_line)
        append_csv_row(csv_path, info)

        if not args.quiet:
            print("\n" + "=" * 60)
            print(f"Time             : {info['timestamp']}")
            print(f"Source IP        : {info['src_ip']}")
            print(f"Destination IP   : {info['dst_ip']}")
            print(f"Protocol         : {info['protocol']}")
            if info["src_port"] is not None:
                print(f"Source Port      : {info['src_port']}")
                print(f"Destination Port : {info['dst_port']}")
            print(f"Packet Size      : {info['size']} bytes")
            print(stats.format_summary())

    print("=" * 60)
    print("      ADVANCED NETWORK SNIFFER")
    print("      Press CTRL + C to Stop")
    print("=" * 60)

    try:
        sniff(
            iface=args.interface,
            count=args.count,
            filter=args.bpf_filter,
            prn=packet_callback,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    finally:
        print("\n" + stats.format_summary())
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return run_sniffer(args)


if __name__ == "__main__":
    raise SystemExit(main())
