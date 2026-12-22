import csv
import tempfile
import unittest
from pathlib import Path

import advanced_sniffer as sniffer


class FakeLayer:
    def __init__(self, **attrs):
        self.__dict__.update(attrs)


class FakePacket:
    def __init__(self, layers, size=64):
        self._layers = layers
        self._size = size

    def haslayer(self, layer_cls):
        return layer_cls in self._layers

    def __getitem__(self, layer_cls):
        return self._layers[layer_cls]

    def __len__(self):
        return self._size


IP = object()
TCP = object()
UDP = object()
ICMP = object()


class TestAdvancedSniffer(unittest.TestCase):
    def test_extracts_tcp_packet_with_ports(self):
        pkt = FakePacket({
            IP: FakeLayer(src="10.0.0.1", dst="10.0.0.2"),
            TCP: FakeLayer(sport=54321, dport=443),
        }, size=128)
        info = sniffer.extract_packet_info(pkt, IP, TCP, UDP, ICMP)
        self.assertIsNotNone(info)
        self.assertEqual(info["protocol"], "TCP")
        self.assertEqual(info["src_port"], 54321)
        self.assertEqual(info["dst_port"], 443)
        self.assertEqual(info["size"], 128)

    def test_extracts_udp_icmp_other_and_ignores_non_ip(self):
        udp_pkt = FakePacket({IP: FakeLayer(src="1.1.1.1", dst="2.2.2.2"), UDP: FakeLayer(sport=53, dport=53000)}, size=74)
        self.assertEqual(sniffer.extract_packet_info(udp_pkt, IP, TCP, UDP, ICMP)["protocol"], "UDP")

        icmp_pkt = FakePacket({IP: FakeLayer(src="1.1.1.1", dst="8.8.8.8"), ICMP: FakeLayer()}, size=98)
        icmp_info = sniffer.extract_packet_info(icmp_pkt, IP, TCP, UDP, ICMP)
        self.assertEqual(icmp_info["protocol"], "ICMP")
        self.assertIsNone(icmp_info["src_port"])

        other_pkt = FakePacket({IP: FakeLayer(src="1.1.1.1", dst="2.2.2.2")}, size=60)
        self.assertEqual(sniffer.extract_packet_info(other_pkt, IP, TCP, UDP, ICMP)["protocol"], "OTHER")

        non_ip = FakePacket({}, size=42)
        self.assertIsNone(sniffer.extract_packet_info(non_ip, IP, TCP, UDP, ICMP))

    def test_packet_stats_and_formatting(self):
        stats = sniffer.PacketStats()
        stats.record("TCP", 100)
        stats.record("UDP", 50)
        stats.record("ICMP", 64)
        stats.record("OTHER", 40)
        self.assertEqual(stats.total_packets, 4)
        self.assertEqual(stats.total_bytes, 254)
        self.assertIn("TCP: 1 | UDP: 1 | ICMP: 1 | OTHER: 1", stats.format_summary())

        entry = sniffer.format_txt_entry({
            "timestamp": "2026-12-22 10:00:00",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "protocol": "TCP",
            "src_port": 1234,
            "dst_port": 80,
            "size": 100,
        })
        self.assertIn("(1234 -> 80)", entry)

    def test_csv_header_and_row_export(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "out.csv"
            sniffer.ensure_csv_header(csv_path)
            sniffer.append_csv_row(csv_path, {
                "timestamp": "2026-12-22 10:00:00",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "TCP",
                "src_port": 5000,
                "dst_port": 22,
                "size": 74,
            })
            with csv_path.open(encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[0], sniffer.CSV_HEADERS)
            self.assertEqual(rows[1][4:6], ["5000", "22"])

    def test_cli_parser_accepts_flags(self):
        args = sniffer.build_parser().parse_args(["-i", "eth0", "-c", "10", "-f", "tcp", "-q"])
        self.assertEqual(args.interface, "eth0")
        self.assertEqual(args.count, 10)
        self.assertEqual(args.bpf_filter, "tcp")
        self.assertTrue(args.quiet)


if __name__ == "__main__":
    unittest.main()
