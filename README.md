# Advanced Network Sniffer

## Objective
This project captures and analyzes network packets using Python and Scapy.

## Features
- Captures live IP network traffic with configurable interface, count, and BPF filter
- Displays Source and Destination IP addresses, protocol (`TCP`, `UDP`, `ICMP`, `OTHER`), ports, and packet size
- Tracks running protocol and byte statistics (printed on exit)
- Logs packets to TXT and exports structured CSV including source/destination ports
- Import-safe helpers with stdlib unit tests (no root or Scapy required to test)

## Technologies Used
- Python 3
- Scapy (`requirements.txt`)
- Kali Linux

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
# Default capture
sudo python3 advanced_sniffer.py

# Capture 25 TCP packets on eth0 quietly into custom files
sudo python3 advanced_sniffer.py -i eth0 -c 25 -f "tcp" --log out.txt --csv out.csv -q
```

## CSV Schema
`Timestamp, Source IP, Destination IP, Protocol, Source Port, Destination Port, Packet Size`

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author
Mathesh T
