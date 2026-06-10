# Advanced Network Sniffer

## Objective

The objective of this project is to capture and analyze network traffic in real time using Python and Scapy. The tool helps understand packet structures, network protocols, and communication between devices.

## Tools Used

* Python 3
* Scapy
* Kali Linux

## Features

* Real-time packet capture
* Source and destination IP detection
* TCP, UDP and ICMP protocol identification
* Source and destination port detection
* Packet size monitoring
* Packet logging to text file
* CSV export for analysis
* Protocol statistics

## Methodology

The program uses the Scapy library to sniff packets from the network interface. Captured packets are inspected to extract source IP, destination IP, protocol type, port numbers and packet size. Information is displayed on the terminal and stored in log files for later analysis.

## Results

The network sniffer successfully captured TCP, UDP and ICMP packets generated through web browsing and ping commands. Packet information was stored in both text and CSV formats.

## Conclusion

This project demonstrates packet capture and protocol analysis using Python. It provides practical knowledge of network monitoring and packet inspection, which are important concepts in cybersecurity.
