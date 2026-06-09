# Packet Analyzer

A simple network packet analyzer built in C++ using libpcap.

## Features

- Capture live network packets
- Decode IPv4 packets
- Decode TCP packets
- Decode UDP packets
- Detect DNS traffic
- Display source and destination IP addresses
- Show protocol-wise packet statistics

## Technologies

- C++
- Linux
- libpcap
- TCP/IP Networking

## Installation

Ubuntu:

```bash
sudo apt update
sudo apt install libpcap-dev
```

Compile:

```bash
g++ main.cpp PacketParser.cpp -o analyzer -lpcap
```

Run:

```bash
sudo ./analyzer
```

## Sample Output

```text
Packet #1

Source IP : 192.168.1.5
Destination IP : 8.8.8.8

Protocol : UDP

Source Port : 55321
Destination Port : 53

DNS Traffic Detected
```

## Concepts Used

- Ethernet Header
- IPv4 Header
- TCP Header
- UDP Header
- DNS Detection
- Packet Capture
- Network Monitoring