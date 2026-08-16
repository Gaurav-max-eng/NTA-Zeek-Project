# Network Traffic Analysis with Wireshark & Zeek 🕵️‍♂️📡

A cybersecurity simulation project that generates network traffic, extracts protocol metadata using **Zeek (formerly Bro)**, and analyzes the logs via **Python (Pandas)** to detect anomalies like port scans. 

This repository serves as a foundational blueprint for automated SOC (Security Operations Center) workflows and incident response analysis.

## 🚀 Project Architecture

1. **Traffic Simulation**: A Python script utilizing `Scapy` generates synthetic network activity (HTTP, DNS) intermixed with malicious behavior (SYN Port Scan).
2. **Packet Capture**: The traffic is saved as a `.pcap` file, ready for deep-dive GUI inspection in Wireshark.
3. **Log Generation**: A bash script feeds the PCAP through Zeek, generating structured metadata logs (e.g., `conn.log`, `dns.log`).
4. **Threat Hunting**: A Python analytics script parses Zeek's outputs to flag anomalous behavior.

## 🛠️ Prerequisites

* Python 3.x
* [Wireshark](https://www.wireshark.org/) (for manual PCAP inspection)
* [Zeek](https://zeek.org/) (Linux/macOS recommended)
* Required Python libraries: `pip install -r requirements.txt`

## ⚙️ Execution Steps

**Step 1: Generate the PCAP**
Run the simulation to generate a `simulation.pcap` file in the `pcaps/` directory.
```bash
cd src
sudo python3 generate_pcap.py
