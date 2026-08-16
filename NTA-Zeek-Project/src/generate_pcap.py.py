from scapy.all import *
import random

def generate_traffic(filename="../pcaps/simulation.pcap"):
    packets = []
    
    # 1. Normal DNS Traffic
    print("[*] Generating normal DNS traffic...")
    for _ in range(5):
        pkt = IP(dst="8.8.8.8")/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname="example.com"))
        packets.append(pkt)
        
    # 2. Normal HTTP Traffic
    print("[*] Generating normal HTTP traffic...")
    for _ in range(5):
        pkt = IP(dst="93.184.216.34")/TCP(dport=80, flags="S")
        packets.append(pkt)

    # 3. Anomalous Traffic (Simulated SYN Port Scan)
    print("[*] Generating anomalous traffic (Port Scan)...")
    target_ip = "192.168.1.100"
    for port in range(20, 30):
        pkt = IP(dst=target_ip)/TCP(dport=port, flags="S")
        packets.append(pkt)

    # Save to PCAP
    print(f"[*] Saving {len(packets)} packets to {filename}")
    wrpcap(filename, packets)
    print("[+] Done!")

if __name__ == "__main__":
    generate_traffic()