import pandas as pd
import os

def analyze_connections(log_path="../zeek_logs/conn.log"):
    if not os.path.exists(log_path):
        print("[-] conn.log not found. Run Zeek first.")
        return

    print(f"[*] Analyzing {log_path}...")
    
    # Zeek logs are tab-separated and start with comments. We skip the first 8 comment lines.
    # The 9th line contains headers.
    try:
        df = pd.read_csv(log_path, sep='\t', skiprows=8, header=None)
        
        # Manually defining the most common conn.log columns (simplified)
        columns = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 
                   'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 
                   'conn_state', 'local_orig', 'local_resp', 'missed_bytes', 
                   'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes']
        
        # Ensure we only apply headers to the matching number of columns
        df.columns = columns[:len(df.columns)]
        
        print("\n--- Top Destination Ports ---")
        port_counts = df['id.resp_p'].value_counts()
        print(port_counts.head(5))

        print("\n--- Potential Port Scan Detected ---")
        # If a single IP hits many unique ports, it's a red flag
        scan_check = df.groupby('id.orig_h')['id.resp_p'].nunique()
        suspects = scan_check[scan_check > 5]
        
        if not suspects.empty:
            for ip, count in suspects.items():
                print(f"[!] Warning: {ip} attempted connections on {count} unique ports.")
        else:
            print("[+] No port scans detected.")

    except Exception as e:
        print(f"[-] Error parsing log: {e}")

if __name__ == "__main__":
    analyze_connections()