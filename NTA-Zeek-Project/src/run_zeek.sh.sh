#!/bin/bash

PCAP_FILE="../pcaps/simulation.pcap"
LOG_DIR="../zeek_logs"

echo "[*] Cleaning up old logs..."
rm -rf $LOG_DIR
mkdir -p $LOG_DIR

echo "[*] Running Zeek on $PCAP_FILE..."
# Run zeek in the log directory so files are generated there
cd $LOG_DIR
zeek -C -r ../$PCAP_FILE

echo "[+] Zeek analysis complete. Logs generated in $LOG_DIR:"
ls -l *.log