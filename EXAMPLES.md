# Packet Analyzer - Usage Examples

This document provides detailed usage examples for the Packet Analyzer toolkit.

## Example 1: Analyze a Local PCAP File

```bash
python main.py --pcap /path/to/capture.pcap
```

**What it does:**
- Loads the PCAP file
- Analyzes all packet flows
- Extracts DNS queries
- Displays a formatted report

**Sample Output:**
```
================================================================================
                          PACKET ANALYSIS REPORT
================================================================================

DNS QUERIES: 5 found
FLOWS WITHOUT RESPONSE: 3 potentially blocked connections
```

## Example 2: Remote Packet Capture

```bash
python main.py --remote 192.168.1.100 \
               --user admin \
               --password secret123 \
               --interface eth0 \
               --duration 30
```

**What it does:**
1. Connects to 192.168.1.100 via SSH
2. Captures packets on eth0 interface for 30 seconds
3. Transfers the PCAP file back to local machine
4. Analyzes the captured packets
5. Displays the report

**Requirements:**
- SSH access to the remote device
- tcpdump installed on remote device
- Root/sudo privileges on remote device

## Example 3: Save Report to File

```bash
python main.py --pcap capture.pcap --output report.txt
```

**What it does:**
- Analyzes the PCAP file
- Saves the report to `report.txt`
- Also displays the report in terminal

## Example 4: Continuous Monitoring

For continuous monitoring, you can capture packets periodically:

```bash
# Capture for 60 seconds every 5 minutes
while true; do
    python main.py --remote 192.168.1.100 \
                   --user monitor \
                   --password pass123 \
                   --interface eth0 \
                   --duration 60 \
                   --output "report_$(date +%Y%m%d_%H%M%S).txt"
    sleep 300
done
```

## Example 5: Analyzing Specific Traffic

To analyze specific types of traffic, you can filter the PCAP file first using tshark:

```bash
# Filter only DNS traffic
tshark -r original.pcap -Y "dns" -w dns_only.pcap

# Analyze the filtered capture
python main.py --pcap dns_only.pcap
```

## Understanding the Output

### DNS Queries Section
Shows all DNS lookups found in the capture:
- **Domain**: The queried domain name
- **Resolved IPs**: IP addresses returned in the DNS response
- **Status**: Success, No Such Name, or Error codes

### Flows Without Response Section
Shows network flows where requests received no response:
- **Source IP**: The device that sent the request
- **Src Port**: The source port of the request
- **Destination IP**: The target of the request
- **Dst Port**: The destination port of the request
- **Protocol**: TCP, UDP, or ICMP

These flows may indicate:
- Blocked ports or IPs (either source or destination)
- Firewall rules affecting specific port combinations
- Network connectivity issues
- Services that are down

## Troubleshooting Examples

### Example: Interface Not Found
If you get an error about the interface not existing:

```bash
# First, SSH to the remote device and check interfaces
ssh user@192.168.1.100 "ip addr show"

# Use the correct interface name
python main.py --remote 192.168.1.100 --user admin --password secret --interface ens33 --duration 60
```

### Example: Permission Denied
If remote capture fails with permission errors:

```bash
# Test tcpdump manually on remote device
ssh user@192.168.1.100 "sudo tcpdump -i eth0 -c 10"

# Ensure the user has sudo privileges for tcpdump
```

### Example: Empty PCAP File
If the capture is empty (no packets captured):

```bash
# Verify there's traffic on the interface
ssh user@192.168.1.100 "sudo tcpdump -i eth0 -c 10"

# Try a longer duration
python main.py --remote 192.168.1.100 --user admin --password secret --interface eth0 --duration 120
```

## Advanced Usage

### Batch Processing Multiple PCAP Files

```bash
#!/bin/bash
for pcap in /path/to/captures/*.pcap; do
    echo "Processing: $pcap"
    python main.py --pcap "$pcap" --output "${pcap%.pcap}_report.txt"
done
```

### Integration with Other Tools

```bash
# Capture with tcpdump and analyze immediately
sudo tcpdump -i eth0 -w capture.pcap -G 60 -W 1 && \
python main.py --pcap capture.pcap
```

### Remote Capture with Custom tcpdump Filters

For more advanced scenarios, you may want to modify the remote_capture.py to support tcpdump filters:

```python
# Example modification to remote_capture.py
capture_cmd = (
    f"timeout {duration} tcpdump -i {interface} "
    f"'port 80 or port 443' -w {remote_pcap} 2>&1 || "
    f"[ $? -eq 124 ] && echo 'Capture completed'"
)
```

This allows you to capture only HTTP/HTTPS traffic.
