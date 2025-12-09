# Packet Analyzer Toolkit

A Python-based packet capture and analysis toolkit using PyShark that can process packets both locally and remotely via SSH.

## Features

- **Dual Input Modes**: Analyze local PCAP files or capture packets remotely via SSH
- **Flow Analysis**: Detect request-response patterns and identify potentially blocked IPs/ports
- **DNS Extraction**: Extract DNS queries with resolved IP addresses and response status
- **IP Filtering**: Automatically exclude bogon and multicast addresses from analysis, with support for custom exclusions
- **Formatted Reports**: Generate clean, readable terminal reports
- **Modular Architecture**: Well-organized codebase with separate modules for each function

## Project Structure

```
packet_analyzer/
├── main.py              # Entry point and orchestrator
├── remote_capture.py    # Remote packet capture via SSH
├── local_capture.py     # Local PCAP file processing
├── flow_analyzer.py     # Flow analysis to detect blocked IPs/ports
├── dns_extractor.py     # DNS query extraction
├── ip_filter.py         # IP filtering (bogons, multicast, custom exclusions)
├── report_generator.py  # Formatted terminal report generation
├── requirements.txt     # Python dependencies
└── README.md           # This file
```

## Requirements

- Python 3.7 or higher
- TShark (Wireshark's command-line tool)
- SSH access to remote devices (for remote capture mode)
- Root/sudo privileges on remote device (for packet capture)

## Installation

1. **Clone the repository:**
   ```bash
   git clone <repository-url>
   cd Toolkit-CGR/packet_analyzer
   ```

2. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Install TShark:**
   
   - **Ubuntu/Debian:**
     ```bash
     sudo apt-get update
     sudo apt-get install tshark
     ```
   
   - **macOS (with Homebrew):**
     ```bash
     brew install wireshark
     ```
   
   - **Windows:**
     Download and install Wireshark from https://www.wireshark.org/download.html

## Usage

### Analyze a Local PCAP File

```bash
python main.py --pcap /path/to/capture.pcap
```

### Capture Remotely from a Device

```bash
python main.py --remote 192.168.1.100 \
               --user admin \
               --password secret \
               --interface eth0 \
               --duration 60
```

**Parameters:**
- `--remote`: IP address or hostname of the remote device
- `--user`: SSH username
- `--password`: SSH password
- `--interface`: Network interface to capture from (e.g., eth0, wlan0)
- `--duration`: Capture duration in seconds

### Save Report to File

```bash
python main.py --pcap capture.pcap --output report.txt
```

### IP Filtering

By default, the tool excludes bogon and multicast addresses from analysis. This includes:

- **IPv4 Bogons**: Private addresses (RFC 1918), loopback, link-local, documentation addresses, multicast (including 239.x.x.x), etc.
- **IPv6 Bogons**: Loopback, link-local, unique local addresses (ULA), documentation, multicast, etc.

**Include bogons in analysis:**
```bash
python main.py --pcap capture.pcap --include-bogons
```

**Add custom IP exclusions:**
```bash
python main.py --pcap capture.pcap --exclude-ips "1.2.3.0/24,10.50.0.0/16"
```

**Include bogons but exclude custom IPs:**
```bash
python main.py --pcap capture.pcap --include-bogons --exclude-ips "1.2.3.0/24"
```

## Output

The tool generates a comprehensive report containing:

### 1. Exclusion Summary (if IP filtering is enabled)
- Number of flows excluded due to bogon/multicast filtering

### 2. DNS Queries
- Queried domain names
- Resolved IP addresses (IPv4 and IPv6)
- Response status (Success, No Such Name, Bogon, etc.)

### 3. Flows Without Response
- Source IP address
- Destination IP address
- Destination port
- Protocol (TCP/UDP/ICMP)

These flows may indicate blocked IPs or ports, as they represent requests that never received a response.

## Example Output

```
================================================================================
                          PACKET ANALYSIS REPORT
================================================================================

────────────────────────────────────────────────────────────────────────────────
                                  DNS QUERIES
────────────────────────────────────────────────────────────────────────────────

Total DNS queries found: 5

Domain                      Resolved IPs                              Status
------------------------------------------------  ----------------------------------------  ---------------
example.com                 93.184.216.34                             Success
google.com                  142.250.80.46, 2607:f8b0:4004:c07::...   Success
nonexistent.local           N/A                                       No Such Name

────────────────────────────────────────────────────────────────────────────────
                   FLOWS WITHOUT RESPONSE (Potentially Blocked)
────────────────────────────────────────────────────────────────────────────────

Total flows without response: 3

Source IP           Src Port    Destination IP      Dst Port    Protocol
------------------  ----------  ------------------  ----------  ----------
192.168.1.50        54321       10.0.0.100          443         TCP
192.168.1.50        49152       8.8.8.8             53          UDP
192.168.1.50        55678       1.1.1.1             80          TCP

================================================================================
                               END OF REPORT
================================================================================
```

## How It Works

1. **Packet Capture:**
   - **Local Mode**: Reads packets from an existing PCAP file
   - **Remote Mode**: Connects to a remote device via SSH, executes tcpdump, and transfers the captured file back

2. **Flow Analysis:**
   - Tracks all TCP, UDP, and ICMP flows
   - Identifies request-response pairs
   - Flags flows where requests have no corresponding response

3. **DNS Extraction:**
   - Parses DNS query and response packets
   - Extracts domain names and resolved IP addresses
   - Records response status codes

4. **Report Generation:**
   - Formats all extracted information into a readable terminal report
   - Optionally saves the report to a file

## Security Considerations

- **SSH Host Key Verification**: The toolkit uses Paramiko's `AutoAddPolicy` which automatically accepts unknown SSH host keys. This is convenient but presents a security risk (man-in-the-middle attacks). For production use:
  - Verify host keys manually before first connection
  - Consider implementing key-based authentication instead of passwords
  - Use known_hosts file for trusted hosts
  
- **Password Security**: Passwords are passed as command-line arguments. In production environments, consider using:
  - SSH key-based authentication
  - Environment variables
  - Secure credential storage systems
  - Password prompts instead of command-line arguments
  
- **Remote Capture**: Requires root/sudo access on the remote device. Ensure you have proper authorization before capturing packets.

- **Packet Data Privacy**: Captured packets may contain sensitive information. Handle PCAP files securely and in accordance with your organization's data protection policies.

## Troubleshooting

### "TShark not found" Error
- Install Wireshark/TShark as described in the Installation section
- Ensure TShark is in your system PATH

### Remote Capture Permission Denied
- Ensure the remote user has sudo/root privileges
- Try running tcpdump with sudo on the remote device: `sudo tcpdump -i eth0`

### Empty PCAP File
- Check that the specified network interface is correct
- Verify that there is actual network traffic on the interface during capture
- Ensure sufficient permissions to capture packets

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues.

## License

This project is provided as-is for educational and professional use.
