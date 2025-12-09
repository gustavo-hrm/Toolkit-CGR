# Toolkit-CGR

## Packet Analyzer Toolkit

A Python-based packet capture and analysis toolkit using PyShark that can process packets both locally and remotely via SSH.

### Quick Start

```bash
# Install dependencies
cd packet_analyzer
pip install -r requirements.txt

# Analyze a local PCAP file
python main.py --pcap capture.pcap

# Capture remotely from a device
python main.py --remote 192.168.1.100 --user admin --password secret --interface eth0 --duration 60
```

### Full Documentation

For complete documentation, usage examples, and detailed information, see:
- [packet_analyzer/README.md](packet_analyzer/README.md)
- [EXAMPLES.md](EXAMPLES.md) - Detailed usage examples and troubleshooting

### Features

- **Local PCAP Analysis**: Process existing packet capture files
- **Remote Capture**: SSH into remote devices to capture packets live
- **Flow Analysis**: Identify requests without responses (potentially blocked IPs/ports)
- **DNS Extraction**: Extract DNS queries with resolved IP addresses
- **IP Filtering**: Automatically exclude bogon and multicast addresses from analysis
- **Formatted Reports**: Generate clean, readable terminal reports

### Project Structure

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
└── README.md           # Detailed documentation
```