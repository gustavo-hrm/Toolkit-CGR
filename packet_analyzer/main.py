"""
Packet Analyzer - Entry Point
A toolkit for capturing and analyzing network packets locally and remotely.
"""

import argparse
import sys
import os

from remote_capture import capture_remote_packets, capture_remote_packets_streaming, RemoteCaptureError
from local_capture import load_pcap_file, LocalCaptureError
from flow_analyzer import analyze_flows
from dns_extractor import extract_dns_queries
from report_generator import generate_report, save_report_to_file
from ip_filter import IPFilter


def main():
    """Main entry point for the packet analyzer."""
    parser = argparse.ArgumentParser(
        description='Packet Capture and Analysis Toolkit',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze a local PCAP file
  python main.py --pcap capture.pcap
  
  # Analyze with bogons included (no filtering)
  python main.py --pcap capture.pcap --include-bogons
  
  # Add custom exclusions
  python main.py --pcap capture.pcap --exclude-ips "1.2.3.0/24,10.50.0.0/16"
  
  # Capture remotely using streaming (default, like Wireshark)
  python main.py --remote 192.168.1.100 --user admin --password secret --interface eth0 --duration 60
  
  # Capture with packet count limit
  python main.py --remote 192.168.1.100 --user admin --password secret --interface br0 --packet-count 1000
  
  # Use custom tcpdump path (for devices with tcpdump at non-standard location)
  python main.py --remote 192.168.1.100 --user admin --password secret --interface br0 --duration 60 --tcpdump-path /usr/sbin/tcpdump
  
  # Use verbose mode to see tcpdump debug output
  python main.py --remote 192.168.1.100 --user admin --password secret --interface br0 --duration 60 --verbose
  
  # Use legacy file-based capture (if streaming doesn't work)
  python main.py --remote 192.168.1.100 --user admin --password secret --interface eth0 --duration 60 --legacy-capture
  
  # Save report to file
  python main.py --pcap capture.pcap --output report.txt
        """
    )
    
    # Input mode arguments
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument('--pcap', type=str, 
                           help='Path to local PCAP file to analyze')
    input_group.add_argument('--remote', type=str, 
                           help='Remote host IP or hostname for packet capture')
    
    # Remote capture arguments
    parser.add_argument('--user', type=str, 
                       help='SSH username (required with --remote)')
    parser.add_argument('--password', type=str, 
                       help='SSH password (required with --remote)')
    parser.add_argument('--interface', type=str, 
                       help='Network interface to capture from (required with --remote)')
    parser.add_argument('--duration', type=int, 
                       help='Capture duration in seconds (required with --remote unless --packet-count is used)')
    parser.add_argument('--legacy-capture', action='store_true', default=False,
                       help='Use legacy file-based capture (creates file on remote device then transfers it). By default, streaming capture is used (like Wireshark).')
    parser.add_argument('--capture-method', type=str, 
                       choices=['auto', 'timeout', 'tcpdump-G', 'background', 'packet-count'],
                       default='auto',
                       help='Capture method for legacy mode (default: auto). Options: auto, timeout, tcpdump-G, background, packet-count')
    parser.add_argument('--packet-count', type=int, 
                       help='Number of packets to capture (optional, overrides duration)')
    parser.add_argument('--keep-alive', type=int, 
                       default=30,
                       help='SSH keep-alive interval in seconds to prevent connection drops during long captures (default: 30)')
    parser.add_argument('--transfer-method', type=str, 
                       choices=['auto', 'sftp', 'cat', 'base64'],
                       default='auto',
                       help='File transfer method for legacy mode (default: auto). Options: auto, sftp, cat, base64')
    parser.add_argument('--tcpdump-path', type=str,
                       help='Custom path to tcpdump executable on remote device (optional, auto-detect by default). Example: /usr/sbin/tcpdump')
    parser.add_argument('--verbose', '-v', action='store_true', default=False,
                       help='Show tcpdump stderr output for debugging')
    
    # IP filtering arguments
    parser.add_argument('--include-bogons', action='store_true', default=False,
                       help='Include bogon and multicast addresses in analysis (by default they are excluded)')
    parser.add_argument('--exclude-ips', type=str,
                       help='Additional IP ranges to exclude from analysis (comma-separated CIDR format). Example: "1.2.3.0/24,5.6.7.8"')
    
    # Optional arguments
    parser.add_argument('--output', type=str, 
                       help='Save report to specified file')
    
    args = parser.parse_args()
    
    # Parse custom IP exclusions
    custom_exclusions = None
    if args.exclude_ips:
        custom_exclusions = [ip.strip() for ip in args.exclude_ips.split(',') if ip.strip()]
    
    # Create IP filter (None if --include-bogons is set and no custom exclusions)
    ip_filter = None
    if not args.include_bogons:
        # Default mode: exclude bogons and custom IPs
        ip_filter = IPFilter(custom_exclusions=custom_exclusions, include_default_bogons=True)
        print(f"\nIP filtering enabled: Excluding bogon and multicast addresses")
        if custom_exclusions:
            print(f"Additional exclusions: {', '.join(custom_exclusions)}")
    elif custom_exclusions:
        # Include bogons but exclude custom IPs only
        ip_filter = IPFilter(custom_exclusions=custom_exclusions, include_default_bogons=False)
        print(f"\nCustom IP exclusions only: {', '.join(custom_exclusions)}")
        print(f"Bogon/multicast addresses will be included in analysis")
    
    # Validate remote mode arguments
    if args.remote:
        if not all([args.user, args.password, args.interface]):
            parser.error('--remote requires --user, --password, and --interface')
        if not args.duration and not args.packet_count:
            parser.error('--remote requires either --duration or --packet-count')
    
    try:
        pcap_file = None
        temp_file = False
        
        # Step 1: Get PCAP file (either local or from remote capture)
        if args.remote:
            print(f"\n{'='*60}")
            if not args.legacy_capture:
                print("REMOTE PACKET CAPTURE (Streaming Mode)")
            else:
                print("REMOTE PACKET CAPTURE (Legacy Mode)")
            print(f"{'='*60}\n")
            
            if not args.legacy_capture:
                # Use streaming capture (default)
                pcap_file = capture_remote_packets_streaming(
                    host=args.remote,
                    username=args.user,
                    password=args.password,
                    interface=args.interface,
                    duration=args.duration or 0,
                    packet_count=args.packet_count,
                    keep_alive=args.keep_alive,
                    tcpdump_path=args.tcpdump_path,
                    verbose=args.verbose
                )
            else:
                # Use legacy file-based capture
                pcap_file = capture_remote_packets(
                    host=args.remote,
                    username=args.user,
                    password=args.password,
                    interface=args.interface,
                    duration=args.duration if args.duration else 0,
                    capture_method=args.capture_method,
                    packet_count=args.packet_count if args.packet_count else 1000,
                    keep_alive=args.keep_alive,
                    transfer_method=args.transfer_method
                )
            temp_file = True
        else:
            pcap_file = args.pcap
        
        # Step 2: Load PCAP file
        print(f"\n{'='*60}")
        print("LOADING PCAP FILE")
        print(f"{'='*60}\n")
        
        capture = load_pcap_file(pcap_file)
        
        # Step 3: Analyze flows
        print(f"\n{'='*60}")
        print("FLOW ANALYSIS")
        print(f"{'='*60}\n")
        
        flows_without_response, excluded_count = analyze_flows(capture, ip_filter)
        
        # Need to reload capture for DNS extraction (pyshark limitation)
        capture.close()
        capture = load_pcap_file(pcap_file)
        
        # Step 4: Extract DNS queries
        print(f"\n{'='*60}")
        print("DNS EXTRACTION")
        print(f"{'='*60}\n")
        
        dns_records = extract_dns_queries(capture, ip_filter)
        
        # Close capture
        capture.close()
        
        # Step 5: Generate report
        if args.output:
            save_report_to_file(dns_records, flows_without_response, args.output, excluded_count)
            # Also display to terminal
            generate_report(dns_records, flows_without_response, excluded_count)
        else:
            generate_report(dns_records, flows_without_response, excluded_count)
        
        # Clean up temporary file if created during remote capture
        if temp_file and pcap_file:
            try:
                os.remove(pcap_file)
                print(f"Cleaned up temporary file: {pcap_file}")
            except Exception as e:
                print(f"Warning: Could not remove temporary file {pcap_file}: {e}")
        
        return 0
        
    except RemoteCaptureError as e:
        print(f"\nError during remote capture: {e}", file=sys.stderr)
        return 1
    except LocalCaptureError as e:
        print(f"\nError loading PCAP file: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user.", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"\nUnexpected error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
