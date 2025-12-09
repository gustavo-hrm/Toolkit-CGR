"""
Packet Analyzer - Entry Point
A toolkit for capturing and analyzing network packets locally and remotely.
"""

import argparse
import sys
import os

from remote_capture import capture_remote_packets, RemoteCaptureError
from local_capture import load_pcap_file, LocalCaptureError
from flow_analyzer import analyze_flows
from dns_extractor import extract_dns_queries
from report_generator import generate_report, save_report_to_file


def main():
    """Main entry point for the packet analyzer."""
    parser = argparse.ArgumentParser(
        description='Packet Capture and Analysis Toolkit',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze a local PCAP file
  python main.py --pcap capture.pcap
  
  # Capture remotely from a device
  python main.py --remote 192.168.1.100 --user admin --password secret --interface eth0 --duration 60
  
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
                       help='Capture duration in seconds (required with --remote)')
    parser.add_argument('--capture-method', type=str, 
                       choices=['auto', 'timeout', 'tcpdump-G', 'background', 'packet-count'],
                       default='auto',
                       help='Capture method to use (default: auto). Options: auto, timeout, tcpdump-G, background, packet-count')
    parser.add_argument('--packet-count', type=int, 
                       default=1000,
                       help='Number of packets to capture when using packet-count method (default: 1000)')
    parser.add_argument('--keep-alive', type=int, 
                       default=30,
                       help='SSH keep-alive interval in seconds to prevent connection drops during long captures (default: 30)')
    parser.add_argument('--transfer-method', type=str, 
                       choices=['auto', 'sftp', 'cat', 'base64'],
                       default='auto',
                       help='File transfer method to use (default: auto). Options: auto, sftp, cat, base64')
    
    # Optional arguments
    parser.add_argument('--output', type=str, 
                       help='Save report to specified file')
    
    args = parser.parse_args()
    
    # Validate remote mode arguments
    if args.remote:
        if not all([args.user, args.password, args.interface, args.duration]):
            parser.error('--remote requires --user, --password, --interface, and --duration')
    
    try:
        pcap_file = None
        temp_file = False
        
        # Step 1: Get PCAP file (either local or from remote capture)
        if args.remote:
            print(f"\n{'='*60}")
            print("REMOTE PACKET CAPTURE")
            print(f"{'='*60}\n")
            
            pcap_file = capture_remote_packets(
                host=args.remote,
                username=args.user,
                password=args.password,
                interface=args.interface,
                duration=args.duration,
                capture_method=args.capture_method,
                packet_count=args.packet_count,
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
        
        flows_without_response = analyze_flows(capture)
        
        # Need to reload capture for DNS extraction (pyshark limitation)
        capture.close()
        capture = load_pcap_file(pcap_file)
        
        # Step 4: Extract DNS queries
        print(f"\n{'='*60}")
        print("DNS EXTRACTION")
        print(f"{'='*60}\n")
        
        dns_records = extract_dns_queries(capture)
        
        # Close capture
        capture.close()
        
        # Step 5: Generate report
        if args.output:
            save_report_to_file(dns_records, flows_without_response, args.output)
            # Also display to terminal
            generate_report(dns_records, flows_without_response)
        else:
            generate_report(dns_records, flows_without_response)
        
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
