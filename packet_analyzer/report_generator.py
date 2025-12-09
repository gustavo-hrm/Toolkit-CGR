"""Report generation module for terminal output."""

from typing import List, Dict


def generate_report(dns_records: List[Dict[str, str]], 
                   flows_without_response: List[Dict[str, str]],
                   excluded_count: int = 0) -> None:
    """
    Generate a formatted terminal report of the packet analysis.
    
    Args:
        dns_records: List of DNS query records
        flows_without_response: List of flows without responses
        excluded_count: Number of flows excluded due to bogon/multicast filtering
    """
    print("\n" + "="*80)
    print(" PACKET ANALYSIS REPORT".center(80))
    print("="*80 + "\n")
    
    # Exclusion summary
    if excluded_count > 0:
        print("─" * 80)
        print(" EXCLUSION SUMMARY".center(80))
        print("─" * 80)
        print(f"\nFlows excluded (bogon/multicast addresses): {excluded_count}\n")
    
    # DNS Section
    print("─" * 80)
    print(" DNS QUERIES".center(80))
    print("─" * 80)
    
    if dns_records:
        print(f"\nTotal DNS queries found: {len(dns_records)}\n")
        
        # Calculate column widths
        max_domain_len = max(len(record['domain']) for record in dns_records) if dns_records else 20
        max_domain_len = min(max_domain_len, 50)  # Cap at 50 chars
        
        # Header
        print(f"{'Domain':<{max_domain_len}}  {'Resolved IPs':<40}  {'Status':<15}")
        print(f"{'-'*max_domain_len}  {'-'*40}  {'-'*15}")
        
        # Records
        for record in dns_records:
            domain = record['domain']
            if len(domain) > max_domain_len:
                domain = domain[:max_domain_len-3] + "..."
            
            ips = ', '.join(record['resolved_ips']) if record['resolved_ips'] else 'N/A'
            if len(ips) > 40:
                ips = ips[:37] + "..."
            
            status = record['status']
            
            print(f"{domain:<{max_domain_len}}  {ips:<40}  {status:<15}")
    else:
        print("\nNo DNS queries found in the capture.\n")
    
    # Flows without response section
    print("\n" + "─" * 80)
    print(" FLOWS WITHOUT RESPONSE (Potentially Blocked)".center(80))
    print("─" * 80)
    
    if flows_without_response:
        print(f"\nTotal flows without response: {len(flows_without_response)}\n")
        
        # Header
        print(f"{'Source IP':<18}  {'Src Port':<10}  {'Destination IP':<18}  {'Dst Port':<10}  {'Protocol':<10}")
        print(f"{'-'*18}  {'-'*10}  {'-'*18}  {'-'*10}  {'-'*10}")
        
        # Records
        for flow in flows_without_response:
            src_ip = flow['src_ip']
            dst_ip = flow['dst_ip']
            src_port = flow['src_port']
            dst_port = flow['dst_port']
            protocol = flow['protocol']
            
            print(f"{src_ip:<18}  {src_port:<10}  {dst_ip:<18}  {dst_port:<10}  {protocol:<10}")
    else:
        print("\nNo flows without response found. All requests received responses.\n")
    
    print("\n" + "="*80)
    print(" END OF REPORT".center(80))
    print("="*80 + "\n")


def save_report_to_file(dns_records: List[Dict[str, str]], 
                        flows_without_response: List[Dict[str, str]],
                        output_file: str,
                        excluded_count: int = 0) -> None:
    """
    Save the report to a text file.
    
    Args:
        dns_records: List of DNS query records
        flows_without_response: List of flows without responses
        output_file: Path to output file
        excluded_count: Number of flows excluded due to bogon/multicast filtering
    """
    import sys
    from io import StringIO
    
    # Redirect stdout to capture the report
    old_stdout = sys.stdout
    sys.stdout = StringIO()
    
    # Generate report
    generate_report(dns_records, flows_without_response, excluded_count)
    
    # Get the captured output
    report_content = sys.stdout.getvalue()
    
    # Restore stdout
    sys.stdout = old_stdout
    
    # Write to file
    with open(output_file, 'w') as f:
        f.write(report_content)
    
    print(f"Report saved to: {output_file}")
