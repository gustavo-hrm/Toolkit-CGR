"""Report generation module for terminal output."""

from typing import List, Dict


def generate_report(flows_without_response: List[Dict[str, str]],
                   excluded_count: int = 0) -> None:
    """
    Generate a formatted terminal report of the packet analysis.
    
    Args:
        flows_without_response: List of flows without responses
        excluded_count: Number of flows excluded due to bogon/multicast filtering
    """
    print("\n" + "="*60)
    print("PACKET ANALYSIS REPORT".center(60))
    print("="*60 + "\n")
    
    # Exclusion summary
    if excluded_count > 0:
        print("─" * 60)
        print("EXCLUSION SUMMARY".center(60))
        print("─" * 60)
        print(f"\nFlows excluded (bogon/multicast addresses): {excluded_count}\n")
    
    # Flows without response section
    print("─" * 60)
    print("FLOWS WITHOUT RESPONSE (Possible Blocked IPs/Ports)".center(60))
    print("─" * 60)
    
    if flows_without_response:
        print(f"\nTotal: {len(flows_without_response)} flows without response\n")
        
        # Header
        print(f"{'Source IP':<16}  {'Dest IP':<16}  {'Port':<6}  {'Protocol':<10}")
        print(f"{'-'*16}  {'-'*16}  {'-'*6}  {'-'*10}")
        
        # Records
        for flow in flows_without_response:
            src_ip = flow['src_ip']
            dst_ip = flow['dst_ip']
            dst_port = flow['dst_port']
            protocol = flow['protocol']
            
            print(f"{src_ip:<16}  {dst_ip:<16}  {dst_port:<6}  {protocol:<10}")
    else:
        print("\nNo flows without response found.\n")
    
    print("\n" + "="*60)
    print("="*60 + "\n")


def save_report_to_file(flows_without_response: List[Dict[str, str]],
                        output_file: str,
                        excluded_count: int = 0) -> None:
    """
    Save the report to a text file.
    
    Args:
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
    generate_report(flows_without_response, excluded_count)
    
    # Get the captured output
    report_content = sys.stdout.getvalue()
    
    # Restore stdout
    sys.stdout = old_stdout
    
    # Write to file
    with open(output_file, 'w') as f:
        f.write(report_content)
    
    print(f"Report saved to: {output_file}")
