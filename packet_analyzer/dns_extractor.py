"""DNS query extraction module."""

import pyshark
from typing import List, Dict, Optional
from ip_filter import IPFilter


def extract_dns_queries(capture: pyshark.FileCapture, ip_filter: Optional[IPFilter] = None) -> List[Dict[str, str]]:
    """
    Extract DNS queries and their responses from packet capture.
    
    Args:
        capture: PyShark capture object
        ip_filter: Optional IPFilter to mark bogon addresses in DNS responses
        
    Returns:
        List of dictionaries containing DNS query information:
        - domain: Queried domain name
        - resolved_ips: List of resolved IP addresses
        - status: Response status (e.g., 'Success', 'No Such Name', 'Bogon', etc.)
    """
    dns_records = []
    dns_queries = {}  # Track queries by transaction ID
    
    print("Extracting DNS queries...")
    
    packet_count = 0
    try:
        for packet in capture:
            packet_count += 1
            
            try:
                # Check if packet has DNS layer
                if not hasattr(packet, 'dns'):
                    continue
                
                dns = packet.dns
                
                # Get query ID for matching queries with responses
                query_id = dns.id if hasattr(dns, 'id') else None
                
                # Check if this is a query or response
                is_response = False
                if hasattr(dns, 'flags_response'):
                    is_response = dns.flags_response == '1'
                elif hasattr(dns, 'qr'):
                    is_response = dns.qr == '1'
                
                # Extract query name
                query_name = None
                if hasattr(dns, 'qry_name'):
                    query_name = dns.qry_name
                
                if not query_name:
                    continue
                
                if not is_response:
                    # This is a query - store it
                    if query_id:
                        dns_queries[query_id] = {
                            'domain': query_name,
                            'resolved_ips': [],
                            'status': 'Pending'
                        }
                else:
                    # This is a response
                    resolved_ips = []
                    status = 'Success'
                    
                    # Get response code
                    if hasattr(dns, 'flags_rcode'):
                        rcode = int(dns.flags_rcode)
                        if rcode == 0:
                            status = 'Success'
                        elif rcode == 3:
                            status = 'No Such Name'
                        else:
                            status = f'Error (code {rcode})'
                    
                    # Extract A records (IPv4 addresses)
                    if hasattr(dns, 'a'):
                        a_records = dns.a
                        if isinstance(a_records, str):
                            resolved_ips.append(a_records)
                        else:
                            # Multiple A records
                            try:
                                for field in dns._all_fields:
                                    if field.name == 'dns.a':
                                        resolved_ips.append(field.show)
                            except Exception:
                                pass
                    
                    # Extract AAAA records (IPv6 addresses)
                    if hasattr(dns, 'aaaa'):
                        aaaa_records = dns.aaaa
                        if isinstance(aaaa_records, str):
                            resolved_ips.append(aaaa_records)
                        else:
                            # Multiple AAAA records
                            try:
                                for field in dns._all_fields:
                                    if field.name == 'dns.aaaa':
                                        resolved_ips.append(field.show)
                            except Exception:
                                pass
                    
                    # Create or update DNS record
                    dns_record = {
                        'domain': query_name,
                        'resolved_ips': list(set(resolved_ips)),  # Remove duplicates
                        'status': status
                    }
                    
                    # Check if any resolved IPs are bogons
                    if ip_filter and resolved_ips:
                        bogon_ips = [ip for ip in resolved_ips if ip_filter.should_exclude(ip)]
                        if bogon_ips:
                            dns_record['status'] = 'Bogon'
                    
                    # If we have the matching query, update it
                    if query_id and query_id in dns_queries:
                        dns_queries[query_id]['resolved_ips'] = dns_record['resolved_ips']
                        dns_queries[query_id]['status'] = status
                    else:
                        # Add as new record
                        dns_records.append(dns_record)
                        
            except AttributeError:
                # Skip packets without expected DNS attributes
                continue
            except Exception as e:
                # Log but continue processing
                continue
    except Exception as e:
        print(f"Warning: Error during DNS extraction: {e}")
    
    # Add all tracked queries to results
    dns_records.extend(dns_queries.values())
    
    # Remove duplicates based on domain name
    unique_records = {}
    for record in dns_records:
        domain = record['domain']
        if domain not in unique_records:
            unique_records[domain] = record
        else:
            # Merge IP addresses
            existing_ips = set(unique_records[domain]['resolved_ips'])
            new_ips = set(record['resolved_ips'])
            unique_records[domain]['resolved_ips'] = list(existing_ips | new_ips)
            # Update status if current is more informative
            if record['status'] != 'Pending':
                unique_records[domain]['status'] = record['status']
    
    result = list(unique_records.values())
    print(f"Found {len(result)} unique DNS queries")
    
    return result
