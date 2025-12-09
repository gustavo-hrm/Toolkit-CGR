"""Flow analysis module to detect blocked IPs/ports."""

import pyshark
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict
from ip_filter import IPFilter


class Flow:
    """Represents a network flow."""
    
    def __init__(self, src_ip: str, dst_ip: str, src_port: str, dst_port: str, protocol: str):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.has_response = False
    
    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))
    
    def __eq__(self, other):
        if not isinstance(other, Flow):
            return False
        return (self.src_ip == other.src_ip and 
                self.dst_ip == other.dst_ip and 
                self.src_port == other.src_port and
                self.dst_port == other.dst_port and 
                self.protocol == other.protocol)
    
    def __repr__(self):
        return f"Flow({self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} [{self.protocol}])"


def analyze_flows(capture: pyshark.FileCapture, ip_filter: Optional[IPFilter] = None) -> Tuple[List[Dict[str, str]], int]:
    """
    Analyze packet flows to identify requests without responses.
    
    This function tracks TCP/UDP/ICMP flows and identifies those where
    requests have no corresponding response, which may indicate blocked
    IPs or ports.
    
    Args:
        capture: PyShark capture object
        ip_filter: Optional IPFilter to exclude bogon/multicast addresses
        
    Returns:
        Tuple of (list of dictionaries containing flows without responses, count of excluded flows)
    """
    flows = {}  # Key: (src_ip, dst_ip, dst_port, protocol), Value: Flow object
    reverse_flows = set()  # Track reverse direction flows (responses)
    excluded_count = 0
    
    print("Analyzing packet flows...")
    
    packet_count = 0
    try:
        for packet in capture:
            packet_count += 1
            
            try:
                # Extract basic packet information
                src_ip = None
                dst_ip = None
                protocol = None
                dst_port = None
                
                # Get IP addresses
                if hasattr(packet, 'ip'):
                    src_ip = packet.ip.src
                    dst_ip = packet.ip.dst
                elif hasattr(packet, 'ipv6'):
                    src_ip = packet.ipv6.src
                    dst_ip = packet.ipv6.dst
                else:
                    continue  # Skip non-IP packets
                
                # Check if IPs should be excluded (bogon/multicast filtering)
                if ip_filter:
                    if ip_filter.should_exclude(src_ip) or ip_filter.should_exclude(dst_ip):
                        excluded_count += 1
                        continue  # Skip flows with excluded IPs
                
                # Get protocol and port information
                src_port = None
                if hasattr(packet, 'tcp'):
                    protocol = 'TCP'
                    src_port = packet.tcp.srcport
                    dst_port = packet.tcp.dstport
                elif hasattr(packet, 'udp'):
                    protocol = 'UDP'
                    src_port = packet.udp.srcport
                    dst_port = packet.udp.dstport
                elif hasattr(packet, 'icmp'):
                    protocol = 'ICMP'
                    src_port = 'N/A'
                    dst_port = 'N/A'
                elif hasattr(packet, 'icmpv6'):
                    protocol = 'ICMPv6'
                    src_port = 'N/A'
                    dst_port = 'N/A'
                else:
                    continue  # Skip non-TCP/UDP/ICMP packets
                
                # Create flow key with both source and destination ports
                flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
                # For reverse direction, swap IPs and ports
                reverse_key = (dst_ip, src_ip, dst_port, src_port, protocol)
                
                # Check if this is a response to an existing flow
                if flow_key in flows:
                    # This is a retransmission or continuation of the flow
                    pass
                elif reverse_key in flows:
                    # This is a response - mark the original flow as having response
                    flows[reverse_key].has_response = True
                    reverse_flows.add(reverse_key)
                else:
                    # This is a new flow
                    flow = Flow(src_ip, dst_ip, src_port, dst_port, protocol)
                    flows[flow_key] = flow
                    
            except AttributeError:
                # Skip packets that don't have expected attributes
                continue
    except Exception as e:
        print(f"Warning: Error during flow analysis: {e}")
    
    print(f"Analyzed {packet_count} packets")
    if ip_filter:
        print(f"Excluded {excluded_count} flows with bogon/multicast addresses")
    
    # Find flows without responses
    flows_without_response = []
    for flow_key, flow in flows.items():
        if not flow.has_response and flow_key not in reverse_flows:
            flows_without_response.append({
                'src_ip': flow.src_ip,
                'dst_ip': flow.dst_ip,
                'src_port': flow.src_port,
                'dst_port': flow.dst_port,
                'protocol': flow.protocol
            })
    
    print(f"Found {len(flows_without_response)} flows without responses")
    
    return flows_without_response, excluded_count
