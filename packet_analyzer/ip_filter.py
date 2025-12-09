"""IP filtering module for excluding bogon and multicast addresses."""

import ipaddress
from typing import List, Set

# Bogon IPv4 ranges
BOGON_IPV4_RANGES = [
    "0.0.0.0/8",          # "This" network
    "10.0.0.0/8",         # Private-Use (RFC 1918)
    "100.64.0.0/10",      # Shared Address Space (RFC 6598)
    "127.0.0.0/8",        # Loopback
    "169.254.0.0/16",     # Link Local
    "172.16.0.0/12",      # Private-Use (RFC 1918)
    "192.0.0.0/24",       # IETF Protocol Assignments
    "192.0.2.0/24",       # Documentation (TEST-NET-1)
    "192.168.0.0/16",     # Private-Use (RFC 1918)
    "198.18.0.0/15",      # Benchmarking
    "198.51.100.0/24",    # Documentation (TEST-NET-2)
    "203.0.113.0/24",     # Documentation (TEST-NET-3)
    "224.0.0.0/4",        # Multicast (includes 239.x.x.x)
    "240.0.0.0/4",        # Reserved for Future Use
    "255.255.255.255/32", # Limited Broadcast
]

# Bogon IPv6 ranges
BOGON_IPV6_RANGES = [
    "::/128",             # Unspecified address
    "::1/128",            # Loopback
    "::ffff:0:0/96",      # IPv4-mapped addresses
    "::/96",              # IPv4-compatible addresses (deprecated)
    "100::/64",           # Discard prefix (RFC 6666)
    "2001::/23",          # IETF Protocol Assignments
    "2001:2::/48",        # Benchmarking
    "2001:db8::/32",      # Documentation
    "2001:10::/28",       # ORCHID (deprecated)
    "fc00::/7",           # Unique Local Addresses (ULA) - private
    "fe80::/10",          # Link-Local
    "fec0::/10",          # Site-Local (deprecated)
    "ff00::/8",           # Multicast
]


class IPFilter:
    """Filter for excluding bogon and multicast IP addresses."""
    
    def __init__(self, custom_exclusions: List[str] = None, include_default_bogons: bool = True):
        """
        Initialize IP filter with default bogon/multicast ranges.
        
        Args:
            custom_exclusions: Additional IP ranges to exclude (CIDR format)
            include_default_bogons: If True, include default bogon/multicast ranges (default: True)
        """
        self.ipv4_networks = []
        self.ipv6_networks = []
        
        # Add default bogon ranges if requested
        if include_default_bogons:
            self.ipv4_networks = [ipaddress.ip_network(net) for net in BOGON_IPV4_RANGES]
            self.ipv6_networks = [ipaddress.ip_network(net) for net in BOGON_IPV6_RANGES]
        
        # Add custom exclusions
        if custom_exclusions:
            for net in custom_exclusions:
                network = ipaddress.ip_network(net, strict=False)
                if isinstance(network, ipaddress.IPv4Network):
                    self.ipv4_networks.append(network)
                else:
                    self.ipv6_networks.append(network)
    
    def should_exclude(self, ip: str) -> bool:
        """
        Check if an IP address should be excluded from analysis.
        
        Args:
            ip: IP address string
            
        Returns:
            bool: True if IP should be excluded
        """
        try:
            addr = ipaddress.ip_address(ip)
            
            if isinstance(addr, ipaddress.IPv4Address):
                return any(addr in net for net in self.ipv4_networks)
            else:
                return any(addr in net for net in self.ipv6_networks)
        except ValueError:
            # Invalid IP address, exclude it
            return True
    
    def filter_ips(self, ips: List[str]) -> List[str]:
        """
        Filter a list of IPs, returning only those that should be analyzed.
        
        Args:
            ips: List of IP addresses
            
        Returns:
            List of IPs that should be analyzed (non-bogon, non-multicast)
        """
        return [ip for ip in ips if not self.should_exclude(ip)]
