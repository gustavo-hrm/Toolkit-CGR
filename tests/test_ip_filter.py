"""Tests for IP filtering module."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'packet_analyzer'))

from ip_filter import IPFilter, BOGON_IPV4_RANGES, BOGON_IPV6_RANGES


def test_ipv4_bogon_detection():
    """Test detection of IPv4 bogon addresses."""
    ip_filter = IPFilter()
    
    # Test private addresses (RFC 1918)
    assert ip_filter.should_exclude("10.0.0.1") == True
    assert ip_filter.should_exclude("192.168.1.1") == True
    assert ip_filter.should_exclude("172.16.0.1") == True
    
    # Test loopback
    assert ip_filter.should_exclude("127.0.0.1") == True
    
    # Test multicast (including 239.x.x.x)
    assert ip_filter.should_exclude("224.0.0.1") == True
    assert ip_filter.should_exclude("239.255.255.250") == True
    
    # Test public IPs (should not be excluded)
    assert ip_filter.should_exclude("8.8.8.8") == False
    assert ip_filter.should_exclude("1.1.1.1") == False
    assert ip_filter.should_exclude("93.184.216.34") == False
    
    print("✓ IPv4 bogon detection tests passed")


def test_ipv6_bogon_detection():
    """Test detection of IPv6 bogon addresses."""
    ip_filter = IPFilter()
    
    # Test loopback
    assert ip_filter.should_exclude("::1") == True
    
    # Test link-local
    assert ip_filter.should_exclude("fe80::1") == True
    
    # Test unique local addresses (ULA)
    assert ip_filter.should_exclude("fc00::1") == True
    assert ip_filter.should_exclude("fd00::1") == True
    
    # Test multicast
    assert ip_filter.should_exclude("ff00::1") == True
    assert ip_filter.should_exclude("ff02::1") == True
    
    # Test documentation
    assert ip_filter.should_exclude("2001:db8::1") == True
    
    # Test public IPv6 (should not be excluded)
    assert ip_filter.should_exclude("2001:4860:4860::8888") == False
    assert ip_filter.should_exclude("2606:4700:4700::1111") == False
    
    print("✓ IPv6 bogon detection tests passed")


def test_multicast_detection():
    """Test specific multicast address detection."""
    ip_filter = IPFilter()
    
    # Test various multicast addresses
    assert ip_filter.should_exclude("224.0.0.1") == True  # All hosts
    assert ip_filter.should_exclude("224.0.0.2") == True  # All routers
    assert ip_filter.should_exclude("239.0.0.1") == True  # Organization-local
    assert ip_filter.should_exclude("239.255.255.250") == True  # SSDP
    
    print("✓ Multicast detection tests passed")


def test_custom_exclusions():
    """Test custom IP exclusions."""
    # Test with custom IPv4 exclusions
    ip_filter = IPFilter(custom_exclusions=["1.2.3.0/24", "5.6.7.8/32"], include_default_bogons=True)
    
    assert ip_filter.should_exclude("1.2.3.1") == True
    assert ip_filter.should_exclude("1.2.3.255") == True
    assert ip_filter.should_exclude("5.6.7.8") == True
    assert ip_filter.should_exclude("1.2.4.1") == False
    
    # Test with custom IPv6 exclusions
    ip_filter_v6 = IPFilter(custom_exclusions=["2001:db9::/32"], include_default_bogons=True)
    assert ip_filter_v6.should_exclude("2001:db9::1") == True
    assert ip_filter_v6.should_exclude("2001:dba::1") == False
    
    print("✓ Custom exclusions tests passed")


def test_custom_only_no_bogons():
    """Test custom exclusions without default bogons."""
    # Test with only custom exclusions, no default bogons
    ip_filter = IPFilter(custom_exclusions=["1.2.3.0/24"], include_default_bogons=False)
    
    # Custom IP should be excluded
    assert ip_filter.should_exclude("1.2.3.1") == True
    
    # Bogons should NOT be excluded (since include_default_bogons=False)
    assert ip_filter.should_exclude("192.168.1.1") == False
    assert ip_filter.should_exclude("10.0.0.1") == False
    assert ip_filter.should_exclude("239.255.255.250") == False
    
    # Public IPs should not be excluded
    assert ip_filter.should_exclude("8.8.8.8") == False
    
    print("✓ Custom-only (no bogons) tests passed")


def test_filter_ips_list():
    """Test filtering a list of IPs."""
    ip_filter = IPFilter()
    
    ips = [
        "8.8.8.8",         # Public - should keep
        "192.168.1.1",     # Private - should exclude
        "1.1.1.1",         # Public - should keep
        "10.0.0.1",        # Private - should exclude
        "239.255.255.250", # Multicast - should exclude
    ]
    
    filtered = ip_filter.filter_ips(ips)
    assert len(filtered) == 2
    assert "8.8.8.8" in filtered
    assert "1.1.1.1" in filtered
    assert "192.168.1.1" not in filtered
    assert "10.0.0.1" not in filtered
    assert "239.255.255.250" not in filtered
    
    print("✓ IP list filtering tests passed")


def test_invalid_ip():
    """Test handling of invalid IP addresses."""
    ip_filter = IPFilter()
    
    # Invalid IPs should be excluded
    assert ip_filter.should_exclude("not.an.ip") == True
    assert ip_filter.should_exclude("999.999.999.999") == True
    assert ip_filter.should_exclude("") == True
    
    print("✓ Invalid IP handling tests passed")


def test_edge_cases():
    """Test edge cases."""
    ip_filter = IPFilter()
    
    # Test broadcast address
    assert ip_filter.should_exclude("255.255.255.255") == True
    
    # Test this network
    assert ip_filter.should_exclude("0.0.0.0") == True
    
    # Test link-local
    assert ip_filter.should_exclude("169.254.1.1") == True
    
    # Test documentation addresses
    assert ip_filter.should_exclude("192.0.2.1") == True
    assert ip_filter.should_exclude("198.51.100.1") == True
    assert ip_filter.should_exclude("203.0.113.1") == True
    
    print("✓ Edge case tests passed")


if __name__ == "__main__":
    test_ipv4_bogon_detection()
    test_ipv6_bogon_detection()
    test_multicast_detection()
    test_custom_exclusions()
    test_custom_only_no_bogons()
    test_filter_ips_list()
    test_invalid_ip()
    test_edge_cases()
    
    print("\n" + "="*50)
    print("All IP filter tests passed successfully!")
    print("="*50)
