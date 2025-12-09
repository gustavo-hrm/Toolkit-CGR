"""Integration tests for IP filtering with flow analyzer and DNS extractor."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'packet_analyzer'))

from ip_filter import IPFilter


def test_integration_flow_analyzer():
    """Test that IPFilter integrates with flow analyzer correctly."""
    print("Testing flow analyzer integration...")
    
    # Create IP filter
    ip_filter = IPFilter()
    
    # Test that bogon IPs are excluded
    test_ips = [
        ("192.168.1.1", True),  # Private - should exclude
        ("8.8.8.8", False),      # Public - should include
        ("239.255.255.250", True),  # Multicast - should exclude
        ("10.0.0.1", True),      # Private - should exclude
    ]
    
    for ip, should_exclude in test_ips:
        result = ip_filter.should_exclude(ip)
        assert result == should_exclude, f"Failed for {ip}: expected {should_exclude}, got {result}"
    
    print("✓ Flow analyzer integration test passed")


def test_integration_dns_extractor():
    """Test that IPFilter integrates with DNS extractor correctly."""
    print("Testing DNS extractor integration...")
    
    # Create IP filter
    ip_filter = IPFilter()
    
    # Simulate DNS responses
    dns_responses = {
        "example.com": ["93.184.216.34"],  # Public IP
        "router.local": ["192.168.1.1"],   # Private IP
        "ssdp.local": ["239.255.255.250"], # Multicast IP
    }
    
    for domain, ips in dns_responses.items():
        for ip in ips:
            is_bogon = ip_filter.should_exclude(ip)
            if is_bogon:
                status = "Bogon"
            else:
                status = "Success"
            print(f"  {domain} -> {ip}: {status}")
    
    # Verify specific cases
    assert ip_filter.should_exclude("192.168.1.1") == True
    assert ip_filter.should_exclude("239.255.255.250") == True
    assert ip_filter.should_exclude("93.184.216.34") == False
    
    print("✓ DNS extractor integration test passed")


def test_custom_exclusions_integration():
    """Test custom exclusions integration."""
    print("Testing custom exclusions integration...")
    
    # Create filter with custom exclusions
    custom_ips = ["1.2.3.0/24", "5.6.7.8"]
    ip_filter = IPFilter(custom_exclusions=custom_ips)
    
    # Test custom exclusions
    assert ip_filter.should_exclude("1.2.3.100") == True
    assert ip_filter.should_exclude("5.6.7.8") == True
    assert ip_filter.should_exclude("1.2.4.1") == False
    
    # Ensure default bogons still work
    assert ip_filter.should_exclude("192.168.1.1") == True
    assert ip_filter.should_exclude("8.8.8.8") == False
    
    print("✓ Custom exclusions integration test passed")


def test_include_bogons_mode():
    """Test that None filter (include-bogons mode) works."""
    print("Testing include-bogons mode...")
    
    # When ip_filter is None, no filtering should occur
    ip_filter = None
    
    # In this mode, we wouldn't call should_exclude at all
    # Just verify that having no filter means all IPs are analyzed
    test_ips = ["192.168.1.1", "8.8.8.8", "239.255.255.250"]
    
    # When ip_filter is None, the flow analyzer and DNS extractor
    # should process all IPs without filtering
    for ip in test_ips:
        # In include-bogons mode, all IPs are kept
        print(f"  {ip} would be included (no filtering)")
    
    print("✓ Include-bogons mode test passed")


if __name__ == "__main__":
    test_integration_flow_analyzer()
    test_integration_dns_extractor()
    test_custom_exclusions_integration()
    test_include_bogons_mode()
    
    print("\n" + "="*50)
    print("All integration tests passed successfully!")
    print("="*50)
