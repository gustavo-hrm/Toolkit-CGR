"""Test CLI argument parsing for IP filtering."""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'packet_analyzer'))

from ip_filter import IPFilter


def create_ip_filter(include_bogons, custom_exclusions):
    """
    Helper function to create IP filter based on CLI arguments.
    
    This mirrors the logic in main.py for creating the IP filter.
    """
    if not include_bogons:
        # Default mode: exclude bogons and custom IPs
        return IPFilter(custom_exclusions=custom_exclusions, include_default_bogons=True)
    elif custom_exclusions:
        # Include bogons but exclude custom IPs only
        return IPFilter(custom_exclusions=custom_exclusions, include_default_bogons=False)
    else:
        # Include everything
        return None


def test_cli_scenario_1():
    """Test: Default mode (exclude bogons)."""
    print("Scenario 1: Default mode (exclude bogons)")
    
    # Simulate: python main.py --pcap capture.pcap
    ip_filter = create_ip_filter(include_bogons=False, custom_exclusions=None)
    
    assert ip_filter is not None, "Should have a filter in default mode"
    assert ip_filter.should_exclude("192.168.1.1") == True
    assert ip_filter.should_exclude("8.8.8.8") == False
    
    print("✓ Default mode works correctly")


def test_cli_scenario_2():
    """Test: Include bogons mode."""
    print("\nScenario 2: Include bogons mode")
    
    # Simulate: python main.py --pcap capture.pcap --include-bogons
    ip_filter = create_ip_filter(include_bogons=True, custom_exclusions=None)
    
    assert ip_filter is None, "Should have no filter in include-bogons mode"
    
    print("✓ Include-bogons mode works correctly")


def test_cli_scenario_3():
    """Test: Custom exclusions only."""
    print("\nScenario 3: Custom exclusions only")
    
    # Simulate: python main.py --pcap capture.pcap --exclude-ips "1.2.3.0/24,5.6.7.8"
    ip_filter = create_ip_filter(include_bogons=False, custom_exclusions=["1.2.3.0/24", "5.6.7.8"])
    
    assert ip_filter is not None
    assert ip_filter.should_exclude("1.2.3.100") == True, "Should exclude custom range"
    assert ip_filter.should_exclude("192.168.1.1") == True, "Should still exclude bogons"
    assert ip_filter.should_exclude("8.8.8.8") == False, "Should not exclude public IPs"
    
    print("✓ Custom exclusions mode works correctly")


def test_cli_scenario_4():
    """Test: Include bogons but with custom exclusions."""
    print("\nScenario 4: Include bogons + custom exclusions")
    
    # Simulate: python main.py --pcap capture.pcap --include-bogons --exclude-ips "1.2.3.0/24"
    ip_filter = create_ip_filter(include_bogons=True, custom_exclusions=["1.2.3.0/24"])
    
    assert ip_filter is not None, "Should have a filter with custom exclusions"
    assert ip_filter.should_exclude("1.2.3.100") == True, "Should exclude custom range"
    # Bogons should NOT be excluded (since include_default_bogons=False)
    assert ip_filter.should_exclude("192.168.1.1") == False, "Should NOT exclude bogons"
    assert ip_filter.should_exclude("10.0.0.1") == False, "Should NOT exclude bogons"
    
    print("✓ Include-bogons + custom exclusions works correctly")


if __name__ == "__main__":
    test_cli_scenario_1()
    test_cli_scenario_2()
    test_cli_scenario_3()
    test_cli_scenario_4()
    
    print("\n" + "="*50)
    print("All CLI scenario tests passed!")
    print("="*50)
