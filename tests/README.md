# Tests for Packet Analyzer Toolkit

This directory contains tests for the IP filtering functionality.

## Test Files

### `test_ip_filter.py`
Tests the core IP filtering module (`ip_filter.py`).

**Tests:**
- IPv4 bogon detection (RFC 1918 private addresses, loopback, etc.)
- IPv6 bogon detection (link-local, ULA, multicast, etc.)
- Multicast address detection (including 239.x.x.x)
- Custom IP exclusions
- Custom-only mode (exclude custom IPs without default bogons)
- IP list filtering
- Invalid IP address handling
- Edge cases (broadcast, documentation addresses, etc.)

**Run:** `python test_ip_filter.py`

### `test_integration.py`
Integration tests for IP filtering with flow analyzer and DNS extractor.

**Tests:**
- Flow analyzer integration with IP filtering
- DNS extractor integration with IP filtering
- Custom exclusions integration
- Include-bogons mode behavior

**Run:** `python test_integration.py`

### `test_cli_scenarios.py`
Tests CLI argument parsing and IP filter creation logic.

**Tests:**
- Default mode (exclude bogons)
- Include-bogons mode
- Custom exclusions mode
- Include-bogons with custom exclusions

**Run:** `python test_cli_scenarios.py`

## Running All Tests

```bash
# From repository root
cd /home/runner/work/Toolkit-CGR/Toolkit-CGR

# Run all tests
python tests/test_ip_filter.py
python tests/test_integration.py
python tests/test_cli_scenarios.py

# Or run them all at once
python tests/test_ip_filter.py && python tests/test_integration.py && python tests/test_cli_scenarios.py
```

## Test Coverage

The tests cover:
- ✅ IP filtering logic (bogons, multicast, custom exclusions)
- ✅ Integration with flow analyzer
- ✅ Integration with DNS extractor
- ✅ CLI argument parsing
- ✅ All IP filtering modes (default, include-bogons, custom exclusions)
- ✅ Edge cases and error handling
