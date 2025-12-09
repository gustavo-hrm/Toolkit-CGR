"""Local PCAP file processing module."""

import pyshark
import os
from typing import Iterator


class LocalCaptureError(Exception):
    """Custom exception for local capture errors."""
    pass


def load_pcap_file(pcap_path: str) -> pyshark.FileCapture:
    """
    Load and parse a local PCAP file using PyShark.
    
    Args:
        pcap_path: Path to the .pcap file
        
    Returns:
        pyshark.FileCapture: PyShark capture object
        
    Raises:
        LocalCaptureError: If file cannot be loaded
    """
    if not os.path.exists(pcap_path):
        raise LocalCaptureError(f"PCAP file not found: {pcap_path}")
    
    if not os.path.isfile(pcap_path):
        raise LocalCaptureError(f"Path is not a file: {pcap_path}")
    
    if os.path.getsize(pcap_path) == 0:
        raise LocalCaptureError(f"PCAP file is empty: {pcap_path}")
    
    try:
        print(f"Loading PCAP file: {pcap_path}")
        capture = pyshark.FileCapture(pcap_path)
        return capture
    except Exception as e:
        raise LocalCaptureError(f"Failed to load PCAP file: {str(e)}")


def get_packets(capture: pyshark.FileCapture) -> Iterator:
    """
    Get an iterator over packets in the capture.
    
    Args:
        capture: PyShark capture object
        
    Returns:
        Iterator over packets
    """
    return iter(capture)
