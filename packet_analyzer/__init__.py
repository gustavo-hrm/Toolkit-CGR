"""
Packet Analyzer Toolkit

A modular toolkit for capturing and analyzing network packets.
"""

__version__ = '1.0.0'
__author__ = 'Packet Analyzer Team'

from .remote_capture import capture_remote_packets, RemoteCaptureError
from .local_capture import load_pcap_file, LocalCaptureError
from .flow_analyzer import analyze_flows
from .dns_extractor import extract_dns_queries
from .report_generator import generate_report, save_report_to_file

__all__ = [
    'capture_remote_packets',
    'RemoteCaptureError',
    'load_pcap_file',
    'LocalCaptureError',
    'analyze_flows',
    'extract_dns_queries',
    'generate_report',
    'save_report_to_file',
]
