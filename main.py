"""
Packet Analyzer Toolkit - Main Entry Point

This file is a wrapper that directs users to the actual implementation
in the packet_analyzer directory.
"""

import sys
import os

# Add packet_analyzer to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'packet_analyzer'))

# Import and run the main function from packet_analyzer.main
from packet_analyzer.main import main

if __name__ == '__main__':
    sys.exit(main())
