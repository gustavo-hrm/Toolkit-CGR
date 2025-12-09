"""Remote packet capture module using SSH."""

import paramiko
import os
import tempfile
from typing import Optional, Literal


class RemoteCaptureError(Exception):
    """Custom exception for remote capture errors."""
    pass


CaptureMethod = Literal["auto", "timeout", "tcpdump-G", "background", "packet-count"]

# Exit code constants for different capture methods
TIMEOUT_EXIT_CODE = 124  # Exit code when timeout command terminates the process
SIGTERM_EXIT_CODE = 143  # Exit code when process is terminated by SIGTERM
GENERIC_ERROR_CODE = 1   # Generic error exit code


def _check_command_exists(ssh: paramiko.SSHClient, command: str) -> bool:
    """
    Check if a command exists on the remote system.
    
    Args:
        ssh: Active SSH client connection
        command: Command name to check (e.g., 'timeout')
        
    Returns:
        bool: True if command exists, False otherwise
    """
    check_cmd = f"command -v {command} > /dev/null 2>&1 && echo 'exists' || echo 'not_found'"
    stdin, stdout, stderr = ssh.exec_command(check_cmd)
    output = stdout.read().decode('utf-8').strip()
    return output == 'exists'


def _check_tcpdump_G_support(ssh: paramiko.SSHClient) -> bool:
    """
    Check if tcpdump supports -G and -W flags.
    
    Args:
        ssh: Active SSH client connection
        
    Returns:
        bool: True if tcpdump supports -G and -W flags
    """
    # Try to check man page or help output for -G flag
    # Use -h which is more commonly supported than --help
    check_cmd = "tcpdump -h 2>&1 | grep -q -- '-G' && echo 'supported' || echo 'not_supported'"
    stdin, stdout, stderr = ssh.exec_command(check_cmd)
    output = stdout.read().decode('utf-8').strip()
    return output == 'supported'


def _detect_best_capture_method(ssh: paramiko.SSHClient) -> str:
    """
    Automatically detect the best available capture method on the remote system.
    
    Args:
        ssh: Active SSH client connection
        
    Returns:
        str: Best available capture method ('timeout', 'tcpdump-G', 'background', or 'packet-count')
    """
    # Check in priority order
    if _check_command_exists(ssh, 'timeout'):
        return 'timeout'
    elif _check_tcpdump_G_support(ssh):
        return 'tcpdump-G'
    else:
        # Background process is always available
        return 'background'


def capture_remote_packets(host: str, username: str, password: str, 
                          interface: str, duration: int, 
                          output_file: Optional[str] = None,
                          capture_method: CaptureMethod = "auto",
                          packet_count: int = 1000) -> str:
    """
    Capture packets from a remote device via SSH.
    
    Args:
        host: Remote device IP or hostname
        username: SSH username
        password: SSH password
        interface: Network interface to capture from (e.g., eth0)
        duration: Capture duration in seconds
        output_file: Local file path to save the captured pcap (optional)
        capture_method: Capture method to use. Options:
            - "auto": Automatically detect best available method (default)
            - "timeout": Use timeout command (requires timeout to be installed)
            - "tcpdump-G": Use tcpdump -G and -W flags (requires tcpdump with -G support)
            - "background": Use background process with sleep and kill
            - "packet-count": Use packet count limit (-c flag)
        packet_count: Number of packets to capture when using "packet-count" method (default: 1000)
        
    Returns:
        str: Path to the local pcap file
        
    Raises:
        RemoteCaptureError: If capture fails
    """
    ssh = None
    sftp = None
    
    try:
        # Create temporary file for remote capture
        remote_pcap = f"/tmp/capture_{os.getpid()}.pcap"
        
        # Determine local output file
        if output_file is None:
            temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.pcap')
            local_pcap = temp_file.name
            temp_file.close()
        else:
            local_pcap = output_file
        
        # Connect to remote host
        print(f"Connecting to {host}...")
        ssh = paramiko.SSHClient()
        # WARNING: AutoAddPolicy automatically accepts unknown host keys.
        # This is a security risk in production. For better security:
        # 1. Use LoadSystemHostKeys() to load known hosts
        # 2. Verify host keys manually before adding
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(host, username=username, password=password, timeout=10)
        
        # Detect or validate capture method
        if capture_method == "auto":
            selected_method = _detect_best_capture_method(ssh)
            print(f"Auto-detected capture method: {selected_method}")
        else:
            selected_method = capture_method
            # Validate that the requested method is available
            if selected_method == "timeout" and not _check_command_exists(ssh, 'timeout'):
                raise RemoteCaptureError("timeout command not found on remote device. Use --capture-method auto to auto-detect.")
            elif selected_method == "tcpdump-G" and not _check_tcpdump_G_support(ssh):
                raise RemoteCaptureError("tcpdump does not support -G flag on remote device. Use --capture-method auto to auto-detect.")
            print(f"Using requested capture method: {selected_method}")
        
        # Build capture command based on selected method
        if selected_method == "timeout":
            capture_cmd = (
                f"timeout {duration} tcpdump -i {interface} -w {remote_pcap} 2>&1 || "
                f"[ $? -eq 124 ] && echo 'Capture completed'"
            )
        elif selected_method == "tcpdump-G":
            # -G: rotate files every N seconds, -W: limit to 1 file (stops after duration)
            capture_cmd = (
                f"tcpdump -i {interface} -G {duration} -W 1 -w {remote_pcap} 2>&1; "
                f"echo 'Capture completed'"
            )
        elif selected_method == "background":
            # Run tcpdump in background, sleep for duration, then kill it
            # Add a small initial sleep to ensure tcpdump starts before we might try to kill it
            capture_cmd = (
                f"tcpdump -i {interface} -w {remote_pcap} 2>&1 & "
                f"TCPDUMP_PID=$!; sleep 0.5; sleep {duration}; kill $TCPDUMP_PID 2>/dev/null; "
                f"wait $TCPDUMP_PID 2>/dev/null; echo 'Capture completed'"
            )
        elif selected_method == "packet-count":
            # Capture a specific number of packets
            print(f"Capturing {packet_count} packets (duration parameter ignored for this method)")
            capture_cmd = (
                f"tcpdump -i {interface} -c {packet_count} -w {remote_pcap} 2>&1; "
                f"echo 'Capture completed'"
            )
        else:
            raise RemoteCaptureError(f"Unknown capture method: {selected_method}")
        
        # Execute tcpdump command
        print(f"Starting packet capture on {interface}...")
        if selected_method == "packet-count":
            print(f"Capturing {packet_count} packets...")
        else:
            print(f"Capturing for {duration} seconds...")
        
        stdin, stdout, stderr = ssh.exec_command(capture_cmd)
        
        # Wait for command to complete
        exit_status = stdout.channel.recv_exit_status()
        output = stdout.read().decode('utf-8')
        error = stderr.read().decode('utf-8')
        
        # Different methods have different expected exit statuses
        expected_codes = [0]
        if selected_method == "timeout":
            expected_codes.append(TIMEOUT_EXIT_CODE)
        elif selected_method == "background":
            expected_codes.extend([SIGTERM_EXIT_CODE, GENERIC_ERROR_CODE])
        
        # Check if capture failed
        if exit_status not in expected_codes:
            # Check if error indicates command not found
            if "not found" in error or "command not found" in output:
                raise RemoteCaptureError(f"Capture command failed: {error or output}")
            # For unexpected exit codes, warn but continue if we detect success markers
            if "Capture completed" in output or exit_status == 0:
                print(f"Warning: Command exited with status {exit_status}, but appears successful. Continuing...")
            else:
                raise RemoteCaptureError(f"Capture command failed with exit code {exit_status}: {error or output}")
        
        print("Capture completed. Transferring file...")
        
        # Transfer the file back via SFTP
        sftp = ssh.open_sftp()
        
        # Check if file exists and has content
        try:
            file_stat = sftp.stat(remote_pcap)
            if file_stat.st_size == 0:
                raise RemoteCaptureError("Captured file is empty. Check interface name and permissions.")
        except FileNotFoundError:
            raise RemoteCaptureError(f"Remote capture file not found: {remote_pcap}")
        
        sftp.get(remote_pcap, local_pcap)
        print(f"File transferred successfully to {local_pcap}")
        
        # Clean up remote file
        try:
            sftp.remove(remote_pcap)
        except Exception as e:
            print(f"Warning: Could not remove remote file: {e}")
        
        return local_pcap
        
    except paramiko.AuthenticationException:
        raise RemoteCaptureError("Authentication failed. Check username and password.")
    except paramiko.SSHException as e:
        raise RemoteCaptureError(f"SSH connection failed: {str(e)}")
    except Exception as e:
        raise RemoteCaptureError(f"Unexpected error during remote capture: {str(e)}")
    finally:
        if sftp:
            sftp.close()
        if ssh:
            ssh.close()
