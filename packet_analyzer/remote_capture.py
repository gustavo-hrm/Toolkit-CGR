"""Remote packet capture module using SSH."""

import paramiko
import os
import tempfile
import time
import base64
import re
import threading
from typing import Optional, Literal


class RemoteCaptureError(Exception):
    """Custom exception for remote capture errors."""
    pass


CaptureMethod = Literal["auto", "timeout", "tcpdump-G", "background", "packet-count"]
TransferMethod = Literal["auto", "sftp", "cat", "base64"]

# Exit code constants for different capture methods
TIMEOUT_EXIT_CODE = 124  # Exit code when timeout command terminates the process
SIGTERM_EXIT_CODE = 143  # Exit code when process is terminated by SIGTERM
GENERIC_ERROR_CODE = 1   # Generic error exit code

# Transfer constants
TRANSFER_TIMEOUT = 60  # Timeout in seconds for file transfer operations
TRANSFER_CHUNK_SIZE = 65536  # 64KB chunks for cat transfer method
STREAMING_CHUNK_SIZE = 65536  # 64KB chunks for streaming capture
MAX_STDERR_LINES_IN_ERROR = 5  # Maximum stderr lines to show in error messages


def _sanitize_interface_name(interface: str) -> str:
    """
    Sanitize network interface name to prevent command injection.
    
    Args:
        interface: Network interface name
        
    Returns:
        str: Sanitized interface name
        
    Raises:
        RemoteCaptureError: If interface name contains invalid characters
    """
    # Allow only alphanumeric characters, hyphens, underscores, dots, and colons (for VLANs)
    if not re.match(r'^[a-zA-Z0-9._:-]+$', interface):
        raise RemoteCaptureError(f"Invalid interface name: {interface}. Must contain only alphanumeric characters, hyphens, underscores, dots, and colons.")
    return interface


def _sanitize_positive_integer(value: Optional[int], param_name: str) -> Optional[int]:
    """
    Validate that a value is a positive integer.
    
    Args:
        value: Integer value to validate
        param_name: Parameter name for error messages
        
    Returns:
        Optional[int]: The validated value
        
    Raises:
        RemoteCaptureError: If value is not a positive integer
    """
    if value is not None and value <= 0:
        raise RemoteCaptureError(f"{param_name} must be a positive integer")
    return value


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


def _check_command_path(ssh: paramiko.SSHClient, path: str) -> bool:
    """
    Check if a command path exists and is executable on the remote system.
    
    Args:
        ssh: Active SSH client connection
        path: Path to command to check
        
    Returns:
        bool: True if path exists and is executable, False otherwise
    """
    check_cmd = f"command -v {path} > /dev/null 2>&1 && echo 'exists' || [ -x {path} ] && echo 'exists' || echo 'not_found'"
    stdin, stdout, stderr = ssh.exec_command(check_cmd)
    return 'exists' in stdout.read().decode('utf-8')


def _detect_tcpdump_path(ssh: paramiko.SSHClient, custom_path: Optional[str] = None) -> str:
    """
    Detect the correct tcpdump path on the remote system.
    
    Args:
        ssh: Active SSH client connection
        custom_path: Optional custom tcpdump path provided by user
        
    Returns:
        str: Path to tcpdump executable
        
    Raises:
        RemoteCaptureError: If tcpdump is not found
    """
    # If custom path is provided, verify it exists and is executable
    if custom_path:
        if _check_command_path(ssh, custom_path):
            return custom_path
        raise RemoteCaptureError(f"Specified tcpdump path not found or not executable: {custom_path}")
    
    # Check common paths in order of preference
    paths_to_check = [
        '/usr/sbin/tcpdump',
        '/sbin/tcpdump',
        '/usr/bin/tcpdump',
        '/bin/tcpdump',
        'tcpdump'  # Fallback to PATH
    ]
    
    for path in paths_to_check:
        if _check_command_path(ssh, path):
            return path
    
    raise RemoteCaptureError("tcpdump not found on remote device")


def _detect_transfer_method(ssh: paramiko.SSHClient) -> str:
    """
    Automatically detect the best available file transfer method on the remote system.
    
    Args:
        ssh: Active SSH client connection
        
    Returns:
        str: Best available transfer method ('sftp', 'base64', or 'cat')
    """
    # Check if SFTP subsystem is available
    try:
        sftp = ssh.open_sftp()
        sftp.close()
        return 'sftp'
    except Exception:
        # SFTP not available, try fallbacks
        pass
    
    # Check if base64 command exists (for binary-safe transfer)
    if _check_command_exists(ssh, 'base64'):
        return 'base64'
    
    # Fallback to cat (may have issues with binary data on some terminals)
    return 'cat'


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


def _check_remote_file_exists(ssh: paramiko.SSHClient, remote_path: str) -> bool:
    """
    Check if a remote file exists and has content.
    
    Args:
        ssh: Active SSH client connection
        remote_path: Path to remote file
        
    Returns:
        bool: True if file exists and has content, False otherwise
    """
    check_cmd = f"[ -f {remote_path} ] && [ -s {remote_path} ] && echo 'exists' || echo 'not_found'"
    stdin, stdout, stderr = ssh.exec_command(check_cmd)
    return stdout.read().decode('utf-8').strip() == 'exists'


def _transfer_via_sftp(ssh: paramiko.SSHClient, remote_path: str, local_path: str) -> None:
    """
    Transfer file via SFTP.
    
    Args:
        ssh: Active SSH client connection
        remote_path: Path to remote file
        local_path: Path to save local file
        
    Raises:
        Exception: If SFTP transfer fails
    """
    sftp = None
    try:
        sftp = ssh.open_sftp()
        
        # Check if file exists and has content
        try:
            file_stat = sftp.stat(remote_path)
            if file_stat.st_size == 0:
                raise RemoteCaptureError("Captured file is empty. Check interface name and permissions.")
        except FileNotFoundError:
            raise RemoteCaptureError(f"Remote capture file not found: {remote_path}")
        
        sftp.get(remote_path, local_path)
        
        # Clean up remote file
        try:
            sftp.remove(remote_path)
        except Exception as e:
            print(f"Warning: Could not remove remote file: {e}")
    finally:
        if sftp:
            sftp.close()


def _transfer_via_cat(ssh: paramiko.SSHClient, remote_path: str, local_path: str) -> None:
    """
    Transfer file using cat command (direct read).
    
    Args:
        ssh: Active SSH client connection
        remote_path: Path to remote file
        local_path: Path to save local file
        
    Raises:
        Exception: If cat transfer fails
    """
    # Check if file exists and has content
    if not _check_remote_file_exists(ssh, remote_path):
        raise RemoteCaptureError(f"Remote capture file not found or is empty: {remote_path}")
    
    # Transfer file using cat
    stdin, stdout, stderr = ssh.exec_command(f'cat {remote_path}')
    stdout.channel.settimeout(TRANSFER_TIMEOUT)
    
    with open(local_path, 'wb') as f:
        while True:
            data = stdout.read(TRANSFER_CHUNK_SIZE)
            if not data:
                break
            f.write(data)
    
    # Check for errors
    error = stderr.read().decode('utf-8')
    if error and 'No such file' in error:
        raise RemoteCaptureError(f"Failed to read remote file: {error}")
    
    # Verify file was written
    if not os.path.exists(local_path) or os.path.getsize(local_path) == 0:
        raise RemoteCaptureError("Transfer failed: local file is empty")
    
    # Clean up remote file
    try:
        stdin, stdout, stderr = ssh.exec_command(f'rm -f {remote_path}')
        stdout.channel.recv_exit_status()  # Wait for completion
    except Exception as e:
        print(f"Warning: Could not remove remote file: {e}")


def _transfer_via_base64(ssh: paramiko.SSHClient, remote_path: str, local_path: str) -> None:
    """
    Transfer file using base64 encoding (most compatible, binary-safe).
    
    Args:
        ssh: Active SSH client connection
        remote_path: Path to remote file
        local_path: Path to save local file
        
    Raises:
        Exception: If base64 transfer fails
    """
    # Check if file exists and has content
    if not _check_remote_file_exists(ssh, remote_path):
        raise RemoteCaptureError(f"Remote capture file not found or is empty: {remote_path}")
    
    # Transfer file using base64 encoding
    stdin, stdout, stderr = ssh.exec_command(f'base64 {remote_path}')
    stdout.channel.settimeout(TRANSFER_TIMEOUT)
    
    # Read all encoded data
    encoded_data = stdout.read()
    
    # Check for errors
    error = stderr.read().decode('utf-8')
    if error and 'No such file' in error:
        raise RemoteCaptureError(f"Failed to read remote file: {error}")
    
    # Decode and write to local file
    try:
        decoded_data = base64.b64decode(encoded_data)
        with open(local_path, 'wb') as f:
            f.write(decoded_data)
    except Exception as e:
        raise RemoteCaptureError(f"Failed to decode base64 data: {e}")
    
    # Verify file was written
    if not os.path.exists(local_path) or os.path.getsize(local_path) == 0:
        raise RemoteCaptureError("Transfer failed: local file is empty")
    
    # Clean up remote file
    try:
        stdin, stdout, stderr = ssh.exec_command(f'rm -f {remote_path}')
        stdout.channel.recv_exit_status()  # Wait for completion
    except Exception as e:
        print(f"Warning: Could not remove remote file: {e}")


def _transfer_file_with_retry(host: str, username: str, password: str, 
                             remote_path: str, local_path: str, 
                             transfer_method: str = 'sftp',
                             max_retries: int = 3, timeout: int = 30) -> None:
    """
    Transfer file with retry logic using a fresh SSH connection.
    
    Supports multiple transfer methods for compatibility with different remote systems:
    - 'sftp': Uses SFTP subsystem (fastest, requires SFTP support on remote)
    - 'cat': Uses cat command via exec_command (works on all Unix-like systems)
    - 'base64': Uses base64 encoding for binary-safe transfer (most compatible)
    
    Each method automatically checks if the remote file exists and has content,
    transfers the file, verifies the local copy, and cleans up the remote file.
    
    Args:
        host: Remote device IP or hostname
        username: SSH username
        password: SSH password
        remote_path: Path to remote file
        local_path: Path to save local file
        transfer_method: Transfer method to use ('sftp', 'cat', or 'base64')
        max_retries: Maximum number of retry attempts (default: 3)
        timeout: Connection timeout in seconds (default: 30)
        
    Raises:
        RemoteCaptureError: If all transfer attempts fail
    """
    last_error = None
    
    for attempt in range(max_retries):
        ssh_transfer = None
        try:
            # Create a fresh SSH connection for file transfer
            ssh_transfer = paramiko.SSHClient()
            # WARNING: AutoAddPolicy automatically accepts unknown host keys.
            # This is a security risk in production. For better security:
            # 1. Use LoadSystemHostKeys() to load known hosts
            # 2. Verify host keys manually before adding
            ssh_transfer.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh_transfer.connect(host, username=username, password=password, timeout=timeout)
            
            # Use the appropriate transfer method
            if transfer_method == 'sftp':
                _transfer_via_sftp(ssh_transfer, remote_path, local_path)
            elif transfer_method == 'cat':
                _transfer_via_cat(ssh_transfer, remote_path, local_path)
            elif transfer_method == 'base64':
                _transfer_via_base64(ssh_transfer, remote_path, local_path)
            else:
                raise RemoteCaptureError(f"Unknown transfer method: {transfer_method}")
            
            print(f"File transferred successfully to {local_path}")
            
            # Success - return without exception
            return
            
        except Exception as e:
            last_error = e
            if attempt < max_retries - 1:
                # Use incremental delay: 2, 4, 6 seconds etc.
                delay = 2 * (attempt + 1)
                print(f"Transfer attempt {attempt + 1} failed: {str(e)}, retrying in {delay}s...")
                time.sleep(delay)
            else:
                print(f"Transfer attempt {attempt + 1} failed: {str(e)}")
        finally:
            if ssh_transfer:
                ssh_transfer.close()
    
    # All retries failed
    raise RemoteCaptureError(f"File transfer failed after {max_retries} attempts: {str(last_error)}")


def capture_remote_packets_streaming(host: str, username: str, password: str,
                                      interface: str, duration: int,
                                      output_file: Optional[str] = None,
                                      packet_count: Optional[int] = None,
                                      keep_alive: int = 30,
                                      tcpdump_path: Optional[str] = None,
                                      verbose: bool = False) -> str:
    """
    Capture packets from a remote device via SSH using streaming.
    Packets are streamed directly through SSH - no file is created on remote device.
    This is the same approach used by Wireshark for remote capture.
    
    Args:
        host: Remote device IP or hostname
        username: SSH username
        password: SSH password
        interface: Network interface to capture from (e.g., eth0)
        duration: Capture duration in seconds
        output_file: Local file path to save the captured pcap (optional)
        packet_count: Number of packets to capture (optional, overrides duration)
        keep_alive: SSH keep-alive interval in seconds (default: 30, must be positive)
        tcpdump_path: Custom path to tcpdump executable (optional, auto-detect by default)
        verbose: Show tcpdump stderr output for debugging (default: False)
        
    Returns:
        str: Path to the local pcap file
        
    Raises:
        RemoteCaptureError: If capture fails
    """
    # Validate keep_alive parameter
    if keep_alive <= 0:
        raise RemoteCaptureError("keep_alive must be a positive value")
    
    # Sanitize and validate input parameters
    interface = _sanitize_interface_name(interface)
    
    # Only validate packet_count and duration if they are not None
    # packet_count can be None (use duration), and duration can be None/0 (use packet_count)
    if packet_count is not None:
        packet_count = _sanitize_positive_integer(packet_count, "packet_count")
    
    # Validate duration when using duration-based capture
    if not packet_count:
        # Duration is required when packet_count is not provided
        if duration is None or duration <= 0:
            raise RemoteCaptureError("duration must be a positive value when not using packet_count")
    # If packet_count is provided, duration is optional and can be 0 or None
    
    ssh = None
    
    try:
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
        ssh.connect(host, username=username, password=password, timeout=30)
        
        # Enable keep-alive
        transport = ssh.get_transport()
        if transport:
            transport.set_keepalive(keep_alive)
        
        # Detect tcpdump path
        detected_tcpdump_path = _detect_tcpdump_path(ssh, tcpdump_path)
        if tcpdump_path:
            print(f"Using specified tcpdump path: {detected_tcpdump_path}")
        else:
            print(f"Auto-detected tcpdump path: {detected_tcpdump_path}")
        
        # Build streaming capture command
        # Use -Uw- format (no space before dash) for maximum compatibility
        # -vv: verbose output (helps with debugging)
        # -i: interface
        # -U: packet-buffered output (immediate)
        # -w-: write to stdout (no space before dash for compatibility)
        if packet_count:
            capture_cmd = f"{detected_tcpdump_path} -vvi {interface} -Uw- -c {packet_count}"
            print(f"Capturing {packet_count} packets from {interface}...")
        else:
            # Use background + sleep + kill for duration-based capture with streaming
            capture_cmd = f"{{ {detected_tcpdump_path} -vvi {interface} -Uw- & TCPDUMP_PID=$!; sleep {duration}; kill $TCPDUMP_PID 2>/dev/null; wait $TCPDUMP_PID 2>/dev/null; }}"
            print(f"Streaming capture from {interface} for {duration} seconds...")
        
        # Execute and stream
        # get_pty=False is critical - we need to separate stdout (pcap data) from stderr (status messages)
        stdin, stdout, stderr = ssh.exec_command(capture_cmd, get_pty=False)
        
        # Stream directly to local file
        bytes_received = 0
        stderr_output = []
        
        def read_stderr():
            """Read stderr in background to avoid blocking."""
            try:
                for line in stderr:
                    line_str = line.strip()
                    if line_str:
                        stderr_output.append(line_str)
                        if verbose:
                            print(f"[tcpdump] {line_str}")
            except Exception:
                pass  # Ignore errors in stderr reading
        
        stderr_thread = threading.Thread(target=read_stderr, daemon=True)
        stderr_thread.start()
        
        with open(local_pcap, 'wb') as f:
            while True:
                data = stdout.read(STREAMING_CHUNK_SIZE)
                if not data:
                    break
                f.write(data)
                bytes_received += len(data)
        
        # Wait for stderr thread to finish (with timeout)
        stderr_thread.join(timeout=2)
        
        print(f"Capture completed. Received {bytes_received} bytes.")
        
        # Show stderr output if not in verbose mode but we got 0 bytes (debugging)
        if bytes_received == 0 and stderr_output and not verbose:
            print("\nTcpdump messages (may help diagnose the issue):")
            for line in stderr_output:
                print(f"  {line}")
        
        # Verify we received some data
        if bytes_received == 0:
            error_msg = "Capture failed: No data received. Check interface name and permissions."
            if stderr_output:
                error_msg += f"\nTcpdump output: {'; '.join(stderr_output[:MAX_STDERR_LINES_IN_ERROR])}"
            raise RemoteCaptureError(error_msg)
        
        print(f"Saved to: {local_pcap}")
        
        return local_pcap
        
    except paramiko.AuthenticationException:
        raise RemoteCaptureError("Authentication failed. Check username and password.")
    except paramiko.SSHException as e:
        raise RemoteCaptureError(f"SSH connection failed: {str(e)}")
    except Exception as e:
        raise RemoteCaptureError(f"Unexpected error during remote capture: {str(e)}")
    finally:
        if ssh:
            ssh.close()


def capture_remote_packets(host: str, username: str, password: str, 
                          interface: str, duration: int, 
                          output_file: Optional[str] = None,
                          capture_method: CaptureMethod = "auto",
                          packet_count: int = 1000,
                          keep_alive: int = 30,
                          transfer_method: TransferMethod = "auto") -> str:
    """
    Capture packets from a remote device via SSH using file-based approach (legacy).
    This method creates a file on the remote device and transfers it back.
    For streaming capture (like Wireshark), use capture_remote_packets_streaming() instead.
    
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
        keep_alive: SSH keep-alive interval in seconds (default: 30, must be positive)
        transfer_method: File transfer method to use. Options:
            - "auto": Automatically detect best available method (default)
            - "sftp": Use SFTP subsystem (fastest, requires SFTP support)
            - "cat": Use cat command (works on all systems)
            - "base64": Use base64 encoding (most compatible, binary-safe)
        
    Returns:
        str: Path to the local pcap file
        
    Raises:
        RemoteCaptureError: If capture fails
    """
    # Validate keep_alive parameter
    if keep_alive <= 0:
        raise RemoteCaptureError("keep_alive must be a positive value")
    
    # Sanitize and validate input parameters to prevent command injection
    interface = _sanitize_interface_name(interface)
    
    # Validate numeric parameters
    if packet_count is not None:
        packet_count = _sanitize_positive_integer(packet_count, "packet_count")
    if duration is not None:
        duration = _sanitize_positive_integer(duration, "duration")
    
    ssh = None
    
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
        
        # Enable SSH keep-alive to prevent connection from dropping during long captures
        transport = ssh.get_transport()
        if transport:
            transport.set_keepalive(keep_alive)
        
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
        
        # Detect or validate transfer method
        if transfer_method == "auto":
            selected_transfer = _detect_transfer_method(ssh)
            print(f"Auto-detected transfer method: {selected_transfer}")
        else:
            selected_transfer = transfer_method
            # Validate that the requested method is available
            if selected_transfer == "sftp":
                try:
                    test_sftp = ssh.open_sftp()
                    test_sftp.close()
                except Exception:
                    raise RemoteCaptureError("SFTP subsystem not available on remote device. Use --transfer-method auto to auto-detect.")
            elif selected_transfer == "base64" and not _check_command_exists(ssh, 'base64'):
                raise RemoteCaptureError("base64 command not found on remote device. Use --transfer-method auto to auto-detect.")
            print(f"Using requested transfer method: {selected_transfer}")
        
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
        
        # Transfer the file back using a fresh connection with retry logic
        _transfer_file_with_retry(host, username, password, remote_pcap, local_pcap, 
                                 transfer_method=selected_transfer)
        
        return local_pcap
        
    except paramiko.AuthenticationException:
        raise RemoteCaptureError("Authentication failed. Check username and password.")
    except paramiko.SSHException as e:
        raise RemoteCaptureError(f"SSH connection failed: {str(e)}")
    except Exception as e:
        raise RemoteCaptureError(f"Unexpected error during remote capture: {str(e)}")
    finally:
        if ssh:
            ssh.close()
