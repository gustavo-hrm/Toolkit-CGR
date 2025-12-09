"""Remote packet capture module using SSH."""

import paramiko
import os
import tempfile
from typing import Optional


class RemoteCaptureError(Exception):
    """Custom exception for remote capture errors."""
    pass


def capture_remote_packets(host: str, username: str, password: str, 
                          interface: str, duration: int, 
                          output_file: Optional[str] = None) -> str:
    """
    Capture packets from a remote device via SSH.
    
    Args:
        host: Remote device IP or hostname
        username: SSH username
        password: SSH password
        interface: Network interface to capture from (e.g., eth0)
        duration: Capture duration in seconds
        output_file: Local file path to save the captured pcap (optional)
        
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
        
        # Execute tcpdump command
        capture_cmd = (
            f"timeout {duration} tcpdump -i {interface} -w {remote_pcap} 2>&1 || "
            f"[ $? -eq 124 ] && echo 'Capture completed'"
        )
        print(f"Starting packet capture on {interface} for {duration} seconds...")
        stdin, stdout, stderr = ssh.exec_command(capture_cmd)
        
        # Wait for command to complete
        exit_status = stdout.channel.recv_exit_status()
        output = stdout.read().decode('utf-8')
        error = stderr.read().decode('utf-8')
        
        if exit_status not in [0, 124]:  # 124 is timeout exit code
            raise RemoteCaptureError(f"Capture command failed: {error or output}")
        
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
