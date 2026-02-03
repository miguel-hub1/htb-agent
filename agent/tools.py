import subprocess
import sys
import os
import signal
import threading
from typing import Dict, Any, Optional, List


class PentestingTools:
    """Pentesting tools wrapper with real-time output streaming and timeout protection"""

    DEFAULT_TIMEOUT = 300  # 5 minutes default

    @staticmethod
    def run_command(
        command: list,
        stream_output: bool = True,
        timeout: int = 300,
        working_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute a system command with optional real-time output and timeout protection

        Args:
            command: List with command and arguments
            stream_output: If True, displays output in real-time
            timeout: Maximum execution time in seconds (default: 300)
            working_dir: Working directory for command execution

        Returns:
            Dict with success status, output, and error messages
        """
        try:
            if stream_output:
                process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    universal_newlines=True,
                    cwd=working_dir,
                    preexec_fn=os.setsid if os.name != 'nt' else None
                )

                stdout_lines = []
                stderr_lines = []

                def read_output():
                    """Read stdout in real-time"""
                    try:
                        for line in process.stdout:
                            print(line, end='')
                            sys.stdout.flush()
                            stdout_lines.append(line)
                    except Exception:
                        pass

                # Start output reader thread
                reader_thread = threading.Thread(target=read_output, daemon=True)
                reader_thread.start()

                try:
                    # Wait with timeout
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    # Kill the entire process group
                    if os.name != 'nt':
                        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                    else:
                        process.terminate()

                    # Give it a moment to terminate gracefully
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        if os.name != 'nt':
                            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                        else:
                            process.kill()

                    return {
                        "success": False,
                        "output": ''.join(stdout_lines),
                        "error": f"Timeout: command exceeded {timeout} seconds"
                    }

                # Wait for reader thread to finish
                reader_thread.join(timeout=5)

                # Read any remaining stderr
                stderr = process.stderr.read()
                if stderr:
                    print(stderr, file=sys.stderr)
                    stderr_lines.append(stderr)

                stdout = ''.join(stdout_lines)
                stderr = ''.join(stderr_lines)

                return {
                    "success": process.returncode == 0,
                    "output": stdout,
                    "error": stderr,
                    "return_code": process.returncode
                }
            else:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    cwd=working_dir
                )
                return {
                    "success": result.returncode == 0,
                    "output": result.stdout,
                    "error": result.stderr,
                    "return_code": result.returncode
                }

        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "output": "",
                "error": f"Timeout: command exceeded {timeout} seconds"
            }
        except FileNotFoundError:
            return {
                "success": False,
                "output": "",
                "error": f"Command not found: {command[0]}"
            }
        except PermissionError:
            return {
                "success": False,
                "output": "",
                "error": f"Permission denied: {command[0]}"
            }
        except Exception as e:
            return {
                "success": False,
                "output": "",
                "error": f"Execution error: {str(e)}"
            }

    def _format_result(self, result: Dict[str, Any], tool_name: str) -> str:
        """Format tool result with consistent output"""
        if result["success"]:
            return result["output"] if result["output"] else f"{tool_name} completed with no output"
        else:
            error_msg = result.get("error", "Unknown error")
            output = result.get("output", "")
            if output:
                return f"{output}\n\nError: {error_msg}"
            return f"Error: {error_msg}"

    def nmap(self, args: list, timeout: int = 600) -> str:
        """
        Execute nmap with arguments defined by the LLM

        Args:
            args: List of nmap arguments (target should be last)
            timeout: Maximum execution time (default: 10 minutes for thorough scans)
        """
        if not args:
            return "Error: nmap requires arguments. Example: ['-sV', '-sC', 'TARGET']"

        command = ["nmap"] + args
        print(f"\n[NMAP] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "nmap")

    def gobuster(self, args: list, timeout: int = 600) -> str:
        """
        Execute gobuster with arguments defined by the LLM

        Args:
            args: Gobuster arguments including mode (dir/dns/vhost)
            timeout: Maximum execution time (default: 10 minutes)
        """
        if not args:
            return "Error: gobuster requires arguments. Example: ['dir', '-u', 'http://TARGET', '-w', 'WORDLIST']"

        command = ["gobuster"] + args
        print(f"\n[GOBUSTER] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "gobuster")

    def whatweb(self, args: list, timeout: int = 120) -> str:
        """
        Execute whatweb with arguments defined by the LLM

        Args:
            args: Whatweb arguments
            timeout: Maximum execution time (default: 2 minutes)
        """
        if not args:
            return "Error: whatweb requires arguments. Example: ['-a', '3', 'http://TARGET']"

        command = ["whatweb"] + args
        print(f"\n[WHATWEB] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "whatweb")

    def nikto(self, args: list, timeout: int = 900) -> str:
        """
        Execute nikto web scanner for vulnerability detection

        Args:
            args: Nikto arguments
            timeout: Maximum execution time (default: 15 minutes - nikto is slow)
        """
        if not args:
            return "Error: nikto requires arguments. Example: ['-h', 'TARGET']"

        command = ["nikto"] + args
        print(f"\n[NIKTO] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "nikto")

    def enum4linux(self, args: list, timeout: int = 300) -> str:
        """
        Execute enum4linux for SMB/Windows enumeration

        Args:
            args: enum4linux arguments
            timeout: Maximum execution time (default: 5 minutes)
        """
        if not args:
            return "Error: enum4linux requires arguments. Example: ['-a', 'TARGET']"

        command = ["enum4linux"] + args
        print(f"\n[ENUM4LINUX] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "enum4linux")

    def smbclient(self, args: list, timeout: int = 120) -> str:
        """
        Execute smbclient to interact with SMB shares

        Args:
            args: smbclient arguments
            timeout: Maximum execution time (default: 2 minutes)
        """
        if not args:
            return "Error: smbclient requires arguments. Example: ['-L', '//TARGET', '-N']"

        command = ["smbclient"] + args
        print(f"\n[SMBCLIENT] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "smbclient")

    def ftp(self, args: list, timeout: int = 120) -> str:
        """
        Execute FTP commands in batch mode using heredoc syntax.

        Args:
            args: [host, commands_list, user, password]
                - host: Target FTP server
                - commands_list: List of FTP commands like ['ls', 'get file.txt']
                - user: Username (default: 'anonymous')
                - password: Password (default: 'anonymous')
            timeout: Maximum execution time (default: 2 minutes)
        """
        if len(args) < 1:
            return "Error: FTP requires at least [host]. Example: ['TARGET', ['ls', 'get flag.txt'], 'anonymous', 'anonymous']"

        host = str(args[0])
        commands = args[1] if len(args) > 1 and isinstance(args[1], list) else ['ls']
        user = str(args[2]) if len(args) > 2 else "anonymous"
        password = str(args[3]) if len(args) > 3 else "anonymous"

        # Build FTP command script
        script_lines = [f"user {user} {password}", "binary"] + commands + ["quit"]
        script = "\n".join(script_lines)

        # Use heredoc syntax: ftp -n HOST << EOF
        heredoc_command = f"ftp -n {host} << 'EOF'\n{script}\nEOF"

        print(f"\n[FTP] Connecting to {host}\n")
        print(f"Commands: {commands}\n")
        print("-" * 60)

        result = self.run_command(["bash", "-c", heredoc_command], stream_output=True, timeout=timeout)
        return self._format_result(result, "ftp")

    def ssh(self, args: list, timeout: int = 60) -> str:
        """
        Execute SSH commands for enumeration (non-interactive)

        Args:
            args: SSH arguments (e.g., ['-o', 'BatchMode=yes', 'user@host', 'command'])
            timeout: Maximum execution time (default: 1 minute)
        """
        if not args:
            return "Error: ssh requires arguments. Example: ['-o', 'BatchMode=yes', 'user@TARGET', 'whoami']"

        # Add safety options for non-interactive use
        safe_args = ['-o', 'StrictHostKeyChecking=no', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
        command = ["ssh"] + safe_args + args
        print(f"\n[SSH] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "ssh")

    def hydra(self, args: list, timeout: int = 600) -> str:
        """
        Execute hydra for password brute-forcing

        Args:
            args: Hydra arguments
            timeout: Maximum execution time (default: 10 minutes)

        WARNING: Only use against targets you have authorization to test.
        """
        if not args:
            return "Error: hydra requires arguments. Example: ['-l', 'admin', '-P', '/usr/share/wordlists/rockyou.txt', 'TARGET', 'ssh']"

        command = ["hydra"] + args
        print(f"\n[HYDRA] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "hydra")

    def searchsploit(self, args: list, timeout: int = 60) -> str:
        """
        Search exploit database for known vulnerabilities

        Args:
            args: Search terms (service name and version)
            timeout: Maximum execution time (default: 1 minute)
        """
        if not args:
            return "Error: searchsploit requires search terms. Example: ['vsftpd 2.3.4']"

        command = ["searchsploit"] + args
        print(f"\n[SEARCHSPLOIT] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "searchsploit")

    def nc(self, args: list, timeout: int = 30) -> str:
        """
        Execute netcat for manual service interaction and banner grabbing

        Args:
            args: Netcat arguments (e.g., ['-nv', 'TARGET', 'PORT'])
            timeout: Maximum execution time (default: 30 seconds)
        """
        if not args:
            return "Error: nc requires arguments. Example: ['-nv', 'TARGET', '21']"

        command = ["nc"] + args
        print(f"\n[NETCAT] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "nc")

    def cat(self, args: list) -> str:
        """
        Read file contents

        Args:
            args: [filename] - File to read
        """
        if not args:
            return "Error: cat requires a filename. Example: ['flag.txt']"

        filename = str(args[0])

        # Security: prevent path traversal for certain dangerous paths
        if '..' in filename:
            return "Error: Path traversal not allowed"

        command = ["cat", filename]
        print(f"\n[CAT] Reading: {filename}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=30)
        return self._format_result(result, "cat")

    def curl(self, args: list, timeout: int = 60) -> str:
        """
        Execute curl for HTTP requests and API interaction

        Args:
            args: Curl arguments
            timeout: Maximum execution time (default: 1 minute)
        """
        if not args:
            return "Error: curl requires arguments. Example: ['-v', 'http://TARGET/']"

        command = ["curl"] + args
        print(f"\n[CURL] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "curl")

    def dig(self, args: list, timeout: int = 30) -> str:
        """
        Execute dig for DNS enumeration

        Args:
            args: Dig arguments
            timeout: Maximum execution time (default: 30 seconds)
        """
        if not args:
            return "Error: dig requires arguments. Example: ['TARGET', 'any'] or ['@DNS_SERVER', 'DOMAIN', 'axfr']"

        command = ["dig"] + args
        print(f"\n[DIG] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "dig")

    def wfuzz(self, args: list, timeout: int = 600) -> str:
        """
        Execute wfuzz for web fuzzing

        Args:
            args: Wfuzz arguments
            timeout: Maximum execution time (default: 10 minutes)
        """
        if not args:
            return "Error: wfuzz requires arguments. Example: ['-c', '-z', 'file,/usr/share/wordlists/dirb/common.txt', 'http://TARGET/FUZZ']"

        command = ["wfuzz"] + args
        print(f"\n[WFUZZ] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "wfuzz")

    def ffuf(self, args: list, timeout: int = 600) -> str:
        """
        Execute ffuf for fast web fuzzing

        Args:
            args: Ffuf arguments
            timeout: Maximum execution time (default: 10 minutes)
        """
        if not args:
            return "Error: ffuf requires arguments. Example: ['-u', 'http://TARGET/FUZZ', '-w', '/usr/share/wordlists/dirb/common.txt']"

        command = ["ffuf"] + args
        print(f"\n[FFUF] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "ffuf")

    def sqlmap(self, args: list, timeout: int = 900) -> str:
        """
        Execute sqlmap for SQL injection testing

        Args:
            args: Sqlmap arguments
            timeout: Maximum execution time (default: 15 minutes)
        """
        if not args:
            return "Error: sqlmap requires arguments. Example: ['-u', 'http://TARGET/page?id=1', '--batch']"

        # Add --batch for non-interactive mode
        if '--batch' not in args:
            args = args + ['--batch']

        command = ["sqlmap"] + args
        print(f"\n[SQLMAP] Running: {' '.join(command)}\n")
        print("-" * 60)
        result = self.run_command(command, stream_output=True, timeout=timeout)
        return self._format_result(result, "sqlmap")

    def get_tool_definitions(self) -> list:
        """Define available tools for LLM function calling"""
        return [
            {
                "type": "function",
                "function": {
                    "name": "nmap",
                    "description": (
                        "Network scanner for port discovery and service enumeration. "
                        "ALWAYS start with nmap for initial reconnaissance. "
                        "Examples:\n"
                        "- Initial scan: ['-sV', '-sC', '-T4', 'TARGET']\n"
                        "- Full port scan: ['-p-', '-sV', '-T4', 'TARGET']\n"
                        "- FTP scripts: ['--script', 'ftp-anon,ftp-bounce', '-p', '21', 'TARGET']\n"
                        "- SMB scripts: ['--script', 'smb-enum-shares,smb-enum-users', '-p', '445', 'TARGET']\n"
                        "- Vuln scan: ['--script', 'vuln', '-p', 'PORT', 'TARGET']\n"
                        "- UDP scan: ['-sU', '-sV', '--top-ports', '100', 'TARGET']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Nmap arguments. Target IP/hostname should be the last element."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "cat",
                    "description": (
                        "Read file contents. Use after downloading files via FTP/SMB or to read local files. "
                        "Example: ['flag.txt'] or ['/tmp/downloaded_file.txt']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Filename to read. Example: ['flag.txt']"
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "ftp",
                    "description": (
                        "FTP client for file transfer. ONLY use when port 21 (FTP) is open. "
                        "Args format: [host, commands_list, user, password]\n"
                        "Examples:\n"
                        "- List files: ['TARGET', ['ls'], 'anonymous', 'anonymous']\n"
                        "- Download file: ['TARGET', ['ls', 'get flag.txt'], 'anonymous', 'anonymous']\n"
                        "- Navigate and download: ['TARGET', ['cd pub', 'ls', 'get secret.txt'], 'anonymous', 'anonymous']\n"
                        "Common FTP commands: ls, cd, get, put, pwd, binary, ascii, mget *"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "description": "[host, commands_list, user, password]. commands_list is an array of FTP commands.",
                                "items": {}
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "gobuster",
                    "description": (
                        "Web directory and file enumeration. ONLY use when HTTP/HTTPS (ports 80, 443, 8080, 8443) is confirmed. "
                        "Examples:\n"
                        "- Directory scan: ['dir', '-u', 'http://TARGET', '-w', '/usr/share/wordlists/dirb/common.txt', '-t', '50']\n"
                        "- With extensions: ['dir', '-u', 'http://TARGET', '-w', '/usr/share/wordlists/dirb/common.txt', '-x', 'php,html,txt']\n"
                        "- DNS subdomain: ['dns', '-d', 'TARGET.com', '-w', '/usr/share/wordlists/subdomains.txt']\n"
                        "- Vhost enum: ['vhost', '-u', 'http://TARGET', '-w', '/usr/share/wordlists/subdomains.txt']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Gobuster arguments. First arg should be mode (dir/dns/vhost)."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "whatweb",
                    "description": (
                        "Web technology fingerprinting. ONLY use when HTTP/HTTPS is confirmed. "
                        "Run BEFORE gobuster to identify CMS, frameworks, and technologies. "
                        "Examples:\n"
                        "- Basic: ['http://TARGET']\n"
                        "- Aggressive: ['-a', '3', 'http://TARGET']\n"
                        "- Verbose: ['-v', 'http://TARGET']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Whatweb arguments. Include the full URL."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "nikto",
                    "description": (
                        "Web vulnerability scanner. ONLY use when HTTP/HTTPS is confirmed. "
                        "Run after whatweb for comprehensive vulnerability assessment. "
                        "Examples:\n"
                        "- Basic scan: ['-h', 'TARGET']\n"
                        "- With port: ['-h', 'TARGET', '-p', '8080']\n"
                        "- SSL: ['-h', 'TARGET', '-ssl']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Nikto arguments."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "enum4linux",
                    "description": (
                        "SMB/Windows enumeration. ONLY use when SMB (port 445) or NetBIOS (port 139) is open. "
                        "Extracts users, shares, groups, and policies from Windows/Samba. "
                        "Examples:\n"
                        "- Full enum: ['-a', 'TARGET']\n"
                        "- Users only: ['-U', 'TARGET']\n"
                        "- Shares only: ['-S', 'TARGET']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "enum4linux arguments. Target should be last."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "smbclient",
                    "description": (
                        "SMB client for share interaction. ONLY use when SMB (port 445) is open. "
                        "Use after enum4linux to access discovered shares. "
                        "Examples:\n"
                        "- List shares: ['-L', '//TARGET', '-N']\n"
                        "- Connect to share: ['//TARGET/share', '-N']\n"
                        "- With credentials: ['//TARGET/share', '-U', 'user%password']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "smbclient arguments."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "searchsploit",
                    "description": (
                        "Search exploit-db for known vulnerabilities. Use after identifying service versions with nmap. "
                        "Examples:\n"
                        "- Search service: ['vsftpd 2.3.4']\n"
                        "- Search multiple: ['apache 2.4.18']\n"
                        "- Exact match: ['-e', 'openssh 7.2']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Search terms. Include service name and version."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "nc",
                    "description": (
                        "Netcat for service interaction and banner grabbing. "
                        "Useful for unknown services or manual testing. "
                        "Examples:\n"
                        "- Banner grab: ['-nv', 'TARGET', '21']\n"
                        "- Timeout: ['-nv', '-w', '5', 'TARGET', '80']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Netcat arguments. Include target and port."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "hydra",
                    "description": (
                        "Password brute-forcing tool. Use when you have a potential username. "
                        "Examples:\n"
                        "- SSH: ['-l', 'admin', '-P', '/usr/share/wordlists/rockyou.txt', 'TARGET', 'ssh']\n"
                        "- FTP: ['-l', 'anonymous', '-P', '/usr/share/wordlists/rockyou.txt', 'TARGET', 'ftp']\n"
                        "- HTTP POST: ['-l', 'admin', '-P', 'wordlist.txt', 'TARGET', 'http-post-form', '/login:user=^USER^&pass=^PASS^:F=incorrect']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Hydra arguments."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "ssh",
                    "description": (
                        "SSH client for remote command execution. Use when you have valid credentials. "
                        "Examples:\n"
                        "- Execute command: ['user@TARGET', 'whoami']\n"
                        "- With password: ['-o', 'PasswordAuthentication=yes', 'user@TARGET', 'id']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "SSH arguments. Format: ['user@TARGET', 'command']"
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "curl",
                    "description": (
                        "HTTP client for web requests. Useful for API testing and manual HTTP interaction. "
                        "Examples:\n"
                        "- GET request: ['-v', 'http://TARGET/']\n"
                        "- POST request: ['-X', 'POST', '-d', 'data=value', 'http://TARGET/api']\n"
                        "- With headers: ['-H', 'Authorization: Bearer token', 'http://TARGET/api']\n"
                        "- Follow redirects: ['-L', 'http://TARGET/']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Curl arguments."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "dig",
                    "description": (
                        "DNS enumeration tool. Use for DNS reconnaissance and zone transfers. "
                        "Examples:\n"
                        "- Query records: ['TARGET', 'any']\n"
                        "- Zone transfer: ['@DNS_SERVER', 'DOMAIN', 'axfr']\n"
                        "- Reverse lookup: ['-x', 'IP_ADDRESS']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Dig arguments."
                            }
                        },
                        "required": ["args"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "sqlmap",
                    "description": (
                        "SQL injection testing tool. Use when you suspect SQL injection vulnerability. "
                        "Examples:\n"
                        "- Test URL: ['-u', 'http://TARGET/page?id=1', '--batch']\n"
                        "- Dump database: ['-u', 'http://TARGET/page?id=1', '--dump', '--batch']\n"
                        "- With cookie: ['-u', 'http://TARGET/page?id=1', '--cookie', 'session=abc', '--batch']"
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "args": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Sqlmap arguments. --batch is automatically added."
                            }
                        },
                        "required": ["args"]
                    }
                }
            }
        ]
