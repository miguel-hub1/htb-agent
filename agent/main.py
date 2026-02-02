"""
HTB Agent - Autonomous Penetration Testing Agent for Hack The Box

A dual-model LLM agent that performs automated reconnaissance and enumeration
using a reasoning model for strategic decisions and an executor model for tool execution.
"""

import ollama
import json
import os
import re
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
from tools import PentestingTools


# ANSI color codes for terminal output
class Colors:
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'


class HTBAgent:
    """
    Dual-model HTB pentesting agent with EXECUTOR-FIRST architecture.

    Uses two specialized LLM models:
    - Reasoning Model: Strategic thinking and decision-making
    - Executor Model: Tool execution and tactical operations
    """

    # Default configuration
    DEFAULT_CONFIG = {
        "reasoning_model": "deepseek-r1:7b",
        "executor_model": "llama3.2",
        "max_iterations": 30,
        "max_history_length": 20,  # Trim history to prevent context overflow
        "temperature": 0.3,  # Lower temperature for more focused responses
        "results_dir": "/results",
        "log_level": "INFO"
    }

    # Valid tools that can be executed
    VALID_TOOLS = {
        "nmap", "ftp", "cat", "gobuster", "whatweb", "nikto",
        "enum4linux", "smbclient", "searchsploit", "nc",
        "hydra", "ssh", "curl", "dig", "sqlmap", "ffuf", "wfuzz"
    }

    # Tool-to-service mapping for validation
    TOOL_SERVICE_MAP = {
        "ftp": {"ports": [21], "services": ["ftp"]},
        "enum4linux": {"ports": [139, 445], "services": ["smb", "netbios", "microsoft-ds"]},
        "smbclient": {"ports": [139, 445], "services": ["smb", "netbios", "microsoft-ds"]},
        "gobuster": {"ports": [80, 443, 8080, 8443, 8000, 3000], "services": ["http", "https", "web"]},
        "whatweb": {"ports": [80, 443, 8080, 8443, 8000, 3000], "services": ["http", "https", "web"]},
        "nikto": {"ports": [80, 443, 8080, 8443, 8000, 3000], "services": ["http", "https", "web"]},
        "sqlmap": {"ports": [80, 443, 8080, 8443], "services": ["http", "https", "web"]},
        "ssh": {"ports": [22], "services": ["ssh"]},
    }

    def __init__(
        self,
        reasoning_model: Optional[str] = None,
        executor_model: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize the HTB Agent.

        Args:
            reasoning_model: Model for strategic thinking (overrides config)
            executor_model: Model for tool execution (overrides config)
            config: Optional configuration dictionary
        """
        # Merge configuration
        self.config = {**self.DEFAULT_CONFIG, **(config or {})}

        # Set models (command line args override config)
        self.reasoning_model = reasoning_model or self.config["reasoning_model"]
        self.executor_model = executor_model or self.config["executor_model"]

        # Initialize tools
        self.tools = PentestingTools()

        # Separate conversation histories for each model
        self.reasoning_history: List[Dict] = []
        self.executor_history: List[Dict] = []

        # Shared knowledge base
        self.discovered_services: List[Dict[str, Any]] = []  # {port, service, version, state}
        self.findings: List[Dict[str, Any]] = []  # {severity, description, evidence}
        self.completed_actions: List[Dict[str, Any]] = []  # {iteration, tool, args, result_summary}
        self.downloaded_files: List[str] = []
        self.credentials: List[Dict[str, str]] = []  # {username, password, service}

        # Target information
        self.target: str = ""
        self.target_hostname: Optional[str] = None

        # Setup logging
        self._setup_logging()

        # System prompts
        self._setup_prompts()

    def _setup_logging(self):
        """Configure logging for the agent"""
        log_level = getattr(logging, self.config.get("log_level", "INFO"))

        # Create results directory if it doesn't exist
        results_dir = self.config.get("results_dir", "/results")
        os.makedirs(results_dir, exist_ok=True)

        # Create log file with timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = os.path.join(results_dir, f"htb_agent_{timestamp}.log")

        # Configure logging
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s | %(levelname)s | %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        self.log_file = log_file

        self.logger.info(f"HTB Agent initialized - Log file: {log_file}")

    def _setup_prompts(self):
        """Configure system prompts for both models"""

        self.reasoning_prompt = """You are an expert penetration testing strategist for CTF challenges.

YOUR ROLE: Analyze tool outputs and determine the SINGLE most logical next step.

CRITICAL RULES:

1. TOOL-SERVICE MATCHING (STRICT - VIOLATIONS CAUSE FAILURES)
   - FTP tools (ftp) -> ONLY port 21
   - SMB tools (enum4linux, smbclient) -> ONLY ports 139, 445
   - Web tools (gobuster, whatweb, nikto, curl) -> ONLY HTTP/HTTPS ports (80, 443, 8080, etc.)
   - SSH tools (ssh, hydra for ssh) -> ONLY port 22
   - Database tools (sqlmap) -> ONLY web applications

   NEVER suggest a tool for a service it doesn't support.

2. ENUMERATION WORKFLOW
   Phase 1: Initial nmap scan (-sV -sC)
   Phase 2: Service-specific enumeration based on open ports
   Phase 3: Deeper investigation (scripts, downloads, exploitation)
   Phase 4: Post-exploitation (reading files, finding flags)

   FTP Workflow: nmap -> nmap ftp-anon script -> ftp (list/download) -> cat (read files)
   SMB Workflow: nmap -> enum4linux -> smbclient (list shares) -> smbclient (access shares)
   Web Workflow: nmap -> whatweb -> gobuster -> nikto -> manual testing
   SSH Workflow: nmap -> hydra (if credentials found) -> ssh

3. EFFICIENCY
   - NEVER repeat the same command twice
   - Progress logically through services
   - Mark services complete when fully enumerated
   - Focus on finding flags and sensitive data

4. OUTPUT FORMAT (STRICT JSON)
   {
     "understanding": "Brief summary of current state and what was discovered",
     "next_step": "exact_tool_name",
     "rationale": "Why this tool is the logical next step",
     "target": "service:port or file:filename",
     "status": "continue|complete|error"
   }

   Valid tools: nmap, ftp, cat, gobuster, whatweb, nikto, enum4linux, smbclient, searchsploit, nc, hydra, ssh, curl, dig, sqlmap

5. DECISION PRIORITIES
   a) If files are visible (FTP/SMB) -> Download them immediately
   b) If files are downloaded -> Read them with cat
   c) If credentials found -> Try to use them
   d) If flag found -> Mark as complete
   e) If service unexplored -> Enumerate it

Return ONLY valid, complete JSON. No markdown, no explanations outside JSON."""

        self.executor_prompt = """You are a tactical pentesting executor. Your job is to translate strategic decisions into precise tool commands.

AVAILABLE TOOLS AND USAGE:
- nmap: Network scanning. Args: ["-sV", "-sC", "TARGET"] or ["--script", "SCRIPT", "-p", "PORT", "TARGET"]
- ftp: FTP operations. Args: ["HOST", ["cmd1", "cmd2"], "user", "pass"]
- cat: Read files. Args: ["filename"]
- gobuster: Web directory enum. Args: ["dir", "-u", "http://TARGET", "-w", "WORDLIST"]
- whatweb: Web fingerprint. Args: ["-a", "3", "http://TARGET"]
- nikto: Web vuln scan. Args: ["-h", "TARGET"]
- enum4linux: SMB enum. Args: ["-a", "TARGET"]
- smbclient: SMB client. Args: ["-L", "//TARGET", "-N"] or ["//TARGET/SHARE", "-N"]
- searchsploit: Exploit search. Args: ["service version"]
- nc: Netcat. Args: ["-nv", "TARGET", "PORT"]
- hydra: Brute force. Args: ["-l", "USER", "-P", "WORDLIST", "TARGET", "SERVICE"]
- ssh: SSH connection. Args: ["user@TARGET", "command"]
- curl: HTTP requests. Args: ["-v", "http://TARGET/"]
- dig: DNS queries. Args: ["TARGET", "any"]
- sqlmap: SQL injection. Args: ["-u", "URL", "--batch"]

EXECUTION RULES:
1. Use function calling to invoke tools
2. Include the target IP in arguments where needed
3. Use correct argument formats for each tool
4. For FTP downloads, include 'get filename' in commands list

Call the appropriate tool function with correct arguments."""

    def _trim_history(self, history: List[Dict], max_length: int) -> List[Dict]:
        """Trim conversation history to prevent context overflow"""
        if len(history) > max_length:
            # Keep first message (often important context) and recent messages
            return [history[0]] + history[-(max_length-1):]
        return history

    def _parse_services_from_nmap(self, output: str) -> List[Dict[str, Any]]:
        """Parse open services from nmap output"""
        services = []

        # Pattern to match nmap port lines
        port_pattern = re.compile(
            r'(\d+)/(tcp|udp)\s+(open|filtered)\s+(\S+)\s*(.*)',
            re.IGNORECASE
        )

        for line in output.split('\n'):
            match = port_pattern.search(line)
            if match:
                port, protocol, state, service, version = match.groups()
                services.append({
                    "port": int(port),
                    "protocol": protocol,
                    "state": state,
                    "service": service.lower(),
                    "version": version.strip() if version else "",
                    "raw": line.strip()
                })

        return services

    def _extract_key_info(self, output: str, tool: str) -> str:
        """Extract key information from tool output for the reasoning model"""
        lines = []
        output_lines = output.split('\n')

        if tool == "nmap":
            lines.append("=== NMAP RESULTS ===")
            for line in output_lines:
                line_lower = line.lower()
                if any(keyword in line_lower for keyword in
                       ['open', 'filtered', 'ftp-anon', 'anonymous', '.txt', '.flag',
                        'smb', 'http', 'version', 'script']):
                    lines.append(f"  {line.strip()}")

        elif tool == "ftp":
            lines.append("=== FTP RESULTS ===")
            if "226" in output or "transfer complete" in output.lower():
                lines.append("  Transfer completed successfully")
            for line in output_lines:
                line_lower = line.lower()
                if any(keyword in line_lower for keyword in
                       ['.txt', '.flag', 'flag', 'user', 'pass', 'secret', 'key', 'login']):
                    lines.append(f"  FILE: {line.strip()}")
            if "get" in output.lower():
                lines.append("  File download attempted")

        elif tool == "cat":
            lines.append("=== FILE CONTENTS ===")
            content = output[:500] if len(output) > 500 else output
            lines.append(content)

        elif tool == "enum4linux":
            lines.append("=== SMB ENUMERATION ===")
            for line in output_lines:
                line_lower = line.lower()
                if any(keyword in line_lower for keyword in
                       ['share', 'user', 'group', 'domain', 'password', 'sid']):
                    lines.append(f"  {line.strip()}")

        elif tool == "gobuster":
            lines.append("=== DIRECTORY ENUMERATION ===")
            for line in output_lines:
                if "Status:" in line or "Found:" in line:
                    lines.append(f"  {line.strip()}")

        elif tool == "whatweb":
            lines.append("=== WEB TECHNOLOGIES ===")
            lines.append(output[:500] if len(output) > 500 else output)

        elif tool == "searchsploit":
            lines.append("=== EXPLOIT SEARCH ===")
            for line in output_lines[:20]:  # Limit to first 20 results
                if line.strip() and not line.startswith('-'):
                    lines.append(f"  {line.strip()}")

        else:
            lines.append(f"=== {tool.upper()} OUTPUT ===")
            lines.append(output[:800] if len(output) > 800 else output)

        return "\n".join(lines) if lines else output[:500]

    def _build_enumeration_state(self) -> str:
        """Build a comprehensive summary of enumeration progress"""
        lines = []

        # Discovered services
        lines.append("DISCOVERED SERVICES:")
        if self.discovered_services:
            for svc in self.discovered_services:
                status = "EXPLORED" if any(
                    a['tool'] != 'nmap' and str(svc['port']) in str(a.get('args', []))
                    for a in self.completed_actions
                ) else "NEEDS EXPLORATION"
                lines.append(f"  - Port {svc['port']}/{svc['protocol']}: {svc['service']} {svc.get('version', '')} [{status}]")
        else:
            lines.append("  - None discovered yet")

        # Completed actions (last 10)
        lines.append("\nRECENT ACTIONS:")
        recent_actions = self.completed_actions[-10:]
        for action in recent_actions:
            args_str = str(action.get('args', []))[:50]
            lines.append(f"  [{action['iteration']}] {action['tool']}: {args_str}")

        # Downloaded files
        if self.downloaded_files:
            lines.append("\nDOWNLOADED FILES:")
            for f in self.downloaded_files:
                lines.append(f"  - {f}")

        # Found credentials
        if self.credentials:
            lines.append("\nDISCOVERED CREDENTIALS:")
            for cred in self.credentials:
                lines.append(f"  - {cred['service']}: {cred['username']}:{cred['password']}")

        # Findings
        if self.findings:
            lines.append("\nFINDINGS:")
            for finding in self.findings[-5:]:
                lines.append(f"  - [{finding.get('severity', 'INFO')}] {finding['description'][:100]}")

        return "\n".join(lines)

    def _validate_tool_for_service(self, tool: str, target_info: str) -> bool:
        """Validate that a tool is appropriate for the target service"""
        if tool not in self.TOOL_SERVICE_MAP:
            return True  # Tools not in map are allowed for any service

        tool_info = self.TOOL_SERVICE_MAP[tool]

        # Extract port from target info
        port_match = re.search(r':(\d+)', target_info)
        if port_match:
            port = int(port_match.group(1))
            if port in tool_info["ports"]:
                return True

        # Check if service name matches
        for service in tool_info["services"]:
            if service in target_info.lower():
                return True

        # Check discovered services
        for svc in self.discovered_services:
            if svc["port"] in tool_info["ports"]:
                return True

        return False

    def _correct_tool_choice(self, tool: str, target: str) -> tuple[str, str]:
        """Correct invalid tool choices based on target service"""
        target_lower = target.lower()

        # FTP corrections
        if "ftp" in target_lower or ":21" in target:
            if tool in ["enum4linux", "smbclient", "gobuster", "whatweb", "nikto"]:
                self.logger.warning(f"Correcting {tool} to 'ftp' for FTP service")
                return "ftp", f"Interact with FTP service (corrected from {tool})"

        # SMB corrections
        if "smb" in target_lower or ":445" in target or ":139" in target:
            if tool in ["ftp", "gobuster", "whatweb", "nikto"]:
                self.logger.warning(f"Correcting {tool} to 'enum4linux' for SMB service")
                return "enum4linux", f"Enumerate SMB service (corrected from {tool})"

        # HTTP corrections
        if "http" in target_lower or any(p in target for p in [":80", ":443", ":8080"]):
            if tool in ["ftp", "enum4linux", "smbclient"]:
                self.logger.warning(f"Correcting {tool} to 'whatweb' for HTTP service")
                return "whatweb", f"Fingerprint web service (corrected from {tool})"

        return tool, ""

    def _create_fallback_decision(self, last_tool: str, last_output: str) -> dict:
        """Create a reasonable fallback decision when reasoning fails"""

        # Check for flag patterns
        flag_patterns = [r'HTB\{[^}]+\}', r'flag\{[^}]+\}', r'FLAG\{[^}]+\}']
        for pattern in flag_patterns:
            if re.search(pattern, last_output):
                return {
                    "understanding": "Flag found in output!",
                    "next_step": "complete",
                    "rationale": "Flag captured",
                    "target": "none",
                    "status": "complete"
                }

        # FTP workflow
        if last_tool == "nmap":
            # Check for FTP anonymous access
            if "ftp-anon" in last_output.lower() and any(f in last_output.lower() for f in ['.txt', 'flag', 'anonymous']):
                return {
                    "understanding": "FTP anonymous access detected with files",
                    "next_step": "ftp",
                    "rationale": "Download files from FTP",
                    "target": "ftp:21",
                    "status": "continue"
                }

            # Check for services that need exploration
            for svc in self.discovered_services:
                if svc["service"] == "ftp" and svc["state"] == "open":
                    return {
                        "understanding": "FTP service found",
                        "next_step": "nmap",
                        "rationale": "Run FTP scripts to check anonymous access",
                        "target": "ftp:21",
                        "status": "continue"
                    }

        if last_tool == "ftp":
            # If we downloaded files, read them
            if self.downloaded_files:
                return {
                    "understanding": "Files downloaded from FTP",
                    "next_step": "cat",
                    "rationale": "Read downloaded file contents",
                    "target": f"file:{self.downloaded_files[-1]}",
                    "status": "continue"
                }

        if last_tool == "cat":
            # If we just read a file, look for more services
            unexplored = [s for s in self.discovered_services if s["state"] == "open"]
            if unexplored:
                svc = unexplored[0]
                return {
                    "understanding": "File read, continuing enumeration",
                    "next_step": self._get_tool_for_service(svc["service"]),
                    "rationale": f"Enumerate {svc['service']} service",
                    "target": f"{svc['service']}:{svc['port']}",
                    "status": "continue"
                }
            return {
                "understanding": "Enumeration appears complete",
                "next_step": "complete",
                "rationale": "No more services to explore",
                "target": "none",
                "status": "complete"
            }

        # Default: continue with nmap if nothing else
        return {
            "understanding": "Unable to determine clear next step",
            "next_step": "nmap",
            "rationale": "Perform deeper scan",
            "target": f"all:{self.target}",
            "status": "continue"
        }

    def _get_tool_for_service(self, service: str) -> str:
        """Get the appropriate tool for a service"""
        service_lower = service.lower()

        if "ftp" in service_lower:
            return "ftp"
        elif "smb" in service_lower or "microsoft-ds" in service_lower or "netbios" in service_lower:
            return "enum4linux"
        elif "http" in service_lower or "www" in service_lower or "web" in service_lower:
            return "whatweb"
        elif "ssh" in service_lower:
            return "nmap"  # SSH scripts
        elif "dns" in service_lower or "domain" in service_lower:
            return "dig"
        elif "mysql" in service_lower or "postgresql" in service_lower:
            return "nmap"  # Database scripts
        else:
            return "nc"  # Generic banner grab

    def _infer_tool_from_instruction(self, instruction: str) -> str:
        """Infer which tool to use from instruction text"""
        instruction_lower = instruction.lower()

        tool_keywords = {
            "cat": ["cat", "read", "file content", "view file"],
            "nmap": ["nmap", "scan", "port", "initial", "reconnaissance"],
            "ftp": ["ftp", "file transfer"],
            "gobuster": ["gobuster", "directory", "dir enum"],
            "whatweb": ["whatweb", "fingerprint", "web tech"],
            "nikto": ["nikto", "vulnerability scan", "web vuln"],
            "enum4linux": ["enum4linux", "smb enum", "windows enum"],
            "smbclient": ["smbclient", "smb share", "share access"],
            "searchsploit": ["searchsploit", "exploit", "vulnerability search"],
            "nc": ["nc", "netcat", "banner"],
            "hydra": ["hydra", "brute", "password"],
            "ssh": ["ssh", "remote command"],
            "curl": ["curl", "http request", "api"],
            "dig": ["dig", "dns"],
            "sqlmap": ["sqlmap", "sql injection"]
        }

        for tool, keywords in tool_keywords.items():
            if any(kw in instruction_lower for kw in keywords):
                return tool

        return "nmap"

    def _get_default_args(self, tool: str, target: str) -> list:
        """Provide sensible default arguments for each tool"""
        defaults = {
            "nmap": ["-sV", "-sC", "-T4", target],
            "ftp": [target, ["ls"], "anonymous", "anonymous"],
            "cat": ["flag.txt"],
            "gobuster": ["dir", "-u", f"http://{target}", "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "50"],
            "whatweb": ["-a", "3", f"http://{target}"],
            "nikto": ["-h", target],
            "enum4linux": ["-a", target],
            "smbclient": ["-L", f"//{target}", "-N"],
            "searchsploit": [target],
            "nc": ["-nv", target, "80"],
            "hydra": ["-l", "admin", "-P", "/usr/share/wordlists/rockyou.txt", target, "ssh"],
            "ssh": [f"root@{target}", "id"],
            "curl": ["-v", f"http://{target}/"],
            "dig": [target, "any"],
            "sqlmap": ["-u", f"http://{target}/", "--batch"]
        }
        return defaults.get(tool, [target])

    def executor_agent_execute(self, instruction: str, target: str) -> dict:
        """
        Executor model executes a tool based on instructions.

        Args:
            instruction: What to execute
            target: Target IP address

        Returns:
            Execution plan with tool and arguments
        """
        prompt = f"""Execute this task on target {target}:

{instruction}

Call the appropriate tool function with correct arguments. Ensure the target IP is included."""

        self.executor_history.append({"role": "user", "content": prompt})

        # Trim history if needed
        self.executor_history = self._trim_history(
            self.executor_history,
            self.config["max_history_length"]
        )

        try:
            response = ollama.chat(
                model=self.executor_model,
                messages=[
                    {"role": "system", "content": self.executor_prompt}
                ] + self.executor_history,
                tools=self.tools.get_tool_definitions(),
                options={
                    "temperature": self.config.get("temperature", 0.3),
                    "num_predict": 500
                }
            )

            message = response['message']

            if message.get('tool_calls'):
                tool_call = message['tool_calls'][0]
                tool_name = tool_call['function']['name']
                tool_args = tool_call['function']['arguments']

                args = tool_args.get('args', [])

                # Validate tool
                if tool_name not in self.VALID_TOOLS:
                    self.logger.warning(f"Invalid tool: {tool_name}, falling back to inference")
                    tool_name = self._infer_tool_from_instruction(instruction)
                    args = self._get_default_args(tool_name, target)

                self.executor_history.append({
                    "role": "assistant",
                    "content": message.get('content', ''),
                    "tool_calls": message.get('tool_calls')
                })

                return {
                    "tool": tool_name,
                    "args": args,
                    "explanation": f"Function call: {tool_name}"
                }
            else:
                # Fallback: infer from instruction
                tool = self._infer_tool_from_instruction(instruction)
                return {
                    "tool": tool,
                    "args": self._get_default_args(tool, target),
                    "explanation": "Fallback inference"
                }

        except Exception as e:
            self.logger.error(f"Executor agent error: {e}")
            tool = self._infer_tool_from_instruction(instruction)
            return {
                "tool": tool,
                "args": self._get_default_args(tool, target),
                "explanation": f"Error fallback: {str(e)}"
            }

    def reasoning_agent_analyze(self, execution_result: str, tool_used: str, iteration: int) -> dict:
        """
        Reasoning model analyzes execution results and decides next action.

        Args:
            execution_result: Output from the last tool execution
            tool_used: Name of the tool that was just executed
            iteration: Current iteration number

        Returns:
            Strategic decision with next action
        """
        state_summary = self._build_enumeration_state()
        key_info = self._extract_key_info(execution_result, tool_used)

        prompt = f"""ITERATION {iteration} ANALYSIS

TARGET: {self.target}

LAST TOOL EXECUTED: {tool_used}

KEY FINDINGS:
{key_info}

CURRENT ENUMERATION STATE:
{state_summary}

Based on this information, determine the SINGLE most logical next step.

Remember:
- Don't repeat commands that have already been run
- Match tools to their appropriate services
- If files are visible, download them
- If files are downloaded, read them with cat
- Look for flags, credentials, and sensitive data

Respond with valid JSON only."""

        self.reasoning_history.append({"role": "user", "content": prompt})

        # Trim history if needed
        self.reasoning_history = self._trim_history(
            self.reasoning_history,
            self.config["max_history_length"]
        )

        try:
            response = ollama.chat(
                model=self.reasoning_model,
                messages=[
                    {"role": "system", "content": self.reasoning_prompt}
                ] + self.reasoning_history,
                format="json",
                options={
                    "temperature": self.config.get("temperature", 0.3),
                    "num_predict": 500
                }
            )

            content = response['message']['content']
            self.reasoning_history.append({"role": "assistant", "content": content})

            # Parse JSON response
            decision = self._parse_json_response(content)

            if not decision or "next_step" not in decision:
                raise ValueError("Invalid decision structure")

            # Validate and correct tool choice if needed
            next_tool = decision.get("next_step", "")
            target_info = decision.get("target", "")

            if next_tool not in self.VALID_TOOLS and next_tool not in ["complete", "error"]:
                self.logger.warning(f"Invalid tool suggested: {next_tool}")
                decision = self._create_fallback_decision(tool_used, execution_result)
            else:
                # Correct tool-service mismatches
                corrected_tool, correction_reason = self._correct_tool_choice(next_tool, target_info)
                if corrected_tool != next_tool:
                    decision["next_step"] = corrected_tool
                    decision["rationale"] = correction_reason or decision.get("rationale", "")

            return decision

        except json.JSONDecodeError as e:
            self.logger.warning(f"JSON parse error: {e}")
            return self._create_fallback_decision(tool_used, execution_result)

        except Exception as e:
            self.logger.error(f"Reasoning agent error: {e}")
            return self._create_fallback_decision(tool_used, execution_result)

    def _parse_json_response(self, content: str) -> Optional[dict]:
        """Robustly parse JSON from model response"""
        content = content.strip()

        # Remove markdown code blocks
        if "```json" in content:
            content = content.split("```json")[1].split("```")[0]
        elif "```" in content:
            parts = content.split("```")
            if len(parts) >= 2:
                content = parts[1]

        # Find JSON object
        start_idx = content.find('{')
        end_idx = content.rfind('}')

        if start_idx == -1 or end_idx == -1:
            return None

        json_str = content[start_idx:end_idx + 1]

        # Try to parse
        try:
            return json.loads(json_str)
        except json.JSONDecodeError:
            # Try to fix common issues
            json_str = json_str.replace("'", '"')  # Single to double quotes
            json_str = re.sub(r',\s*}', '}', json_str)  # Trailing commas
            json_str = re.sub(r',\s*]', ']', json_str)  # Trailing commas in arrays

            try:
                return json.loads(json_str)
            except json.JSONDecodeError:
                return None

    def execute_tool(self, tool_name: str, arguments: list) -> str:
        """Execute the actual pentesting tool"""
        tool_map = {
            "nmap": self.tools.nmap,
            "ftp": self.tools.ftp,
            "cat": self.tools.cat,
            "gobuster": self.tools.gobuster,
            "whatweb": self.tools.whatweb,
            "nikto": self.tools.nikto,
            "enum4linux": self.tools.enum4linux,
            "smbclient": self.tools.smbclient,
            "searchsploit": self.tools.searchsploit,
            "nc": self.tools.nc,
            "hydra": self.tools.hydra,
            "ssh": self.tools.ssh,
            "curl": self.tools.curl,
            "dig": self.tools.dig,
            "sqlmap": self.tools.sqlmap
        }

        if tool_name not in tool_map:
            error_msg = f"Unknown tool: {tool_name}"
            self.logger.error(error_msg)
            return f"Error: {error_msg}"

        try:
            self.logger.info(f"Executing: {tool_name} with args: {arguments}")
            result = tool_map[tool_name](args=arguments)

            # Track downloaded files
            if tool_name == "ftp" and arguments:
                self._track_ftp_downloads(arguments, result)

            # Check for flags in output
            self._check_for_flags(result)

            # Check for credentials
            self._check_for_credentials(result)

            return result

        except Exception as e:
            error_msg = f"Error executing {tool_name}: {str(e)}"
            self.logger.error(error_msg)
            return error_msg

    def _track_ftp_downloads(self, arguments: list, result: str):
        """Track files downloaded via FTP"""
        if len(arguments) > 1 and isinstance(arguments[1], list):
            for cmd in arguments[1]:
                if "get" in cmd.lower():
                    parts = cmd.split()
                    if len(parts) >= 2:
                        filename = parts[-1]
                        if filename not in self.downloaded_files:
                            self.downloaded_files.append(filename)
                            self.logger.info(f"Downloaded file: {filename}")

    def _check_for_flags(self, output: str):
        """Check output for CTF flags"""
        flag_patterns = [
            r'HTB\{[^}]+\}',
            r'flag\{[^}]+\}',
            r'FLAG\{[^}]+\}',
            r'ctf\{[^}]+\}'
        ]

        for pattern in flag_patterns:
            matches = re.findall(pattern, output, re.IGNORECASE)
            for match in matches:
                finding = {
                    "severity": "CRITICAL",
                    "description": f"FLAG FOUND: {match}",
                    "evidence": match
                }
                if finding not in self.findings:
                    self.findings.append(finding)
                    self.logger.info(f"FLAG FOUND: {match}")
                    print(f"\n{Colors.GREEN}{Colors.BOLD}FLAG FOUND: {match}{Colors.ENDC}\n")

    def _check_for_credentials(self, output: str):
        """Check output for potential credentials"""
        cred_patterns = [
            r'username[:\s]*([^\s]+)',
            r'password[:\s]*([^\s]+)',
            r'user[:\s]*([^\s]+)',
            r'pass[:\s]*([^\s]+)'
        ]

        # Look for common credential formats
        for pattern in cred_patterns:
            matches = re.findall(pattern, output, re.IGNORECASE)
            if matches:
                self.logger.debug(f"Potential credentials found: {matches}")

    def run(self, target: str):
        """
        Run the dual-model autonomous pentesting agent.

        Args:
            target: Target IP address
        """
        self.target = target

        # Banner
        print(f"""
{Colors.CYAN}{'='*80}
   HTB AGENT - Autonomous Penetration Testing
{'='*80}{Colors.ENDC}

{Colors.BOLD}Target:{Colors.ENDC} {target}
{Colors.BOLD}Reasoning Model:{Colors.ENDC} {self.reasoning_model}
{Colors.BOLD}Executor Model:{Colors.ENDC} {self.executor_model}
{Colors.BOLD}Log File:{Colors.ENDC} {self.log_file}

{Colors.CYAN}{'='*80}{Colors.ENDC}
""")

        self.logger.info(f"Starting reconnaissance on {target}")

        max_iterations = self.config["max_iterations"]

        # ITERATION 0: Initial nmap scan
        print(f"\n{Colors.CYAN}{'─'*80}")
        print(f"ITERATION 0: INITIAL RECONNAISSANCE")
        print(f"{'─'*80}{Colors.ENDC}\n")

        print(f"{Colors.GREEN}[EXECUTOR] Starting initial nmap scan{Colors.ENDC}\n")

        execution = self.executor_agent_execute(
            instruction="Perform initial nmap scan with service version detection and default scripts on all common ports",
            target=target
        )

        print(f"{Colors.GREEN}Tool: {execution.get('tool')}")
        print(f"Args: {execution.get('args')}{Colors.ENDC}\n")

        tool = execution.get('tool')
        args = execution.get('args', [])

        result = self.execute_tool(tool, args)

        # Parse discovered services
        if tool == "nmap":
            self.discovered_services = self._parse_services_from_nmap(result)
            self.logger.info(f"Discovered {len(self.discovered_services)} services")

        self.completed_actions.append({
            "iteration": 0,
            "tool": tool,
            "args": args
        })

        # Main loop
        for iteration in range(1, max_iterations + 1):
            print(f"\n{Colors.CYAN}{'─'*80}")
            print(f"ITERATION {iteration}/{max_iterations}")
            print(f"{'─'*80}{Colors.ENDC}\n")

            # Reasoning phase
            print(f"{Colors.BLUE}[REASONING] Analyzing results...{Colors.ENDC}\n")
            decision = self.reasoning_agent_analyze(result, tool, iteration)

            # Check for completion
            if decision.get("status") == "complete":
                print(f"\n{Colors.GREEN}{'='*80}")
                print("RECONNAISSANCE COMPLETE")
                print(f"{'='*80}{Colors.ENDC}\n")
                print(f"Understanding: {decision.get('understanding', 'N/A')}")
                self.logger.info("Reconnaissance complete")
                break

            if decision.get("status") == "error":
                print(f"{Colors.RED}ERROR: {decision.get('understanding', 'Unknown error')}{Colors.ENDC}")
                self.logger.error(f"Reasoning error: {decision.get('understanding')}")
                break

            # Display decision
            print(f"{Colors.BLUE}Understanding: {decision.get('understanding', 'N/A')[:200]}")
            print(f"Next Step: {decision.get('next_step', 'N/A')}")
            print(f"Rationale: {decision.get('rationale', 'N/A')[:200]}")
            print(f"Target: {decision.get('target', 'N/A')}{Colors.ENDC}\n")

            # Execution phase
            print(f"{Colors.GREEN}[EXECUTOR] Preparing command...{Colors.ENDC}\n")

            instruction = f"Execute {decision.get('next_step')} for {decision.get('target')}. {decision.get('rationale', '')}"
            execution = self.executor_agent_execute(instruction, target)

            print(f"{Colors.GREEN}Tool: {execution.get('tool')}")
            print(f"Args: {execution.get('args')}{Colors.ENDC}\n")

            tool = execution.get('tool')
            args = execution.get('args', [])

            if tool and tool not in ["error", "complete"]:
                result = self.execute_tool(tool, args)

                self.completed_actions.append({
                    "iteration": iteration,
                    "tool": tool,
                    "args": args
                })

                # Update services if nmap
                if tool == "nmap" and "open" in result.lower():
                    new_services = self._parse_services_from_nmap(result)
                    for svc in new_services:
                        if svc not in self.discovered_services:
                            self.discovered_services.append(svc)
            else:
                print(f"{Colors.YELLOW}Skipping execution{Colors.ENDC}\n")
                result = "Execution skipped"

        else:
            print(f"\n{Colors.YELLOW}Maximum iterations ({max_iterations}) reached{Colors.ENDC}")
            self.logger.warning("Maximum iterations reached")

        # Summary
        self._print_summary()

    def _print_summary(self):
        """Print execution summary"""
        print(f"""
{Colors.CYAN}{'='*80}
EXECUTION SUMMARY
{'='*80}{Colors.ENDC}

{Colors.BOLD}Statistics:{Colors.ENDC}
  - Total actions: {len(self.completed_actions)}
  - Services found: {len(self.discovered_services)}
  - Files downloaded: {len(self.downloaded_files)}
  - Findings: {len(self.findings)}

{Colors.BOLD}Discovered Services:{Colors.ENDC}""")

        for svc in self.discovered_services:
            print(f"  - {svc['port']}/{svc['protocol']}: {svc['service']} {svc.get('version', '')}")

        if self.downloaded_files:
            print(f"\n{Colors.BOLD}Downloaded Files:{Colors.ENDC}")
            for f in self.downloaded_files:
                print(f"  - {f}")

        if self.findings:
            print(f"\n{Colors.BOLD}Findings:{Colors.ENDC}")
            for finding in self.findings:
                color = Colors.RED if finding['severity'] == 'CRITICAL' else Colors.YELLOW
                print(f"  {color}[{finding['severity']}] {finding['description']}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}Log File:{Colors.ENDC} {self.log_file}")
        print(f"{Colors.CYAN}{'='*80}{Colors.ENDC}\n")

        self.logger.info(f"Summary: {len(self.completed_actions)} actions, {len(self.discovered_services)} services, {len(self.findings)} findings")


def main():
    """Main entry point"""
    import sys
    import argparse

    parser = argparse.ArgumentParser(
        description="HTB Agent - Autonomous Penetration Testing Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py 10.10.10.5
  python main.py 10.10.10.5 --reasoning-model deepseek-r1:7b --executor-model llama3.2
  python main.py 10.10.10.5 --max-iterations 50
        """
    )

    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--reasoning-model", "-r", default="deepseek-r1:7b",
                        help="Model for strategic reasoning (default: deepseek-r1:7b)")
    parser.add_argument("--executor-model", "-e", default="llama3.2",
                        help="Model for tool execution (default: llama3.2)")
    parser.add_argument("--max-iterations", "-m", type=int, default=30,
                        help="Maximum iterations (default: 30)")
    parser.add_argument("--results-dir", "-o", default="/results",
                        help="Directory for results and logs (default: /results)")

    args = parser.parse_args()

    # Validate target IP
    target = args.target
    parts = target.split('.')
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        print(f"{Colors.RED}ERROR: Invalid IP address format: {target}{Colors.ENDC}")
        sys.exit(1)

    # Create configuration
    config = {
        "max_iterations": args.max_iterations,
        "results_dir": args.results_dir
    }

    # Create and run agent
    agent = HTBAgent(
        reasoning_model=args.reasoning_model,
        executor_model=args.executor_model,
        config=config
    )

    try:
        agent.run(target)
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Interrupted by user{Colors.ENDC}")
        agent._print_summary()
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.RED}Fatal error: {e}{Colors.ENDC}")
        logging.exception("Fatal error")
        sys.exit(1)


if __name__ == "__main__":
    main()
