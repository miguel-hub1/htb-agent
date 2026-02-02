# CLAUDE.md - HTB Pentesting Agent

This document provides essential context for AI assistants working on this codebase.

## Project Overview

**HTB Pentesting Agent** is an autonomous penetration testing agent that uses local LLM models (Ollama) to orchestrate penetration testing tools for HackTheBox competitions and authorized security testing.

**Core Innovation:** Dual-model architecture where a "Reasoning Model" (deepseek-r1:7b) makes strategic decisions and an "Executor Model" (llama3.2) translates decisions into precise tool commands via function calling.

## Repository Structure

```
htb-agent/
├── agent/                    # Main application code
│   ├── main.py              # HTBAgent class - dual-model orchestration (646 lines)
│   ├── tools.py             # PentestingTools wrapper class (440 lines)
│   └── pyproject.toml       # Python dependencies (uv package manager)
├── docker-compose.yml       # Service orchestration (ollama + agent)
├── Dockerfile.agent         # Kali Linux base with pentesting tools
├── README.md                # User documentation
└── results/                 # Logs and results (gitignored)
```

## Quick Reference Commands

```bash
# Build and start services
docker-compose build agent
docker-compose up -d

# Download required models
docker exec -it ollama ollama pull deepseek-r1:7b
docker exec -it ollama ollama pull llama3.2

# Run the agent
docker exec -it htb-agent uv run main.py <target_ip>

# Enter container for debugging
docker exec -it htb-agent bash

# Add Python dependencies
docker exec -it htb-agent uv add <package-name>

# View logs
docker logs -f htb-agent
docker logs -f ollama
```

## Architecture

### Dual-Model Pattern

The agent uses two specialized LLM models working in concert:

1. **Reasoning Model** (`deepseek-r1:7b`): Strategic thinking
   - Analyzes tool outputs
   - Determines next logical enumeration step
   - Returns structured JSON decisions
   - Validates tool-service matching

2. **Executor Model** (`llama3.2`): Tactical execution
   - Receives strategic instructions
   - Uses function calling to invoke tools
   - Returns tool name + arguments
   - Has access to `get_tool_definitions()`

### Execution Flow

```
User Input → HTBAgent.run(target)
         → Iteration 0: Initial nmap scan (Executor)
         → Parse open ports → Update discovered_services

         Main Loop (max 25 iterations):
         ├── REASONING: Analyze results → JSON decision
         ├── Check completion/error status
         ├── EXECUTOR: Translate to tool command
         └── EXECUTE: Run actual tool → Loop back

         → Print execution summary
```

### State Management

The `HTBAgent` class tracks:
- `discovered_services: List[str]` - Open ports/services found
- `findings: List[str]` - Notable discoveries
- `completed_actions: List[Dict]` - Audit trail with iteration, tool, args
- `downloaded_files: List[str]` - Files retrieved via FTP/SMB
- `reasoning_history: List[Dict]` - Conversation with reasoning model
- `executor_history: List[Dict]` - Conversation with executor model

## Key Files

### agent/main.py

**Class: `HTBAgent`**
- `__init__(reasoning_model, executor_model)` - Initialize dual-model agent
- `run(target: str)` - Main execution loop (25 max iterations)
- `reasoning_agent_analyze(result, tool, iteration)` - Strategic analysis
- `executor_agent_execute(instruction, target)` - Tool command generation
- `execute_tool(tool_name, arguments)` - Actual tool execution
- `_build_enumeration_state()` - State summary for context
- `_extract_key_info(output, tool)` - Parse tool output for findings
- `_create_fallback_decision(tool, output)` - Fallback when LLM fails
- `_infer_tool_from_instruction(instruction)` - Text-to-tool mapping
- `_get_default_args(tool, target)` - Default arguments per tool

### agent/tools.py

**Class: `PentestingTools`**
- `run_command(command, stream_output)` - Base subprocess execution
- `nmap(args)`, `gobuster(args)`, `whatweb(args)`, `nikto(args)` - Web tools
- `ftp(args)` - FTP with heredoc batch mode
- `enum4linux(args)`, `smbclient(args)` - SMB enumeration
- `searchsploit(args)`, `hydra(args)` - Exploit/password tools
- `nc(args)`, `cat(args)` - Utility tools
- `get_tool_definitions()` - Tool schemas for LLM function calling

## Code Conventions

### Python Style
- Snake_case for methods and variables
- Descriptive function names
- Type hints for function signatures
- Docstrings with Args/Returns for public methods

### Tool-to-Service Rules (Critical)
These rules are enforced in both prompts and code validation:

| Tool | Valid Services | Ports |
|------|---------------|-------|
| `enum4linux`, `smbclient` | SMB only | 445, 139 |
| `ftp` | FTP only | 21 |
| `gobuster`, `whatweb`, `nikto` | HTTP/HTTPS only | 80, 443, 8080, 8443 |
| `nmap` | All services | Any |
| `searchsploit` | Post-enumeration | N/A |

### Output Colors (ANSI)
```python
Colors.BLUE   # Reasoning model output
Colors.GREEN  # Executor model output
Colors.YELLOW # Warnings
Colors.RED    # Errors
```

### JSON Response Format (Reasoning Model)
```json
{
  "understanding": "Brief summary of current state",
  "next_step": "exact_tool_name",
  "rationale": "One sentence why this tool",
  "target": "service:21 or file:flag.txt",
  "status": "continue|complete|error"
}
```

## Adding New Tools

1. **Add method to `PentestingTools`** (tools.py):
```python
def new_tool(self, args: list) -> str:
    """Description of what the tool does"""
    command = ["tool-name"] + args
    print(f"Running: {' '.join(command)}\n")
    result = self.run_command(command, stream_output=True)
    return result["output"] if result["success"] else f"Error: {result['error']}"
```

2. **Add to `get_tool_definitions()`** (tools.py):
```python
{
    "type": "function",
    "function": {
        "name": "new_tool",
        "description": "Detailed description with usage examples and constraints",
        "parameters": {
            "type": "object",
            "properties": {
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Tool arguments"
                }
            },
            "required": ["args"]
        }
    }
}
```

3. **Add to `execute_tool()` mapping** (main.py:477):
```python
tool_map = {
    # ... existing tools ...
    "new_tool": self.tools.new_tool,
}
```

4. **Update system prompts** if service-specific restrictions apply.

5. **Install tool in Dockerfile.agent** if not already present.

## Docker Configuration

### Services
- **ollama**: LLM inference server (port 11434)
- **agent**: Kali Linux container with pentesting tools

### Network
- `htb-network` bridge for inter-service communication
- `OLLAMA_HOST=http://ollama:11434` environment variable

### Capabilities
- `NET_ADMIN`, `NET_RAW` for network scanning tools

### Installed Tools (Dockerfile)
nmap, gobuster, dirb, nikto, sqlmap, whatweb, enum4linux, smbclient, ftp, exploitdb, hydra, netcat, wget, git, wordlists, seclists

## Dependencies

Python (via uv):
- `ollama>=0.4.0` - LLM API client
- `requests>=2.31.0` - HTTP operations
- `python-nmap>=0.7.1` - Nmap result parsing

## Common Patterns

### Error Handling
- JSON parsing with markdown artifact removal
- Retry logic for malformed LLM responses
- Fallback decisions when models fail
- Tool-service validation with auto-correction

### FTP Batch Commands
Uses heredoc syntax for multi-command FTP sessions:
```python
heredoc_command = f"ftp -n {host} << 'EOF'\n{script}\nEOF"
result = self.run_command(["bash", "-c", heredoc_command])
```

### Real-time Output Streaming
```python
process = subprocess.Popen(command, stdout=subprocess.PIPE, ...)
for line in process.stdout:
    print(line, end='')  # Stream to terminal
    stdout_lines.append(line)  # Capture for LLM
```

## Security Considerations

- This tool is for **authorized security testing only**
- Only scan systems you have explicit permission to test
- Use in controlled environments (HackTheBox, personal labs)
- Follow responsible disclosure practices
- Comply with local laws and regulations

## Testing

No automated test suite exists. Manual testing:
```bash
# Test with nmap's public target
docker exec -it htb-agent uv run main.py 45.33.32.156  # scanme.nmap.org

# Validate IP format checking
docker exec -it htb-agent uv run main.py invalid-ip  # Should fail
```

## Troubleshooting

### Model not found
```bash
docker exec -it ollama ollama list  # Check available models
docker exec -it ollama ollama pull <model-name>
```

### Port 11434 in use
Stop local Ollama: `sudo systemctl stop ollama`

### Container exits
Check logs: `docker logs htb-agent`

### Tools not working
Enter container and test: `docker exec -it htb-agent bash`
