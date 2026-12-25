import json
from pathlib import Path
from urllib.parse import urlparse


MAX_CONFIG_SIZE = 2 * 1024 * 1024

MCP_RULES = {
    "MCP001": {
        "name": "Hardcoded Credentials",
        "severity": "HIGH",
        "description": "Environment configuration may contain hardcoded credentials."
    },
    "MCP002": {
        "name": "Risky Command Execution",
        "severity": "HIGH",
        "description": "The server command uses a potentially risky execution pattern."
    },
    "MCP003": {
        "name": "Suspicious Command Arguments",
        "severity": "HIGH",
        "description": "Command arguments contain a potentially dangerous pattern."
    },
    "MCP004": {
        "name": "Remote Server Configuration",
        "severity": "MEDIUM",
        "description": "The configuration references a remote server or endpoint."
    },
    "MCP005": {
        "name": "Invalid MCP Configuration",
        "severity": "MEDIUM",
        "description": "The configuration is invalid or has an unexpected structure."
    }
}

SECRET_KEYWORDS = (
    "api_key",
    "apikey",
    "access_token",
    "secret_key",
    "password",
    "client_secret"
)

RISKY_COMMANDS = {
    "bash",
    "sh",
    "cmd",
    "powershell",
    "pwsh"
}

SUSPICIOUS_ARGUMENTS = (
    "curl ",
    "wget ",
    "invoke-webrequest",
    "downloadstring",
    "encodedcommand"
)


def _finding(rule_id, location):
    rule = MCP_RULES[rule_id]

    return {
        "rule_id": rule_id,
        "name": rule["name"],
        "severity": rule["severity"],
        "description": rule["description"],
        "location": location
    }


def _inspect_server(name, config):
    findings = []

    if not isinstance(config, dict):
        return [_finding("MCP005", name)]

    command = config.get("command")

    if "command" in config and not isinstance(command, str):
        findings.append(_finding("MCP005", f"{name}.command"))
    elif isinstance(command, str):
        command_name = Path(command.replace("\\\\", "/")).name.lower()

        if command_name in RISKY_COMMANDS:
            findings.append(_finding("MCP002", f"{name}.command"))

    arguments = config.get("args", [])

    if not isinstance(arguments, list):
        findings.append(_finding("MCP005", f"{name}.args"))
    else:
        for index, argument in enumerate(arguments):
            if not isinstance(argument, str):
                findings.append(
                    _finding("MCP005", f"{name}.args[{index}]")
                )
                continue

            lowered = argument.lower()

            if any(pattern in lowered for pattern in SUSPICIOUS_ARGUMENTS):
                findings.append(
                    _finding("MCP003", f"{name}.args[{index}]")
                )

    environment = config.get("env", {})

    if not isinstance(environment, dict):
        findings.append(_finding("MCP005", f"{name}.env"))
    else:
        for key, value in environment.items():
            if not isinstance(key, str) or not isinstance(value, str):
                findings.append(
                    _finding("MCP005", f"{name}.env")
                )
                continue

            key_lower = key.lower()

            if (
                any(keyword in key_lower for keyword in SECRET_KEYWORDS)
                and value.strip()
            ):
                findings.append(
                    _finding("MCP001", f"{name}.env.{key}")
                )

    for key in ("url", "endpoint"):
        value = config.get(key)

        if key in config and not isinstance(value, str):
            findings.append(_finding("MCP005", f"{name}.{key}"))
            continue

        if isinstance(value, str):
            parsed_url = urlparse(value)

            if parsed_url.scheme in ("http", "https") and parsed_url.netloc:
                findings.append(
                    _finding("MCP004", f"{name}.{key}")
                )

    return findings

    findings = []

    if not isinstance(config, dict):
        return [_finding("MCP005", name)]

    command = config.get("command")

    if isinstance(command, str):
        command_name = Path(command.replace("\\\\", "/")).name.lower()

        if command_name in RISKY_COMMANDS:
            findings.append(
                _finding("MCP002", f"{name}.command")
            )

    arguments = config.get("args", [])

    if isinstance(arguments, list):
        for index, argument in enumerate(arguments):
            if not isinstance(argument, str):
                continue

            lowered = argument.lower()

            if any(pattern in lowered for pattern in SUSPICIOUS_ARGUMENTS):
                findings.append(
                    _finding("MCP003", f"{name}.args[{index}]")
                )

    environment = config.get("env", {})

    if isinstance(environment, dict):
        for key, value in environment.items():
            key_lower = str(key).lower()

            if (
                any(keyword in key_lower for keyword in SECRET_KEYWORDS)
                and isinstance(value, str)
                and value.strip()
            ):
                findings.append(
                    _finding("MCP001", f"{name}.env.{key}")
                )

    for key in ("url", "endpoint"):
        value = config.get(key)

        if isinstance(value, str):
            parsed = urlparse(value)

            if parsed.scheme in ("http", "https") and parsed.netloc:
                findings.append(
                    _finding("MCP004", f"{name}.{key}")
                )

    return findings


def scan_mcp_text(content):
    if isinstance(content, str) and content.startswith("\ufeff"):
        content = content[1:]
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return [_finding("MCP005", "root")]

    if not isinstance(data, dict):
        return [_finding("MCP005", "root")]

    servers = data.get("mcpServers")

    if not isinstance(servers, dict) or not servers:
        return [_finding("MCP005", "mcpServers")]

    findings = []

    for name, config in servers.items():
        findings.extend(_inspect_server(str(name), config))

    return findings


def scan_mcp_file(file_path):
    path = Path(file_path)

    if path.is_symlink():
        raise ValueError("Symbolic links are not supported.")

    if not path.exists() or not path.is_file():
        raise ValueError("Configuration file does not exist.")

    if path.suffix.lower() != ".json":
        raise ValueError("Only JSON MCP configuration files are supported.")

    if path.stat().st_size > MAX_CONFIG_SIZE:
        raise ValueError("Configuration exceeds the 2 MB size limit.")

    content = path.read_text(encoding="utf-8-sig")
    findings = scan_mcp_text(content)

    if any(item["severity"] == "HIGH" for item in findings):
        risk_level = "HIGH"
    elif findings:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "file_name": path.name,
        "findings": findings,
        "total_findings": len(findings),
        "risk_level": risk_level
    }
