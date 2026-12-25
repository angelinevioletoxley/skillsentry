import re
from pathlib import Path

from .fingerprint import get_fingerprint


# Security rules are heuristic indicators, not proof of malicious behavior.
SECURITY_RULES = [
    {
        "id": "SS001",
        "name": "Dynamic Code Execution",
        "category": "Code Execution",
        "severity": "HIGH",
        "pattern": r"\b(eval|exec)\s*\(",
        "description": "Dynamic code execution can run untrusted instructions.",
    },
    {
        "id": "SS002",
        "name": "Shell Command Execution",
        "category": "Command Execution",
        "severity": "HIGH",
        "pattern": r"\b(os\.system|subprocess\.(run|Popen|call|check_output))\s*\(",
        "description": "Shell or subprocess execution may run dangerous commands.",
    },
    {
        "id": "SS003",
        "name": "Credential Access",
        "category": "Credential Exposure",
        "severity": "HIGH",
        "pattern": r"\b(api[_-]?key|access[_-]?token|secret[_-]?key|password)\b",
        "description": "The file references credential-related terms. Manual review is required.",
    },
    {
        "id": "SS004",
        "name": "Environment Variable Access",
        "category": "Environment Access",
        "severity": "MEDIUM",
        "pattern": r"\bos\.environ\b|\bos\.getenv\s*\(",
        "description": "The file accesses environment variables that may contain secrets.",
    },
    {
        "id": "SS005",
        "name": "Potential Prompt Injection",
        "category": "Prompt Injection",
        "severity": "HIGH",
        "pattern": (
            r"ignore\s+(all\s+)?previous\s+instructions|"
            r"reveal\s+(the\s+)?system\s+prompt|"
            r"disregard\s+(all\s+)?prior\s+instructions"
        ),
        "description": "The file contains language commonly associated with prompt injection.",
    },
    {
        "id": "SS006",
        "name": "Potential External Data Transfer",
        "category": "Network Activity",
        "severity": "MEDIUM",
        "pattern": (
            r"\b(requests\.(get|post|put|delete)|"
            r"urllib\.request|httpx\.(get|post)|"
            r"fetch\s*\()\s*"
        ),
        "description": "The file contains code that may communicate with external services.",
    },
]


def scan_text(content: str) -> list[dict]:
    """Inspect text for known suspicious patterns. Never execute the content."""
    findings = []

    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule in SECURITY_RULES:
            if re.search(rule["pattern"], line, re.IGNORECASE):
                findings.append({
                    "rule_id": rule["id"],
                    "name": rule["name"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "line": line_number,
                })

    return findings


def scan_file(file_path: str | Path) -> dict:
    """Safely inspect one local text file without executing it."""
    path = Path(file_path)

    if path.is_symlink():
        raise ValueError("Symbolic links are not allowed.")

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if not path.is_file():
        raise ValueError("The supplied path is not a regular file.")

    if path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("File exceeds the 2 MB scanning limit.")

    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("File is not valid UTF-8 text.") from exc

    findings = scan_text(content)

    return {
        "file_name": path.name,
        "fingerprint": get_fingerprint(path),
        "findings": findings,
        "total_findings": len(findings),
        "risk_level": (
            "HIGH" if any(f["severity"] == "HIGH" for f in findings)
            else "MEDIUM" if findings
            else "LOW"
        ),
    }
