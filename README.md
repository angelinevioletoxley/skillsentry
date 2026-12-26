
# 🛡️ SkillSentry

### AI Agent Supply Chain Security Scanner for Skills and MCP Configurations

SkillSentry is a lightweight security scanner designed to inspect AI agent Skills, source files, and Model Context Protocol (MCP) configurations for potentially suspicious patterns.

It helps developers identify potentially risky code and configuration patterns before integrating third-party AI agent components.

**Core security principle: Files are analyzed, never executed.**

## Features

- **Python and text scanning:** Detects suspicious code and configuration patterns using static analysis.
- **MCP configuration scanning:** Inspects MCP server configurations in JSON format.
- **SHA-256 fingerprinting:** Generates file fingerprints for identification and integrity review.
- **Risk classification:** Categorizes findings as LOW, MEDIUM, or HIGH.
- **Streamlit dashboard:** Uploads and inspects multiple supported files.
- **Input validation:** Rejects invalid configurations, unsupported structures, and oversized files.
- **Automated testing:** Includes regression tests for scanner behavior and input validation.

## Detection Rules

### General Scanner

| Rule ID | Description | Severity |
|---|---|---|
| SS001 | Dynamic code execution | HIGH |
| SS002 | Shell command execution | HIGH |
| SS003 | Credential access | HIGH |
| SS004 | Environment variable access | MEDIUM |
| SS005 | Prompt injection patterns | HIGH |
| SS006 | External data transfer | MEDIUM |

### MCP Scanner

| Rule ID | Description | Severity |
|---|---|---|
| MCP001 | Hardcoded credentials | HIGH |
| MCP002 | Risky command execution | HIGH |
| MCP003 | Suspicious command arguments | HIGH |
| MCP004 | Remote server configuration | MEDIUM |
| MCP005 | Invalid MCP configuration | MEDIUM |

Detection rules use heuristic pattern matching. A finding is an indicator for further investigation, not proof of malicious behavior.

## Project Structure

```text
skillsentry/
├── app.py
├── requirements.txt
├── README.md
├── LICENSE
│
├── src/
│   └── skillsentry/
│       ├── __init__.py
│       ├── fingerprint.py
│       ├── scanner.py
│       └── mcp_scanner.py
│
├── tests/
│   ├── test_fingerprint.py
│   ├── test_scanner.py
│   └── test_mcp_scanner.py
│
├── samples/
│   ├── safe_mcp.json
│   ├── suspicious_mcp.json
│   ├── safe_test.py
│   └── suspicious_test.py
│
└── docs/
    └── MCP-SECURITY-AUDIT.md
```

## Requirements

- Python 3.12 or later
- pip

## Installation

Clone the repository:

```bash
git clone https://github.com/angelinevioletoxley/skillsentry.git
cd skillsentry
```

Create a virtual environment:

**Windows PowerShell:**

```powershell
python -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run the Dashboard

**Windows PowerShell:**

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```

**macOS / Linux:**

```bash
streamlit run app.py
```

Open the local URL displayed by Streamlit in your browser.

The dashboard supports multiple file uploads and routes JSON configurations to the MCP scanner.

The maximum supported file size is 2 MB.

## Run Tests

**Windows PowerShell:**

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**macOS / Linux:**

```bash
python -m unittest discover -s tests -v
```

## Test Results

The current regression test suite has produced the following verified results:

- 26 regression tests passed.
- 0 failures.
- 0 errors.

Five manual security scenarios were also tested, covering safe configurations, suspicious command execution, hardcoded credential indicators, and remote endpoint detection.

### Example MCP Scan Results

The suspicious MCP sample produced:

| Detection Rule | Findings |
|---|---:|
| MCP002 — Risky Command Execution | 1 |
| MCP003 — Suspicious Command Arguments | 2 |
| MCP001 — Hardcoded Credentials | 1 |
| MCP004 — Remote Server Configuration | 1 |
| **Total** | **5** |

**Overall risk: HIGH**

The safe local MCP sample produced zero findings in the tested scenario.

These results represent the tested samples and are not a guarantee that all malicious configurations will be detected.

## Security Design

SkillSentry follows several security principles:

- Inspected files are treated as data.
- Uploaded files are never executed.
- The scanner does not make network requests to inspected endpoints.
- File uploads are limited to 2 MB.
- SHA-256 fingerprints support file identification and integrity review.
- Invalid and unsupported MCP configurations are rejected.

## Limitations

SkillSentry uses static analysis and heuristic pattern matching. Its findings are indicators for further investigation, not definitive proof of malicious behavior.

SkillSentry is an initial security review tool, not a complete security certification solution.

It does not replace:

- Manual security assessments.
- Runtime sandboxing.
- Dependency and vulnerability analysis.
- Comprehensive MCP protocol security validation.

False positives and false negatives are possible.

## Security Audit

See [MCP Security Audit Report](docs/MCP-SECURITY-AUDIT.md) for detailed information about:

- MCP detection rules.
- Regression testing.
- Manual security scenarios.
- Dashboard integration verification.
- Detailed finding rendering.
- Security design and known limitations.

## Project Status

**MVP implementation and initial security validation completed.**

Further improvements may include broader MCP schema validation, additional detection rules, and expanded test coverage.

---

**SkillSentry — Analyze AI agent configurations before trusting them.**
