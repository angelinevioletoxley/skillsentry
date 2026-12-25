\# 🛡️ SkillSentry



\### AI Agent Supply Chain Security Scanner



SkillSentry is a lightweight security scanner designed to inspect AI agent Skills and Model Context Protocol (MCP) configurations for potentially suspicious patterns.



It helps developers identify configuration risks and review potentially dangerous behaviors before integrating third-party AI agent components.



\*\*Security principle: Files are analyzed, never executed.\*\*



\## Features



\- \*\*Python and text scanning:\*\* Detects suspicious code and configuration patterns.

\- \*\*MCP configuration scanning:\*\* Inspects MCP server configurations in JSON format.

\- \*\*Security fingerprinting:\*\* Generates SHA-256 file fingerprints.

\- \*\*Risk classification:\*\* Reports LOW, MEDIUM, and HIGH risk levels.

\- \*\*Streamlit dashboard:\*\* Upload and inspect multiple supported files.

\- \*\*Input validation:\*\* Rejects invalid configurations, unsupported structures, and oversized files.

\- \*\*Unit testing:\*\* Includes regression tests for scanner behavior and validation.



\## Detection Rules



\### General Scanner



| Rule | Description | Severity |

|---|---|---|

| SS001 | Dynamic code execution | HIGH |

| SS002 | Shell command execution | HIGH |

| SS003 | Credential access | HIGH |

| SS004 | Environment variable access | MEDIUM |

| SS005 | Prompt injection patterns | HIGH |

| SS006 | External data transfer | MEDIUM |



\### MCP Scanner



| Rule | Description | Severity |

|---|---|---|

| MCP001 | Hardcoded credentials | HIGH |

| MCP002 | Risky command execution | HIGH |

| MCP003 | Suspicious command arguments | HIGH |

| MCP004 | Remote server configuration | MEDIUM |

| MCP005 | Invalid MCP configuration | MEDIUM |



\## Project Structure



```text

skillsentry/

├── app.py

├── requirements.txt

├── README.md

├── LICENSE

├── src/

│   └── skillsentry/

│       ├── \_\_init\_\_.py

│       ├── fingerprint.py

│       ├── scanner.py

│       └── mcp\_scanner.py

├── tests/

│   ├── test\_fingerprint.py

│   ├── test\_scanner.py

│   └── test\_mcp\_scanner.py

├── samples/

│   ├── safe\_mcp.json

│   ├── suspicious\_mcp.json

│   ├── safe\_test.py

│   └── suspicious\_test.py

└── docs/

&#x20;   └── MCP-SECURITY-AUDIT.md

```



\## Installation



Requirements:

\- Python 3.12 or later

\- pip



Clone the repository:



```bash

git clone <YOUR\_GITHUB\_REPOSITORY\_URL>

cd skillsentry

```



Create a virtual environment:



```bash

python -m venv .venv

```



Install dependencies:



```bash

python -m pip install -r requirements.txt

```



\## Run the Dashboard



```bash

python -m streamlit run app.py

```



Open the local URL displayed by Streamlit in your browser.



The dashboard supports multiple file uploads and routes JSON configurations to the MCP scanner.



\## Run Tests



```bash

python -m unittest discover -s tests -v

```



\### Current Test Results



\- 26 regression tests passed.

\- 0 failures.

\- 0 errors.



Manual security validation covered five scenarios, including safe local configurations, suspicious command execution, hardcoded credential indicators, and remote endpoint detection.



\## Example Results



The suspicious MCP sample produced:



| Detection | Result |

|---|---:|

| MCP002 | 1 finding |

| MCP003 | 2 findings |

| MCP001 | 1 finding |

| MCP004 | 1 finding |

| Total | 5 findings |



Overall risk: \*\*HIGH\*\*



The safe local MCP sample produced zero findings in the tested scenario.



\## Security Design



\- Files are analyzed as text and JSON data.

\- Uploaded files are not executed.

\- The scanner does not make network requests to inspected endpoints.

\- File size is limited to 2 MB.

\- SHA-256 fingerprints support file identification and integrity review.



\## Limitations



SkillSentry uses heuristic pattern matching. Its findings are indicators for further investigation, not proof of malicious behavior.



It is not a complete security certification tool and does not replace:

\- Manual security assessments.

\- Runtime sandboxing.

\- Dependency and vulnerability analysis.

\- Full MCP protocol security validation.



False positives and false negatives are possible.



\## Security Audit



See \[MCP Security Audit](docs/MCP-SECURITY-AUDIT.md) for test results, validation scenarios, and known limitations.



\## Project Status



MVP implementation and initial regression testing completed.



Further improvements may include broader MCP schema validation, additional detection rules, and expanded test coverage.



\---



\*\*SkillSentry — Analyze AI agent configurations before trusting them.\*\*
