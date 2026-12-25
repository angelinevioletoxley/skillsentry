# SkillSentry — MCP Security Audit Report



**Project:** SkillSentry

**Audit Date:** December 25, 2026

**Audit Scope:** MCP Configuration Scanner, General Security Scanner, File Fingerprinting, and Streamlit Dashboard

**Status:** Initial MVP security validation completed.



---



## 1. Executive Summary



SkillSentry is a lightweight security scanner designed to inspect AI agent Skills and Model Context Protocol (MCP) configurations for potentially suspicious patterns.



The scanner uses static analysis and heuristic detection rules to identify potentially risky configurations.



**Security principle: Files are analyzed, never executed.**



The MCP scanner passed 26 regression tests and five manually executed security scenarios.



Dashboard integration, file routing, risk metrics, and detailed finding rendering were successfully verified.



The scanner is suitable as a preliminary configuration security review tool. It should not be treated as a complete security certification or a replacement for manual security assessment.



---



## 2. MCP Detection Rules



| Rule ID | Detection | Severity |

|---|---|---|

| MCP001 | Hardcoded Credentials | HIGH |

| MCP002 | Risky Command Execution | HIGH |

| MCP003 | Suspicious Command Arguments | HIGH |

| MCP004 | Remote Server Configuration | MEDIUM |

| MCP005 | Invalid MCP Configuration | MEDIUM |



### Validation Scope



The scanner validates:

- MCP JSON parsing.

- Required `mcpServers` structure.

- Server configuration data types.

- Command and argument structures.

- Environment variable structures.

- URL and endpoint formats.

- Potentially suspicious credentials and command patterns.



Invalid configuration types are rejected or reported through MCP005.



---



## 3. Regression Testing



The automated regression suite was executed using Python unittest.



**Result: 26 tests passed, 0 failures, 0 errors.**



| Test Category | Tests |

|---|---:|

| File Fingerprinting | 4 |

| MCP Scanner | 13 |

| General Security Scanner | 9 |

| **Total** | **26** |



### Additional Input Validation Tests



The following invalid data type scenarios were tested:



1\. Numeric command.

2\. String instead of argument list.

3\. String instead of environment dictionary.

4\. Numeric URL.



All four scenarios produced the expected MCP005 validation finding.



### Additional Validation



- Invalid JSON detection.

- Missing MCP server structure.

- UTF-8 BOM handling.

- Safe MCP configuration.

- SHA-256 fingerprint generation.

- File and directory validation.



---



## 4. Manual Security Scenarios



Five manually executed scenarios were used to examine detection behavior and potential false positives.



| Scenario | Observed Findings | Expected Result |

|---|---|---|

| Safe Python configuration | None | LOW |

| Safe Node.js configuration | None | LOW |

| Suspicious PowerShell configuration | MCP002, MCP003 | HIGH |

| Hardcoded credential example | MCP001 | HIGH |

| Remote HTTPS endpoint | MCP004 | MEDIUM |



### Interpretation



The tested safe local configurations produced no findings.



Suspicious command patterns and credential examples triggered the expected detection rules.



The remote HTTPS endpoint was flagged as a review indicator, not proof of malicious activity.



These scenarios provide initial validation and do not represent exhaustive security coverage.



---



## 5. Dashboard Integration Verification



The Streamlit dashboard was tested using four sample files uploaded together.



### Observed Dashboard Results



| Sample | Findings | Risk |

|---|---:|---|

| safe_mcp.json | 0 | LOW |

| safe_test.py | 0 | LOW |

| suspicious_mcp.json | 5 | HIGH |

| suspicious_test.py | 7 | HIGH |

| **Total** | **12** | **HIGH** |



### Dashboard Metrics



- Files Scanned: 4

- Findings Detected: 12

- Overall Risk: HIGH



### Verified Functionality



- Multiple file uploads.

- JSON routing to the MCP scanner.

- Python/text routing to the general scanner.

- UTF-8 BOM-compatible decoding.

- File size validation.

- SHA-256 fingerprint calculation.

- Findings aggregation.

- Risk classification.

- Per-file security reports.

- Security disclaimer display.



**Result: Dashboard integration and file routing verified.**



---



## 6. Detailed Finding Rendering Verification



The `suspicious_mcp.json` sample was separately uploaded and inspected through the dashboard.



### Observed File Information



- Scan type: MCP Configuration

- File size: 290 bytes

- Findings Detected: 5

- Overall Risk: HIGH



**SHA-256 fingerprint:**



`68a571ba905e13e9080466ebe7f1f2dee1e4e64f9b9150cc5586cdb187e460ce`



### Detailed Findings



| Rule ID | Detection | Location | Severity |

|---|---|---|---|

| MCP002 | Risky Command Execution | unknown-server.command | HIGH |

| MCP003 | Suspicious Command Arguments | unknown-server.args\[0] | HIGH |

| MCP003 | Suspicious Command Arguments | unknown-server.args\[1] | HIGH |

| MCP001 | Hardcoded Credentials | unknown-server.env.API_KEY | HIGH |

| MCP004 | Remote Server Configuration | unknown-server.url | MEDIUM |



### Display Verification



All five findings displayed the expected:

- Rule IDs.

- Severity levels.

- Descriptions.

- Configuration locations.



The dashboard also displayed the security disclaimer.



**Result: Detailed finding rendering visually verified.**



---



## 7. Security Design



SkillSentry follows a static-analysis approach.



- Uploaded files are analyzed as data.

- Python or shell commands found in files are not executed.

- The scanner does not make network requests to inspected endpoints.

- File size is limited to 2 MB.

- SHA-256 fingerprints are generated for file identification and integrity review.

- Invalid configuration structures are reported.



The dashboard communicates that files are analyzed, not executed or saved by the dashboard.



---



## 8. Known Limitations



SkillSentry uses heuristic pattern matching. Therefore:



1\. **False positives:** Legitimate configurations may match suspicious patterns.

2\. **False negatives:** Unknown or obfuscated malicious patterns may not be detected.

3\. **Schema coverage:** MCP validation is not a complete implementation of every MCP specification requirement.

4\. **Command interpretation:** Risky command detection does not establish actual execution behavior.

5\. **Remote endpoints:** A remote URL is a review indicator and is not inherently malicious.

6\. **Static analysis:** The scanner does not perform runtime sandboxing or behavioral analysis.



Results should always be reviewed by a human security reviewer.



---



## 9. Recommendations



For future development:



- Expand MCP schema validation.

- Add more security detection patterns.

- Improve false-positive handling.

- Add additional safe and suspicious test fixtures.

- Expand file-format support with appropriate parsers.

- Introduce structured security report export.

- Consider CI integration for automated configuration checks.



---



## 10. Final Assessment



The SkillSentry MVP completed its initial validation.



**Verified results:**

- 26 automated regression tests passed.

- Five manual security scenarios executed.

- Four invalid MCP data type tests passed.

- Dashboard integration and file routing verified.

- Dashboard metrics verified.

- Five detailed MCP findings visually verified.

- SHA-256 fingerprint displayed successfully.



SkillSentry is suitable as an initial AI agent and MCP configuration security review tool.



It is not a complete security certification solution and should be used alongside manual security assessment and other security controls.



---



**SkillSentry — Analyze AI agent configurations before trusting them.**
