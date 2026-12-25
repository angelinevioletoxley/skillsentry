
import unittest

from src.skillsentry.mcp_scanner import scan_mcp_text, scan_mcp_file


class TestMCPScanner(unittest.TestCase):

    def test_safe_configuration(self):
        content = """
        {
            "mcpServers": {
                "filesystem": {
                    "command": "python",
                    "args": ["server.py"],
                    "env": {}
                }
            }
        }
        """

        findings = scan_mcp_text(content)
        self.assertEqual(len(findings), 0)

    def test_detects_hardcoded_credentials(self):
        content = """
        {
            "mcpServers": {
                "test": {
                    "command": "python",
                    "env": {"API_KEY": "example-secret"}
                }
            }
        }
        """

        findings = scan_mcp_text(content)
        self.assertIn("MCP001", [item["rule_id"] for item in findings])

    def test_detects_risky_command(self):
        content = """
        {
            "mcpServers": {
                "test": {"command": "powershell"}
            }
        }
        """

        findings = scan_mcp_text(content)
        self.assertIn("MCP002", [item["rule_id"] for item in findings])

    def test_detects_suspicious_arguments(self):
        content = """
        {
            "mcpServers": {
                "test": {
                    "command": "python",
                    "args": ["-EncodedCommand"]
                }
            }
        }
        """

        findings = scan_mcp_text(content)
        self.assertIn("MCP003", [item["rule_id"] for item in findings])

    def test_detects_remote_endpoint(self):
        content = """
        {
            "mcpServers": {
                "test": {
                    "url": "https://example.com/mcp"
                }
            }
        }
        """

        findings = scan_mcp_text(content)
        self.assertIn("MCP004", [item["rule_id"] for item in findings])

    def test_detects_invalid_json(self):
        findings = scan_mcp_text("{invalid json}")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "MCP005")

    def test_detects_missing_mcp_servers(self):
        findings = scan_mcp_text('{"other": {}}')

        self.assertEqual(findings[0]["rule_id"], "MCP005")

    def test_scan_file_returns_risk_level(self):
        result = scan_mcp_file("samples/safe_mcp.json")

        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["total_findings"], 0)

    def test_detects_configuration_with_utf8_bom(self):
        content = '\ufeff{"mcpServers": {"filesystem": {"command": "python"}}}'

        findings = scan_mcp_text(content)

        self.assertEqual(len(findings), 0)

    def test_rejects_numeric_command(self):
        content = '{"mcpServers": {"test": {"command": 123}}}'
        findings = scan_mcp_text(content)

        self.assertIn("MCP005", [item["rule_id"] for item in findings])

    def test_rejects_string_args(self):
        content = '{"mcpServers": {"test": {"command": "python", "args": "server.py"}}}'
        findings = scan_mcp_text(content)

        self.assertIn("MCP005", [item["rule_id"] for item in findings])

    def test_rejects_string_environment(self):
        content = '{"mcpServers": {"test": {"command": "python", "env": "API_KEY=secret"}}}'
        findings = scan_mcp_text(content)

        self.assertIn("MCP005", [item["rule_id"] for item in findings])

    def test_rejects_numeric_url(self):
        content = '{"mcpServers": {"test": {"url": 123}}}'
        findings = scan_mcp_text(content)

        self.assertIn("MCP005", [item["rule_id"] for item in findings])


if __name__ == "__main__":
    unittest.main()
