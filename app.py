
import hashlib

import streamlit as st

from src.skillsentry.scanner import scan_text
from src.skillsentry.mcp_scanner import scan_mcp_text


MAX_FILE_SIZE = 2 * 1024 * 1024  # 2 MB


st.set_page_config(
    page_title="SkillSentry",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ SkillSentry")
st.subheader("AI Agent Supply Chain Security Scanner")

st.markdown("""
Inspect AI agent Skills and MCP configurations
for potentially dangerous patterns.

**Security principle:** Files are analyzed, never executed.
""")

st.divider()

st.header("🔍 Security Scanner")

uploaded_files = st.file_uploader(
    "Upload Skill or MCP configuration files",
    accept_multiple_files=True,
    type=["py", "json", "yaml", "yml", "md", "txt"],
    help="Maximum 2 MB per file. Files are inspected without execution.",
)

if not uploaded_files:
    st.info("Upload files to begin a security inspection.")

else:
    reports = []
    errors = []

    for uploaded_file in uploaded_files:

        if uploaded_file.size > MAX_FILE_SIZE:
            errors.append(
                f"{uploaded_file.name}: exceeds the 2 MB limit."
            )
            continue

        raw_bytes = uploaded_file.getvalue()

        try:
            content = raw_bytes.decode("utf-8-sig")

        except UnicodeDecodeError:
            errors.append(
                f"{uploaded_file.name}: file is not valid UTF-8 text."
            )
            continue

        try:
            file_extension = uploaded_file.name.lower().rsplit(".", 1)[-1]

            if file_extension == "json":
                findings = scan_mcp_text(content)
                scan_type = "MCP Configuration"

            else:
                findings = scan_text(content)
                scan_type = "Skill / Text"

        except Exception as exc:
            errors.append(
                f"{uploaded_file.name}: scanning failed ({exc})."
            )
            continue

        fingerprint = hashlib.sha256(raw_bytes).hexdigest()

        risk_level = (
            "HIGH"
            if any(
                finding.get("severity") == "HIGH"
                for finding in findings
            )
            else "MEDIUM"
            if findings
            else "LOW"
        )

        reports.append({
            "file_name": uploaded_file.name,
            "scan_type": scan_type,
            "size": len(raw_bytes),
            "sha256": fingerprint,
            "findings": findings,
            "total_findings": len(findings),
            "risk_level": risk_level,
        })

    total_files = len(reports)

    total_findings = sum(
        report["total_findings"]
        for report in reports
    )

    has_high = any(
        report["risk_level"] == "HIGH"
        for report in reports
    )

    has_medium = any(
        report["risk_level"] == "MEDIUM"
        for report in reports
    )

    overall_status = (
        "HIGH"
        if has_high
        else "MEDIUM"
        if has_medium
        else "LOW"
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Files Scanned", total_files)
    col2.metric("Findings Detected", total_findings)
    col3.metric("Overall Risk", overall_status)

    if errors:
        st.warning("Some files could not be scanned.")

        for error in errors:
            st.write(f"- {error}")

    st.divider()
    st.header("📋 Security Reports")

    if not reports:
        st.info("No files were successfully scanned.")

    for report in reports:

        with st.expander(
            f"{report['file_name']} — "
            f"{report['risk_level']} — "
            f"{report['total_findings']} findings"
        ):

            st.write(f"**Scan type:** {report['scan_type']}")
            st.write(f"**File size:** {report['size']} bytes")

            st.write("**SHA-256 fingerprint:**")
            st.code(report["sha256"])

            if report["findings"]:

                st.markdown("### Detected Security Indicators")

                for index, finding in enumerate(
                    report["findings"],
                    start=1,
                ):

                    severity = finding.get(
                        "severity", "UNKNOWN"
                    )

                    rule_id = finding.get(
                        "rule_id", "UNKNOWN"
                    )

                    name = finding.get(
                        "name",
                        finding.get("title", rule_id),
                    )

                    description = finding.get(
                        "description",
                        "No description available.",
                    )

                    location = finding.get(
                        "line",
                        finding.get(
                            "location",
                            "Location unavailable",
                        ),
                    )

                    st.markdown(
                        f"**{index}. {rule_id} — {name}**"
                    )

                    col1, col2 = st.columns(2)

                    with col1:
                        st.write(f"**Severity:** {severity}")

                    with col2:
                        if isinstance(location, int):
                            st.write(f"**Location:** Line {location}")
                        else:
                            st.write(f"**Location:** {location}")

                    st.info(description)

                    if index < len(report["findings"]):
                        st.divider()

            else:
                st.success(
                    "No configured suspicious patterns detected. "
                    "This does not guarantee the file is safe."
                )

    st.caption(
        "Results are heuristic indicators, not proof of malicious "
        "behavior. Files are not executed or saved by this dashboard."
    )
