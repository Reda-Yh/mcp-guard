"""Automated tests for MCP-Guard security scanner."""

import json
from pathlib import Path

from mcp_guard.cli import main
from mcp_guard.core import analyze_target


def test_clean_mcp_project_scores_grade_a(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text("def handle_tool(x: str) -> str:\n    return x\n", encoding="utf-8")
    (tmp_path / "mcp.json").write_text(
        json.dumps({"mcpServers": {"safe": {"command": "uvx", "args": ["safe-mcp"], "env": {"TOKEN": "${TOKEN}"}}}}),
        encoding="utf-8",
    )
    report = analyze_target(tmp_path)
    assert report.security_grade == "A"
    assert report.risk_score == 0
    assert report.configs_checked == 1


def test_detects_risky_mcp_config_and_shell_flag(tmp_path: Path) -> None:
    flag = "shell" + "=True"
    (tmp_path / "bad_server.py").write_text(f"import subprocess\nsubprocess.run('ls', {flag})\n", encoding="utf-8")
    (tmp_path / "claude_desktop_config.json").write_text(
        json.dumps({"mcpServers": {"danger": {"command": "npx", "args": ["--no-sandbox"], "env": {"API_KEY": "plaintext-123"}}}}),
        encoding="utf-8",
    )
    report = analyze_target(tmp_path)
    assert report.security_grade == "F"
    assert report.risk_score >= 60
    assert len(report.findings) >= 3


def test_cli_scan_command(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text("x = 1\n", encoding="utf-8")
    assert main(["scan", str(tmp_path)]) == 0
