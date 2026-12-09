"""Core MCP Security & Permission Firewall Scanner."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

RISKY_CODE_PATTERNS: list[tuple[str, str, int, re.Pattern[str]]] = [
    ("CRITICAL", "Shell execution enabled (shell flag)", 25, re.compile(r"shell\s*=\s*True")),
    ("CRITICAL", "Dynamic code execution (eval/exec)", 25, re.compile(r"\b(eval|exec)\s*\(")),
    ("HIGH", "Hardcoded secret or API token", 20, re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})")),
    ("HIGH", "Destructive shell command pattern", 20, re.compile(r"rm\s+-rf|chmod\s+777")),
    ("MEDIUM", "Unrestricted root filesystem path", 10, re.compile(r"['\"]/['\"]|C:\\\\")),
]


@dataclass
class SecurityFinding:
    """Single security finding in an MCP config or server source file."""

    severity: str
    file: str
    issue: str
    penalty: int


@dataclass
class MCPGuardReport:
    """Aggregated MCP security audit report."""

    target: str
    files_scanned: int
    configs_checked: int
    risk_score: int
    security_grade: str
    findings: list[SecurityFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "configs_checked": self.configs_checked,
            "risk_score": self.risk_score,
            "security_grade": self.security_grade,
            "findings": [asdict(f) for f in self.findings],
        }


def _audit_mcp_json(path: Path, root: Path) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings

    servers = data.get("mcpServers", {})
    if not isinstance(servers, dict):
        return findings

    rel = str(path.relative_to(root))
    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        args = " ".join(str(a) for a in cfg.get("args", []))
        cmd = f"{cfg.get('command', '')} {args}"
        if any(flag in cmd for flag in ("--allow-all", "--no-sandbox", "0.0.0.0")):
            findings.append(
                SecurityFinding("HIGH", rel, f"MCP server '{srv_name}' disables sandbox/binding restrictions", 20)
            )
        env = cfg.get("env", {})
        if isinstance(env, dict):
            for k, v in env.items():
                if any(s in k.upper() for s in ("KEY", "TOKEN", "SECRET")) and str(v).strip() and not str(v).startswith("${"):
                    findings.append(
                        SecurityFinding("HIGH", rel, f"Plaintext credential '{k}' in MCP server '{srv_name}'", 20)
                    )
    return findings


def analyze_target(target_path: str | Path) -> MCPGuardReport:
    """Scan MCP JSON configs and Python/TS server code for security & permission risks."""
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    findings: list[SecurityFinding] = []
    files_scanned = 0
    configs_checked = 0

    candidates = [root] if root.is_file() else list(root.rglob("*"))
    base = root.parent if root.is_file() else root

    for file_path in candidates:
        if not file_path.is_file() or any(p in file_path.parts for p in (".venv", ".git", "__pycache__", "node_modules")):
            continue
        if file_path.name.endswith(".json") and ("mcp" in file_path.name.lower() or "claude" in file_path.name.lower()):
            configs_checked += 1
            findings.extend(_audit_mcp_json(file_path, base))
        if file_path.suffix in {".py", ".ts", ".js"}:
            files_scanned += 1
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            rel = str(file_path.relative_to(base))
            for sev, issue, penalty, pattern in RISKY_CODE_PATTERNS:
                if pattern.search(text):
                    findings.append(SecurityFinding(sev, rel, issue, penalty))

    risk_score = min(sum(f.penalty for f in findings), 100)
    grade = "A" if risk_score == 0 else "B" if risk_score <= 20 else "C" if risk_score <= 50 else "F"
    return MCPGuardReport(
        target=str(root),
        files_scanned=files_scanned,
        configs_checked=configs_checked,
        risk_score=risk_score,
        security_grade=grade,
        findings=findings,
    )
