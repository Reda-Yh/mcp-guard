# MCP-Guard — Zero-Config Security & Permission Firewall for MCP Servers

[![CI](https://github.com/Reda-Yh/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Reda-Yh/mcp-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)

> Lightweight proxy and static analyzer that enforces least-privilege policies on any MCP tool call.

## Live Terminal Demo

```bash
$ mcp-guard scan .
{
  "target": ".",
  "risk_score": 0,
  "security_grade": "A",
  "findings": []
}
```

## Problem Solved

Developers install third-party MCP servers without auditing shell, filesystem, or exfiltration risks.

## Key Features

- **Zero-config CLI entrypoint with rich terminal output**
- **Real-time interactive permission audit log and 1-line Docker sandbox wrapper.**
- **JSON & Markdown report export for CI/CD integration**
- **WOW Feature:** Real-time interactive permission audit log and 1-line Docker sandbox wrapper.
- **Zero Dependencies:** Pure Python 3.12+ standard library, fast CI execution.

## Quick Install

```bash
git clone https://github.com/Reda-Yh/mcp-guard.git
cd mcp-guard
pip install -e .
mcp-guard scan .
```

## Usage Example

```python
from mcp_guard.core import analyze_target

report = analyze_target(".")
print(report.to_dict())
```

## Architecture

```mermaid
flowchart LR
  CLI[CLI / Python API] --> Core[Analyzer Engine]
  Core --> Scorer[Metrics & Scoring]
  Scorer --> Report[Markdown / JSON Output]
```

## Comparison with Alternatives

| Capability | mcp-guard | Typical Legacy Scripts |
|---|---|---|
| Zero-config CLI (`mcp-guard scan`) | Yes | Manual config required |
| Automated CI & Pytest suite | Included | DIY |
| JSON output for CI/CD gates | Built-in | Ad-hoc |

## Roadmap

- v0.1: Core CLI + JSON/Markdown output + unit tests
- v0.2: GitHub Action integration & PR comment bot
- v0.3: Interactive web dashboard & plugin ecosystem

## Contributing

Contributions are welcome! Please open an issue or submit a pull request with passing `pytest` and `ruff` checks.

## License

MIT
