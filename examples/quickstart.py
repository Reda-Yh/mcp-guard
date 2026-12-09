"""Quickstart example for mcp_guard."""

import json

from mcp_guard.core import analyze_target

if __name__ == "__main__":
    report = analyze_target(".")
    print(json.dumps(report.to_dict(), indent=2))
