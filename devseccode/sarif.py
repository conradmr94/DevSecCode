from __future__ import annotations

from typing import Any

from devseccode.models import Finding
from devseccode.util import severity_to_sarif_level


def findings_to_sarif(*, findings: list[Finding], tool_versions: dict[str, str]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules:
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.message[:120] if f.message else f.rule_id},
                "properties": {"category": f.category, "tool": f.tool, "severity": f.severity},
            }

        r: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": severity_to_sarif_level(f.severity),
            "message": {"text": f.message or f.rule_id},
            "properties": {"category": f.category, "tool": f.tool, "severity": f.severity, "fingerprint": f.fingerprint},
        }
        if f.location is not None:
            region: dict[str, Any] = {}
            if f.location.start_line is not None:
                region["startLine"] = f.location.start_line
            if f.location.end_line is not None:
                region["endLine"] = f.location.end_line
            if f.location.start_col is not None:
                region["startColumn"] = f.location.start_col
            if f.location.end_col is not None:
                region["endColumn"] = f.location.end_col

            r["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.location.path},
                        "region": region,
                    }
                }
            ]
        results.append(r)

    driver: dict[str, Any] = {"name": "DevSecCode", "rules": list(rules.values())}
    if tool_versions:
        driver["version"] = tool_versions.get("devseccode", "0.1.0")

    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": driver}, "results": results}]}
