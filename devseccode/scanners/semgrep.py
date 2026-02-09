from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from devseccode.models import Finding, Location, ScanResults
from devseccode.util import normalize_severity, relativize_path, sha256_hex, which_or_raise


def _version() -> str:
    try:
        out = subprocess.check_output(["semgrep", "--version"], text=True).strip()
        return out
    except Exception:
        return ""


def run_semgrep(*, root: Path, files: list[str] | None, rules: list[str]) -> ScanResults:
    which_or_raise("semgrep")

    tool_versions = {"semgrep": _version()}
    errors: list[str] = []
    findings: list[Finding] = []

    if files is not None and not files:
        return ScanResults(tool_versions=tool_versions, findings=[], errors=[])

    tmpdir = Path(tempfile.mkdtemp(prefix="devseccode-semgrep-"))
    out_path = tmpdir / "semgrep.json"

    cmd = ["semgrep", "--json", "--output", str(out_path)]
    for r in rules:
        cmd.extend(["--config", r])

    # Prefer scanning only relevant files for PRs (when provided)
    if files is None:
        cmd.append(str(root))
    else:
        cmd.extend(files)

    proc = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    if proc.returncode not in (0, 1):
        errors.append(f"semgrep: non-zero exit ({proc.returncode}): {proc.stderr.strip()}")

    if out_path.exists():
        try:
            data = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception as e:
            errors.append(f"semgrep: failed to parse JSON: {e}")
            data = {}

        results = data.get("results", [])
        if isinstance(results, list):
            for item in results:
                f = _parse_finding(item, root=root)
                if f:
                    findings.append(f)

    return ScanResults(tool_versions=tool_versions, findings=findings, errors=errors)


def run_semgrep_autofix(*, root: Path, files: list[str] | None, rules: list[str]) -> list[str]:
    which_or_raise("semgrep")
    cmd = ["semgrep", "--autofix", "--error"]
    for r in rules:
        cmd.extend(["--config", r])
    if files is None:
        cmd.append(str(root))
    else:
        cmd.extend(files)

    subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    return []


def _parse_finding(item: Any, *, root: Path) -> Finding | None:
    if not isinstance(item, dict):
        return None

    rule_id = item.get("check_id")
    if not isinstance(rule_id, str):
        return None

    path = item.get("path")
    if not isinstance(path, str):
        return None
    path = relativize_path(root=root, path=path)

    start = item.get("start")
    end = item.get("end")
    loc = Location(
        path=path,
        start_line=int(start.get("line")) if isinstance(start, dict) and isinstance(start.get("line"), int) else None,
        start_col=int(start.get("col")) if isinstance(start, dict) and isinstance(start.get("col"), int) else None,
        end_line=int(end.get("line")) if isinstance(end, dict) and isinstance(end.get("line"), int) else None,
        end_col=int(end.get("col")) if isinstance(end, dict) and isinstance(end.get("col"), int) else None,
    )

    extra = item.get("extra", {})
    message = ""
    severity = "medium"
    fingerprint = ""
    if isinstance(extra, dict):
        message = str(extra.get("message") or "")
        severity = normalize_severity(str(extra.get("severity") or ""))
        fingerprint = str(extra.get("fingerprint") or "")

    if not fingerprint:
        fingerprint = sha256_hex(
            f"semgrep|{rule_id}|{path}|{loc.start_line}|{loc.start_col}|{loc.end_line}|{loc.end_col}|{message}"
        )

    return Finding(
        tool="semgrep",
        category="sast",
        rule_id=rule_id,
        severity=severity,
        message=message or rule_id,
        fingerprint=fingerprint,
        location=loc,
        metadata={},
    )
