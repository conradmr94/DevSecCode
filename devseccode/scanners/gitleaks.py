from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from devseccode.models import Finding, Location, ScanResults
from devseccode.util import relativize_path, sha256_hex, which_or_raise


def _version() -> str:
    try:
        out = subprocess.check_output(["gitleaks", "version"], text=True).strip()
        return out
    except Exception:
        return ""


def run_gitleaks(*, root: Path) -> ScanResults:
    which_or_raise("gitleaks")

    tool_versions = {"gitleaks": _version()}
    errors: list[str] = []
    findings: list[Finding] = []

    tmpdir = Path(tempfile.mkdtemp(prefix="devseccode-gitleaks-"))
    report = tmpdir / "gitleaks.json"

    cmd = [
        "gitleaks",
        "detect",
        "--source",
        str(root),
        "--no-git",
        "--redact",
        "--report-format",
        "json",
        "--report-path",
        str(report),
        "--exit-code",
        "0",
    ]
    proc = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    if proc.returncode != 0:
        errors.append(f"gitleaks: non-zero exit ({proc.returncode}): {proc.stderr.strip()}")

    if report.exists():
        try:
            data = json.loads(report.read_text(encoding="utf-8") or "[]")
        except Exception as e:
            errors.append(f"gitleaks: failed to parse JSON: {e}")
            data = []
        if isinstance(data, list):
            for item in data:
                f = _parse_finding(item, root=root)
                if f:
                    findings.append(f)

    return ScanResults(tool_versions=tool_versions, findings=findings, errors=errors)


def _parse_finding(item: Any, *, root: Path) -> Finding | None:
    if not isinstance(item, dict):
        return None

    rule_id = str(item.get("RuleID") or "gitleaks")
    desc = str(item.get("Description") or "Secret detected")
    path = item.get("File")
    if not isinstance(path, str):
        return None
    path = relativize_path(root=root, path=path)

    start_line = item.get("StartLine")
    end_line = item.get("EndLine")
    loc = Location(
        path=path,
        start_line=int(start_line) if isinstance(start_line, int) else None,
        end_line=int(end_line) if isinstance(end_line, int) else None,
    )

    fingerprint = item.get("Fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint:
        fingerprint = sha256_hex(f"gitleaks|{rule_id}|{path}|{loc.start_line}|{loc.end_line}")

    meta = {}
    if isinstance(item.get("Tags"), list):
        meta["tags"] = item.get("Tags")

    return Finding(
        tool="gitleaks",
        category="secrets",
        rule_id=rule_id,
        severity="critical",
        message=desc,
        fingerprint=fingerprint,
        location=loc,
        metadata=meta,
    )
