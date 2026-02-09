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
        out = subprocess.check_output(["trivy", "--version"], text=True).strip()
        return out
    except Exception:
        return ""


def run_trivy(*, root: Path, scanners: list[str], ignore_unfixed: bool) -> ScanResults:
    which_or_raise("trivy")

    tool_versions = {"trivy": _version()}
    errors: list[str] = []
    findings: list[Finding] = []

    tmpdir = Path(tempfile.mkdtemp(prefix="devseccode-trivy-"))
    out_path = tmpdir / "trivy.json"

    cmd = [
        "trivy",
        "fs",
        "--format",
        "json",
        "--output",
        str(out_path),
        "--scanners",
        ",".join(scanners),
        "--exit-code",
        "0",
        "--timeout",
        "10m",
        "--skip-dirs",
        ".git,node_modules,dist,build,coverage",
    ]
    if ignore_unfixed:
        cmd.append("--ignore-unfixed")

    cmd.append(str(root))

    proc = subprocess.run(cmd, cwd=root, text=True, capture_output=True)
    if proc.returncode != 0:
        errors.append(f"trivy: non-zero exit ({proc.returncode}): {proc.stderr.strip()}")

    if out_path.exists():
        try:
            data = json.loads(out_path.read_text(encoding="utf-8"))
        except Exception as e:
            errors.append(f"trivy: failed to parse JSON: {e}")
            data = {}

        for item in _iter_findings(data, root=root):
            findings.append(item)

    return ScanResults(tool_versions=tool_versions, findings=findings, errors=errors)


def _iter_findings(data: Any, *, root: Path) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(data, dict):
        return out
    results = data.get("Results", [])
    if not isinstance(results, list):
        return out

    for r in results:
        if not isinstance(r, dict):
            continue
        target = r.get("Target")
        target_path = target if isinstance(target, str) else ""

        vulns = r.get("Vulnerabilities") or []
        if isinstance(vulns, list):
            for v in vulns:
                f = _parse_vuln(v, target_path, root=root)
                if f:
                    out.append(f)

        misconfigs = r.get("Misconfigurations") or []
        if isinstance(misconfigs, list):
            for m in misconfigs:
                f = _parse_misconfig(m, target_path, root=root)
                if f:
                    out.append(f)

    return out


def _parse_vuln(v: Any, target_path: str, *, root: Path) -> Finding | None:
    if not isinstance(v, dict):
        return None
    vuln_id = v.get("VulnerabilityID")
    if not isinstance(vuln_id, str):
        return None
    severity = normalize_severity(str(v.get("Severity") or ""))
    pkg = str(v.get("PkgName") or "")
    installed = str(v.get("InstalledVersion") or "")
    fixed = str(v.get("FixedVersion") or "")
    title = str(v.get("Title") or vuln_id)

    pkg_path = v.get("PkgPath")
    path = pkg_path if isinstance(pkg_path, str) and pkg_path else target_path
    if path:
        path = relativize_path(root=root, path=path)

    msg = f"{vuln_id}: {title}"
    if pkg:
        msg += f" ({pkg} {installed}"
        if fixed:
            msg += f" -> {fixed}"
        msg += ")"

    fingerprint = sha256_hex(f"trivy|deps|{vuln_id}|{pkg}|{installed}|{fixed}|{path}")

    meta = {"pkg": pkg, "installed": installed, "fixed": fixed}
    if isinstance(v.get("PrimaryURL"), str):
        meta["url"] = v["PrimaryURL"]

    return Finding(
        tool="trivy",
        category="deps",
        rule_id=vuln_id,
        severity=severity,
        message=msg,
        fingerprint=fingerprint,
        location=Location(path=path) if path else None,
        metadata=meta,
    )


def _parse_misconfig(m: Any, target_path: str, *, root: Path) -> Finding | None:
    if not isinstance(m, dict):
        return None
    rule_id = m.get("ID")
    if not isinstance(rule_id, str):
        return None
    severity = normalize_severity(str(m.get("Severity") or ""))
    title = str(m.get("Title") or rule_id)
    msg = f"{rule_id}: {title}"

    cause = m.get("CauseMetadata") or {}
    start_line = None
    end_line = None
    if isinstance(cause, dict):
        start_line = cause.get("StartLine")
        end_line = cause.get("EndLine")

    file_path = m.get("File")
    path = file_path if isinstance(file_path, str) and file_path else target_path
    if path:
        path = relativize_path(root=root, path=path)

    fingerprint = sha256_hex(f"trivy|iac|{rule_id}|{path}|{start_line}|{end_line}|{title}")

    meta: dict[str, Any] = {}
    if isinstance(m.get("PrimaryURL"), str):
        meta["url"] = m["PrimaryURL"]

    return Finding(
        tool="trivy",
        category="iac",
        rule_id=rule_id,
        severity=severity,
        message=msg,
        fingerprint=fingerprint,
        location=Location(
            path=path,
            start_line=int(start_line) if isinstance(start_line, int) else None,
            end_line=int(end_line) if isinstance(end_line, int) else None,
        )
        if path
        else None,
        metadata=meta,
    )
