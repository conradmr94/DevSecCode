from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys

from devseccode.config import ScanConfig
from devseccode.github_api import GitHubApiError, GitHubClient
from devseccode.github_context import GitHubContext
from devseccode.models import Finding, ScanResults
from devseccode.policy import PolicyDecision, evaluate_policy
from devseccode.sarif import findings_to_sarif
from devseccode.scanners.gitleaks import run_gitleaks
from devseccode.scanners.semgrep import run_semgrep, run_semgrep_autofix
from devseccode.scanners.trivy import run_trivy
from devseccode.summary import build_markdown_summary, build_pr_comment
from devseccode.util import csv_list, load_baseline_fingerprints, safe_write_text
from devseccode import __version__


@dataclass(frozen=True)
class ScanOutcome:
    failed: bool
    reasons: list[str]
    findings_total: int
    json_path: str
    sarif_path: str


@dataclass(frozen=True)
class FixOutcome:
    success: bool
    changed_files: list[str]


def _workspace_root() -> Path:
    return Path(os.environ.get("GITHUB_WORKSPACE", os.getcwd())).resolve()


def _append_step_summary(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    safe_write_text(Path(path), markdown + "\n", append=True)


def _get_changed_files(config: ScanConfig, context: GitHubContext, gh: GitHubClient | None) -> set[str] | None:
    if config.mode != "changed":
        return None
    pr = context.pr_number
    if pr is None:
        return None
    if gh is None:
        return None
    try:
        return set(gh.iter_pr_files(context.owner, context.repo, pr))
    except GitHubApiError as e:
        print(f"[devseccode] warning: failed to fetch PR files: {e}", file=sys.stderr)
        return None


def _filter_in_scope(findings: list[Finding], changed_files: set[str] | None) -> list[Finding]:
    if not changed_files:
        return findings
    scoped: list[Finding] = []
    for f in findings:
        if f.location is None:
            scoped.append(f)
            continue
        if f.location.path in changed_files:
            scoped.append(f)
    return scoped


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    return out


def run_scan(*, config: ScanConfig, context: GitHubContext) -> ScanOutcome:
    root = _workspace_root()
    gh = GitHubClient(api_url=context.api_url, token=config.github_token) if config.github_token else None
    changed_files = _get_changed_files(config, context, gh)

    tool_versions: dict[str, str] = {"devseccode": __version__}
    errors: list[str] = []
    findings: list[Finding] = []

    tools = set(csv_list(config.tools))
    if "gitleaks" in tools:
        r = run_gitleaks(root=root)
        tool_versions.update(r.tool_versions)
        findings.extend(r.findings)
        errors.extend(r.errors)
    if "semgrep" in tools:
        semgrep_files = None
        if changed_files:
            semgrep_files = [p for p in sorted(changed_files) if (root / p).is_file()]
        r = run_semgrep(root=root, files=semgrep_files, rules=csv_list(config.semgrep_rules))
        tool_versions.update(r.tool_versions)
        findings.extend(r.findings)
        errors.extend(r.errors)
    if "trivy" in tools:
        r = run_trivy(
            root=root,
            scanners=csv_list(config.trivy_scanners),
            ignore_unfixed=config.trivy_ignore_unfixed,
        )
        tool_versions.update(r.tool_versions)
        findings.extend(r.findings)
        errors.extend(r.errors)

    findings = _dedupe(findings)

    baseline = load_baseline_fingerprints(root / config.baseline_file) if config.baseline_file else set()
    if baseline:
        findings = [f for f in findings if f.fingerprint not in baseline]

    findings = _filter_in_scope(findings, changed_files)

    decision = evaluate_policy(
        findings=findings,
        fail_on_secrets=config.fail_on_secrets,
        fail_on_sast=config.fail_on_sast,
        fail_on_iac=config.fail_on_iac,
        fail_on_deps=config.fail_on_deps,
    )
    if errors:
        decision = PolicyDecision(failed=True, reasons=decision.reasons + [f"tool errors: {len(errors)}"])

    results = ScanResults(tool_versions=tool_versions, findings=findings, errors=errors)
    json_path = (root / config.json_file).as_posix()
    sarif_path = (root / config.sarif_file).as_posix()

    safe_write_text(Path(json_path), json.dumps(_to_json(results), indent=2, sort_keys=True) + "\n")

    sarif = findings_to_sarif(findings=findings, tool_versions=tool_versions)
    safe_write_text(Path(sarif_path), json.dumps(sarif, indent=2, sort_keys=True) + "\n")

    summary_md = build_markdown_summary(results=results, decision=decision, mode=config.mode)
    _append_step_summary(summary_md)

    if config.comment and context.pr_number is not None and gh is not None:
        try:
            comment = build_pr_comment(
                tag=config.comment_tag,
                results=results,
                decision=decision,
                mode=config.mode,
            )
            gh.upsert_pr_comment(context.owner, context.repo, context.pr_number, config.comment_tag, comment)
        except GitHubApiError as e:
            print(f"[devseccode] warning: failed to post PR comment: {e}", file=sys.stderr)

    if config.upload_sarif and gh is not None:
        try:
            gh.upload_sarif(context.owner, context.repo, sarif, commit_sha=context.sha, ref=context.ref, tool_name="DevSecCode")
        except GitHubApiError as e:
            print(f"[devseccode] warning: failed to upload SARIF: {e}", file=sys.stderr)

    if errors:
        _append_step_summary("\n### Tool errors\n" + "\n".join(f"- {e}" for e in errors) + "\n")

    return ScanOutcome(
        failed=decision.failed,
        reasons=decision.reasons,
        findings_total=len(findings),
        json_path=config.json_file,
        sarif_path=config.sarif_file,
    )


def run_fix(*, config: ScanConfig, context: GitHubContext) -> FixOutcome:
    root = _workspace_root()
    gh = GitHubClient(api_url=context.api_url, token=config.github_token) if config.github_token else None
    changed_files = _get_changed_files(config, context, gh)

    if config.mode == "changed" and not changed_files:
        print("[devseccode] no changed files detected; running autofix on full repo", file=sys.stderr)

    files = None
    if config.mode == "changed" and changed_files:
        files = [p for p in sorted(changed_files) if (root / p).is_file()]
    changed = run_semgrep_autofix(root=root, files=files, rules=csv_list(config.semgrep_rules))
    return FixOutcome(success=True, changed_files=changed)


def _to_json(results: ScanResults) -> dict[str, object]:
    return {
        "tool_versions": results.tool_versions,
        "errors": results.errors,
        "findings": [
            {
                "tool": f.tool,
                "category": f.category,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "message": f.message,
                "fingerprint": f.fingerprint,
                "location": None
                if f.location is None
                else {
                    "path": f.location.path,
                    "start_line": f.location.start_line,
                    "end_line": f.location.end_line,
                    "start_col": f.location.start_col,
                    "end_col": f.location.end_col,
                },
                "metadata": f.metadata,
            }
            for f in results.findings
        ],
    }
