from __future__ import annotations

import argparse
import os

from devseccode.config import ScanConfig
from devseccode.github_context import GitHubContext
from devseccode.runner import run_fix, run_scan


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="devseccode", description="DevSecCode scanner")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Run scanners and produce outputs")
    scan.add_argument("--mode", choices=["changed", "full"], default="changed")
    scan.add_argument("--tools", default="gitleaks,semgrep,trivy")
    scan.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN", ""))
    scan.add_argument("--pr-number", type=int, default=0)
    scan.add_argument("--comment", action=argparse.BooleanOptionalAction, default=False)
    scan.add_argument("--comment-tag", default="<!-- devseccode:scan -->")
    scan.add_argument("--upload-sarif", action=argparse.BooleanOptionalAction, default=False)
    scan.add_argument("--sarif-file", default="devseccode.sarif")
    scan.add_argument("--json-file", default="devseccode.results.json")
    scan.add_argument("--fail-on-secrets", action=argparse.BooleanOptionalAction, default=True)
    scan.add_argument("--fail-on-sast", default="high")
    scan.add_argument("--fail-on-iac", default="critical")
    scan.add_argument("--fail-on-deps", default="critical")
    scan.add_argument("--semgrep-rules", default="p/security-audit")
    scan.add_argument("--trivy-scanners", default="vuln,misconfig")
    scan.add_argument("--trivy-ignore-unfixed", action=argparse.BooleanOptionalAction, default=True)
    scan.add_argument("--baseline-file", default="")

    fix = sub.add_parser("fix", help="Apply safe auto-fixes (best-effort)")
    fix.add_argument("--mode", choices=["changed", "full"], default="changed")
    fix.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN", ""))
    fix.add_argument("--pr-number", type=int, default=0)
    fix.add_argument("--semgrep-rules", default="p/security-audit")

    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.cmd == "scan":
        config = ScanConfig(
            command="scan",
            github_token=args.github_token,
            pr_number=args.pr_number or None,
            mode=args.mode,
            tools=args.tools,
            comment=args.comment,
            comment_tag=args.comment_tag,
            upload_sarif=args.upload_sarif,
            sarif_file=args.sarif_file,
            json_file=args.json_file,
            fail_on_secrets=args.fail_on_secrets,
            fail_on_sast=args.fail_on_sast,
            fail_on_iac=args.fail_on_iac,
            fail_on_deps=args.fail_on_deps,
            semgrep_rules=args.semgrep_rules,
            trivy_scanners=args.trivy_scanners,
            trivy_ignore_unfixed=args.trivy_ignore_unfixed,
            config_file="",
            baseline_file=args.baseline_file,
        )
        context = GitHubContext.from_env(event_path=os.environ.get("GITHUB_EVENT_PATH"), pr_override=config.pr_number)
        scan = run_scan(config=config, context=context)
        return 1 if scan.failed else 0

    if args.cmd == "fix":
        config = ScanConfig(
            command="fix",
            github_token=args.github_token,
            pr_number=args.pr_number or None,
            mode=args.mode,
            tools="semgrep",
            comment=False,
            comment_tag="",
            upload_sarif=False,
            sarif_file="",
            json_file="",
            fail_on_secrets=True,
            fail_on_sast="high",
            fail_on_iac="critical",
            fail_on_deps="critical",
            semgrep_rules=args.semgrep_rules,
            trivy_scanners="",
            trivy_ignore_unfixed=True,
            config_file="",
            baseline_file="",
        )
        context = GitHubContext.from_env(event_path=os.environ.get("GITHUB_EVENT_PATH"), pr_override=config.pr_number)
        result = run_fix(config=config, context=context)
        return 0 if result.success else 1

    raise AssertionError("unreachable")
