from __future__ import annotations

from collections import Counter, defaultdict

from devseccode.models import Finding, ScanResults
from devseccode.policy import PolicyDecision
from devseccode.util import severity_rank


def build_markdown_summary(*, results: ScanResults, decision: PolicyDecision, mode: str) -> str:
    counts = _counts_table(results.findings)
    header = f"## DevSecCode scan ({mode})\n\n"
    gate = "Passed" if not decision.failed else "Failed"
    reasons = ""
    if decision.reasons:
        reasons = "\n".join(f"- {r}" for r in decision.reasons)
        reasons = f"\n\n**Gate:** {gate}\n\n{reasons}\n"
    else:
        reasons = f"\n\n**Gate:** {gate}\n"

    top = _top_findings(results.findings, limit=20)
    top_md = ""
    if top:
        top_md = "\n\n### Top findings\n" + "\n".join(f"- {t}" for t in top) + "\n"

    err_md = ""
    if results.errors:
        err_md = "\n\n### Tool errors\n" + "\n".join(f"- {e}" for e in results.errors) + "\n"

    return header + counts + reasons + top_md + err_md


def build_pr_comment(*, tag: str, results: ScanResults, decision: PolicyDecision, mode: str) -> str:
    body = build_markdown_summary(results=results, decision=decision, mode=mode)
    return f"{tag}\n{body}"


def _counts_table(findings: list[Finding]) -> str:
    by_cat: dict[str, Counter[str]] = defaultdict(Counter)
    for f in findings:
        by_cat[f.category][f.severity] += 1

    cats = ["secrets", "sast", "iac", "deps"]
    sevs = ["critical", "high", "medium", "low", "info"]
    lines = ["| Category | " + " | ".join(s.title() for s in sevs) + " |", "|---|" + "|".join("---" for _ in sevs) + "|"]
    for c in cats:
        row = [c] + [str(by_cat.get(c, Counter()).get(s, 0)) for s in sevs]
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


def _top_findings(findings: list[Finding], limit: int) -> list[str]:
    ordered = sorted(findings, key=lambda f: (-severity_rank(f.severity), f.category, f.rule_id))
    out: list[str] = []
    for f in ordered[:limit]:
        loc = ""
        if f.location is not None:
            loc = f"{f.location.path}"
            if f.location.start_line is not None:
                loc += f":{f.location.start_line}"
            loc = f" — `{loc}`"
        out.append(f"**{f.severity.upper()}** `{f.category}` `{f.rule_id}`{loc}: {f.message}")
    return out
