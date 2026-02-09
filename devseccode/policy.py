from __future__ import annotations

from dataclasses import dataclass

from devseccode.models import Finding
from devseccode.util import severity_rank


@dataclass(frozen=True)
class PolicyDecision:
    failed: bool
    reasons: list[str]


def evaluate_policy(
    *,
    findings: list[Finding],
    fail_on_secrets: bool,
    fail_on_sast: str,
    fail_on_iac: str,
    fail_on_deps: str,
) -> PolicyDecision:
    reasons: list[str] = []

    by_cat: dict[str, list[Finding]] = {"secrets": [], "sast": [], "iac": [], "deps": []}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)

    if fail_on_secrets and by_cat.get("secrets"):
        reasons.append(f"secrets: {len(by_cat['secrets'])} finding(s)")

    def check(cat: str, threshold: str) -> None:
        if threshold == "off":
            return
        t_rank = severity_rank(threshold)
        matches = [f for f in by_cat.get(cat, []) if severity_rank(f.severity) >= t_rank]
        if matches:
            reasons.append(f"{cat}: {len(matches)} finding(s) >= {threshold}")

    check("sast", fail_on_sast)
    check("iac", fail_on_iac)
    check("deps", fail_on_deps)

    return PolicyDecision(failed=bool(reasons), reasons=reasons)
