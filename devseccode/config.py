from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Any

import yaml

from devseccode.util import bool_from_str, csv_list, normalize_gate_level


@dataclass(frozen=True)
class ScanConfig:
    command: str
    github_token: str
    pr_number: int | None
    mode: str
    tools: str
    comment: bool
    comment_tag: str
    upload_sarif: bool
    sarif_file: str
    json_file: str
    fail_on_secrets: bool
    fail_on_sast: str
    fail_on_iac: str
    fail_on_deps: str
    semgrep_rules: str
    trivy_scanners: str
    trivy_ignore_unfixed: bool
    config_file: str
    baseline_file: str


def _get_input(name: str, default: str = "") -> str:
    key = f"INPUT_{name.replace('-', '_').upper()}"
    return os.environ.get(key, default)


def _load_yaml(path: str) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {}
    with p.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"config file must be a mapping: {path}")
    return data


def load_action_config() -> ScanConfig:
    cfg_path = _get_input("config_file", "").strip()
    if not cfg_path:
        workspace = Path(os.environ.get("GITHUB_WORKSPACE", os.getcwd()))
        for candidate in (workspace / ".devseccode.yml", workspace / ".devseccode.yaml"):
            if candidate.exists():
                cfg_path = str(candidate)
                break
    file_cfg: dict[str, Any] = _load_yaml(cfg_path) if cfg_path else {}

    def pick(key: str, default: str = "") -> str:
        raw = _get_input(key, "").strip()
        if raw != "":
            return raw
        value = file_cfg.get(key)
        if value is None:
            return default
        return str(value)

    command = pick("command", "scan").lower()
    if command not in {"scan", "fix"}:
        raise ValueError("input command must be scan or fix")

    pr_number_raw = pick("pr_number", "")
    pr_number = int(pr_number_raw) if pr_number_raw.strip() else None

    mode = pick("mode", "changed").lower()
    if mode not in {"changed", "full"}:
        raise ValueError("input mode must be changed or full")

    tools = pick("tools", "gitleaks,semgrep,trivy")

    comment = bool_from_str(pick("comment", "true"))
    comment_tag = pick("comment_tag", "<!-- devseccode:scan -->")
    upload_sarif = bool_from_str(pick("upload_sarif", "true"))
    sarif_file = pick("sarif_file", "devseccode.sarif")
    json_file = pick("json_file", "devseccode.results.json")

    fail_on_secrets = bool_from_str(pick("fail_on_secrets", "true"))
    fail_on_sast = normalize_gate_level(pick("fail_on_sast", "high"))
    fail_on_iac = normalize_gate_level(pick("fail_on_iac", "critical"))
    fail_on_deps = normalize_gate_level(pick("fail_on_deps", "critical"))

    semgrep_rules = pick("semgrep_rules", "p/security-audit")
    trivy_scanners = ",".join(csv_list(pick("trivy_scanners", "vuln,misconfig")))
    trivy_ignore_unfixed = bool_from_str(pick("trivy_ignore_unfixed", "true"))

    baseline_file = pick("baseline_file", "")

    github_token = pick("github_token", "")
    if not github_token:
        raise ValueError("github_token input is required")

    return ScanConfig(
        command=command,
        github_token=github_token,
        pr_number=pr_number,
        mode=mode,
        tools=tools,
        comment=comment,
        comment_tag=comment_tag,
        upload_sarif=upload_sarif,
        sarif_file=sarif_file,
        json_file=json_file,
        fail_on_secrets=fail_on_secrets,
        fail_on_sast=fail_on_sast,
        fail_on_iac=fail_on_iac,
        fail_on_deps=fail_on_deps,
        semgrep_rules=semgrep_rules,
        trivy_scanners=trivy_scanners,
        trivy_ignore_unfixed=trivy_ignore_unfixed,
        config_file=cfg_path,
        baseline_file=baseline_file,
    )
