from __future__ import annotations

import os

from devseccode.config import load_action_config
from devseccode.github_context import GitHubContext
from devseccode.runner import run_fix, run_scan


def _write_action_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as f:
        f.write(f"{key}={value}\n")


def main() -> int:
    config = load_action_config()
    context = GitHubContext.from_env(event_path=os.environ.get("GITHUB_EVENT_PATH"), pr_override=config.pr_number)

    if config.command == "fix":
        result = run_fix(config=config, context=context)
        _write_action_output("failed", "false" if result.success else "true")
        return 0 if result.success else 1

    scan = run_scan(config=config, context=context)

    _write_action_output("json_path", scan.json_path)
    _write_action_output("sarif_path", scan.sarif_path)
    _write_action_output("findings_total", str(scan.findings_total))
    _write_action_output("failed", "true" if scan.failed else "false")

    return 1 if scan.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
