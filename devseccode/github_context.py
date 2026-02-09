from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class GitHubContext:
    api_url: str
    server_url: str
    repository: str
    owner: str
    repo: str
    event_name: str
    sha: str
    ref: str
    pr_number: int | None

    @staticmethod
    def from_env(event_path: str | None, pr_override: int | None) -> "GitHubContext":
        api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        event_name = os.environ.get("GITHUB_EVENT_NAME", "")
        sha = os.environ.get("GITHUB_SHA", "")
        ref = os.environ.get("GITHUB_REF", "")

        event: dict[str, Any] = {}
        if event_path and Path(event_path).exists():
            event = json.loads(Path(event_path).read_text(encoding="utf-8"))

        if not repository:
            repository = str(event.get("repository", {}).get("full_name", ""))
        if not repository:
            raise ValueError("GITHUB_REPOSITORY is required")

        owner, repo = repository.split("/", 1)

        pr_number = pr_override
        if pr_number is None:
            pr = event.get("pull_request")
            if isinstance(pr, dict) and isinstance(pr.get("number"), int):
                pr_number = pr["number"]
            elif isinstance(event.get("number"), int) and event_name.startswith("pull_request"):
                pr_number = int(event["number"])

        return GitHubContext(
            api_url=api_url,
            server_url=server_url,
            repository=repository,
            owner=owner,
            repo=repo,
            event_name=event_name,
            sha=sha,
            ref=ref,
            pr_number=pr_number,
        )
