from __future__ import annotations

import base64
import gzip
import json
from dataclasses import dataclass
from typing import Any, Iterable

import requests


class GitHubApiError(RuntimeError):
    pass


@dataclass(frozen=True)
class GitHubClient:
    api_url: str
    token: str

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _request(self, method: str, path: str, *, params: dict[str, Any] | None = None, json_body: Any | None = None) -> Any:
        url = f"{self.api_url.rstrip('/')}{path}"
        resp = requests.request(method, url, headers=self._headers(), params=params, json=json_body, timeout=60)
        if resp.status_code >= 400:
            raise GitHubApiError(f"{method} {path} failed: {resp.status_code} {resp.text}")
        if resp.status_code == 204:
            return None
        return resp.json()

    def iter_pr_files(self, owner: str, repo: str, pr_number: int) -> Iterable[str]:
        page = 1
        while True:
            items = self._request(
                "GET",
                f"/repos/{owner}/{repo}/pulls/{pr_number}/files",
                params={"per_page": 100, "page": page},
            )
            if not items:
                break
            for item in items:
                filename = item.get("filename")
                if isinstance(filename, str):
                    yield filename
            page += 1

    def upsert_pr_comment(self, owner: str, repo: str, pr_number: int, tag: str, body: str) -> None:
        comments = self._request(
            "GET",
            f"/repos/{owner}/{repo}/issues/{pr_number}/comments",
            params={"per_page": 100},
        )
        existing_id: int | None = None
        for c in comments or []:
            if not isinstance(c, dict):
                continue
            cid = c.get("id")
            cbody = c.get("body", "")
            if isinstance(cid, int) and isinstance(cbody, str) and tag in cbody:
                existing_id = cid
                break

        if existing_id is not None:
            self._request("PATCH", f"/repos/{owner}/{repo}/issues/comments/{existing_id}", json_body={"body": body})
            return

        self._request("POST", f"/repos/{owner}/{repo}/issues/{pr_number}/comments", json_body={"body": body})

    def upload_sarif(self, owner: str, repo: str, sarif: dict[str, Any], *, commit_sha: str, ref: str, tool_name: str) -> None:
        raw = json.dumps(sarif).encode("utf-8")
        compressed = gzip.compress(raw)
        b64 = base64.b64encode(compressed).decode("ascii")

        payload = {"commit_sha": commit_sha, "ref": ref, "sarif": b64, "tool_name": tool_name}
        self._request("POST", f"/repos/{owner}/{repo}/code-scanning/sarifs", json_body=payload)

    def get_collaborator_permission(self, owner: str, repo: str, username: str) -> str:
        data = self._request("GET", f"/repos/{owner}/{repo}/collaborators/{username}/permission")
        perm = data.get("permission")
        if not isinstance(perm, str):
            raise GitHubApiError("unexpected permission response")
        return perm.lower()
