from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
from typing import Any


def csv_list(value: str) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def bool_from_str(value: str) -> bool:
    v = (value or "").strip().lower()
    if v in {"1", "true", "yes", "y", "on"}:
        return True
    if v in {"0", "false", "no", "n", "off"}:
        return False
    return False


def normalize_gate_level(value: str) -> str:
    v = (value or "").strip().lower()
    if v in {"off", "none", "disable", "disabled"}:
        return "off"
    if v in {"info"}:
        return "info"
    if v in {"low"}:
        return "low"
    if v in {"med", "medium"}:
        return "medium"
    if v in {"high"}:
        return "high"
    if v in {"crit", "critical"}:
        return "critical"
    return "high"


def normalize_severity(value: str) -> str:
    v = (value or "").strip().lower()
    if v in {"error", "critical", "crit"}:
        return "high" if v == "error" else "critical"
    if v in {"warn", "warning"}:
        return "medium"
    if v in {"info", "note"}:
        return "low"
    if v in {"low", "medium", "high", "critical"}:
        return v
    return "medium"


def severity_rank(sev: str) -> int:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "off": -1}
    return order.get((sev or "").lower(), 2)


def severity_to_sarif_level(sev: str) -> str:
    r = severity_rank(sev)
    if r >= 3:
        return "error"
    if r == 2:
        return "warning"
    return "note"


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def which_or_raise(binary: str) -> None:
    if shutil.which(binary) is None:
        raise FileNotFoundError(f"required binary not found in PATH: {binary}")


def safe_write_text(path: Path, text: str, *, append: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append else "w"
    with path.open(mode, encoding="utf-8") as f:
        f.write(text)


def load_baseline_fingerprints(path: Path) -> set[str]:
    if not path.exists():
        return set()
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return set()
    if raw.startswith("["):
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return {str(x) for x in data if str(x).strip()}
        except Exception:
            pass
    out: set[str] = set()
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.add(s)
    return out


def relativize_path(*, root: Path, path: str) -> str:
    if not path:
        return path
    try:
        p = Path(path)
        if p.is_absolute():
            rel = p.resolve(strict=False).relative_to(root.resolve(strict=False))
            return rel.as_posix()
    except Exception:
        pass
    root_str = root.as_posix().rstrip("/") + "/"
    if path.startswith(root_str):
        return path[len(root_str) :]
    if path.startswith("./"):
        return path[2:]
    return path
