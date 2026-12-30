"""人物聚合搜索 — Maigret / Sherlock 集成 (数百~数千站点) + 内置降级。

复现 pipl / spokeo / peekyou 的人物聚合业务逻辑：跨平台用户名存在性检测。
优先调用开源工具 Maigret (``pip install maigret``) 或 Sherlock
(``pip install sherlock-project``)；都未安装时自动降级到内置的
username_search (30+ 平台)。

用法:
    from osint.person_search import person_search
    result = person_search("johndoe")               # 自动选择后端
    result = person_search("johndoe", backend="sherlock")
    result = person_search("johndoe", deep=False)   # 强制内置 30+ 平台
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from .username_search import username_search


def _maigret_cli() -> Optional[str]:
    """Return the maigret executable path, or None if not installed."""
    return shutil.which("maigret")


def _run_maigret(cli: str, username: str, timeout: int) -> dict:
    """Run maigret and parse its JSON output (tolerant to schema drift)."""
    try:
        proc = subprocess.run(
            [cli, username, "--json", "simple", "--timeout", str(timeout)],
            capture_output=True, text=True, timeout=timeout + 60,
        )
    except subprocess.TimeoutExpired:
        return {"backend": "maigret", "username": username, "sites": [],
                "found": 0, "error": "maigret 超时"}
    except OSError as e:
        return {"backend": "maigret", "username": username, "sites": [],
                "found": 0, "error": str(e)}

    raw = proc.stdout.strip()
    data = {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # maigret may print progress to stdout; fall back to empty on parse failure
        data = {}

    sites: List[dict] = []
    found = 0
    for s in data.get("sites", []):
        entry = {
            "name": s.get("name") or s.get("site", ""),
            "url": s.get("url_user") or s.get("url_main") or s.get("url", ""),
            "exists": bool(s.get("exists", False)),
        }
        if entry["exists"]:
            found += 1
        sites.append(entry)

    return {"backend": "maigret", "username": username,
            "sites": sites, "found": found,
            "checked": len(sites), "error": ""}


def _sherlock_cli() -> Optional[str]:
    """Return the sherlock executable path, or None if not installed.

    Checks PATH first, then the pipx default bin dir (``~/.local/bin``),
    since pipx installs sherlock into an isolated venv whose shim may not
    be on PATH (keeps sherlock's deps from polluting the main environment).
    """
    cli = shutil.which("sherlock")
    if cli:
        return cli
    pipx_bin = Path.home() / ".local" / "bin"
    for name in ("sherlock.exe", "sherlock"):
        candidate = pipx_bin / name
        if candidate.is_file():
            return str(candidate)
    return None


def _run_sherlock(cli: str, username: str, timeout: int) -> dict:
    """Run sherlock and parse its CSV output (tolerant to schema drift).

    Sherlock dumps results via ``--csv`` (its ``--json`` flag loads a custom
    site-data file, it does not export JSON).  ``--print-all`` includes the
    negative results, and ``--folderoutput`` redirects the CSV into a temp dir.
    """
    import csv
    import os
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        try:
            proc = subprocess.run(
                [cli, username, "--csv", "--print-all",
                 "--folderoutput", tmp, "--timeout", str(timeout)],
                capture_output=True, text=True, timeout=timeout + 300,
            )
        except subprocess.TimeoutExpired:
            return {"backend": "sherlock", "username": username, "sites": [],
                    "found": 0, "error": "sherlock 超时"}
        except OSError as e:
            return {"backend": "sherlock", "username": username, "sites": [],
                    "found": 0, "error": str(e)}

        csv_path = os.path.join(tmp, f"{username}.csv")
        if not os.path.exists(csv_path):
            return {"backend": "sherlock", "username": username, "sites": [],
                    "found": 0, "checked": 0, "error": "sherlock 未生成 CSV 结果"}

        sites: List[dict] = []
        found = 0
        with open(csv_path, newline="", encoding="utf-8-sig", errors="replace") as f:
            for row in csv.DictReader(f):
                name = (row.get("name") or "").strip()
                exists_raw = (row.get("exists") or "").strip().lower()
                exists = exists_raw in ("claimed", "yes", "true", "1")
                entry = {
                    "name": name,
                    "url": row.get("url_user") or row.get("url_main") or "",
                    "exists": exists,
                }
                if exists:
                    found += 1
                sites.append(entry)

        return {"backend": "sherlock", "username": username,
                "sites": sites, "found": found,
                "checked": len(sites), "error": ""}


def _builtin_fallback(username: str) -> dict:
    """Fall back to the built-in 30+ platform scanner."""
    r = username_search(username)
    sites: List[dict] = []
    for pr in r.found_on:
        sites.append({"name": pr.platform, "url": pr.profile_url, "exists": True})
    for pr in r.not_found_on:
        sites.append({"name": pr.platform, "url": pr.profile_url, "exists": False})
    return {
        "backend": "builtin(30+)",
        "username": username,
        "sites": sites,
        "found": r.total_found,
        "checked": r.total_checked,
        "hint": "安装 maigret 或 sherlock 可将覆盖扩展到数百~数千站点 "
                "(pip install maigret / pip install sherlock-project)",
        "error": "",
    }


def person_search(username: str, deep: bool = True, timeout: int = 30,
                  backend: str = "auto") -> dict:
    """Search for a username across platforms (Maigret/Sherlock if available, else built-in).

    Args:
        username:  Username/handle to search.
        deep:      Use an external backend (Maigret/Sherlock) when installed.
        timeout:   Per-site HTTP timeout (seconds).
        backend:   "auto" | "maigret" | "sherlock" | "builtin".  "auto" prefers
                   Maigret (broader coverage), then Sherlock, then built-in.

    Returns a dict: {backend, username, sites, found, checked, ...}.
    """
    if deep:
        if backend in ("auto", "maigret"):
            cli = _maigret_cli()
            if cli:
                return _run_maigret(cli, username, timeout)
        if backend in ("auto", "sherlock"):
            cli = _sherlock_cli()
            if cli:
                return _run_sherlock(cli, username, timeout)
    return _builtin_fallback(username)
