"""net_gate.py — OSINT 外网开关 + 审计日志 (T025)

默认关闭外网：只有显式设置 FROGHACKER_OSINT_NET=1 才允许出网请求。
每次「允许 / 拒绝」都追加一行审计 JSONL（默认 data/osint/audit.jsonl）：

  {"ts","actor","purpose","target","authz","decision","network_enabled"}

- target 只记 host（不记完整 URL 路径/查询串，避免把个人标识写进日志）
- authz 读 FROGHACKER_OSINT_AUTHZ（授权单号/说明，开启外网时建议一并填写）
- 审计路径可用 FROGHACKER_OSINT_AUDIT_PATH 覆盖

设计说明见 docs/osint-audit-design.md。
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ENV_NET = "FROGHACKER_OSINT_NET"
ENV_AUTHZ = "FROGHACKER_OSINT_AUTHZ"
ENV_ACTOR = "FROGHACKER_OSINT_ACTOR"
ENV_AUDIT_PATH = "FROGHACKER_OSINT_AUDIT_PATH"
DEFAULT_AUDIT_PATH = Path("data/osint/audit.jsonl")

_TRUE = {"1", "true", "yes", "on"}


def network_enabled() -> bool:
    """外网是否允许（默认关）。"""
    return os.environ.get(ENV_NET, "").strip().lower() in _TRUE


def audit_path() -> Path:
    override = os.environ.get(ENV_AUDIT_PATH)
    return Path(override) if override else DEFAULT_AUDIT_PATH


def _default_actor() -> str:
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return "unknown"


def _target_host(target: str) -> str:
    """只保留 host；非 URL 的目标原样截断。"""
    if not target:
        return ""
    try:
        host = urlparse(target).hostname
        if host:
            return host
    except ValueError:
        pass
    return target[:64]


def audit(decision: str, purpose: str, target: str = "") -> None:
    """追加一条审计记录（best-effort，失败不抛）。"""
    try:
        p = audit_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "actor": os.environ.get(ENV_ACTOR) or _default_actor(),
            "purpose": purpose,
            "target": _target_host(target),
            "authz": os.environ.get(ENV_AUTHZ, ""),
            "decision": decision,
            "network_enabled": network_enabled(),
        }
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def gate(purpose: str, target: str = "") -> bool:
    """出网闸门：允许返回 True 并记 allowed；关闭时记 denied 返回 False。"""
    if network_enabled():
        audit("allowed", purpose, target)
        return True
    audit("denied", purpose, target)
    return False


def read_audit(limit: int = 100) -> list[dict]:
    """读取最近 limit 条审计记录。"""
    p = audit_path()
    if not p.exists():
        return []
    lines = [l for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
