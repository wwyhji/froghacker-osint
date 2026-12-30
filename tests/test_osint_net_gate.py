"""OSINT 外网开关 + 审计日志测试 (T025)。"""
from __future__ import annotations

import json
import sys

import pytest

from osint import net_gate


@pytest.fixture(autouse=True)
def _clean_env(tmp_path, monkeypatch):
    monkeypatch.delenv(net_gate.ENV_NET, raising=False)
    monkeypatch.delenv(net_gate.ENV_AUTHZ, raising=False)
    monkeypatch.delenv(net_gate.ENV_ACTOR, raising=False)
    monkeypatch.setenv(net_gate.ENV_AUDIT_PATH, str(tmp_path / "audit.jsonl"))


def _audit_lines():
    p = net_gate.audit_path()
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def test_default_off():
    assert net_gate.network_enabled() is False


def test_gate_denies_by_default_and_audits_host_only():
    url = "https://api.example.com/secret/path?email=a@b.com"
    assert net_gate.gate("test_purpose", url) is False
    recs = _audit_lines()
    assert len(recs) == 1
    assert recs[0]["decision"] == "denied"
    assert recs[0]["target"] == "api.example.com"  # 只记 host，不记路径/查询串
    assert "secret" not in json.dumps(recs[0])
    assert "a@b.com" not in json.dumps(recs[0])
    assert recs[0]["purpose"] == "test_purpose"
    assert recs[0]["network_enabled"] is False


def test_gate_allows_when_enabled_and_records_authz(monkeypatch):
    monkeypatch.setenv(net_gate.ENV_NET, "1")
    monkeypatch.setenv(net_gate.ENV_AUTHZ, "AUTH-2026-001")
    assert net_gate.network_enabled() is True
    assert net_gate.gate("test_purpose", "https://example.com/x") is True
    rec = _audit_lines()[-1]
    assert rec["decision"] == "allowed"
    assert rec["authz"] == "AUTH-2026-001"
    assert rec["network_enabled"] is True


def test_read_audit_limit():
    for i in range(3):
        net_gate.gate("p", f"https://h{i}.example.com/")
    assert len(net_gate.read_audit(limit=2)) == 2
    assert len(net_gate.read_audit()) == 3


def test_http_client_blocked_without_touching_session():
    from osint.http_client import safe_get_json, safe_get_text, safe_post_json

    class _BoomSession:
        def get(self, *a, **k):
            raise AssertionError("session must not be used when network is off")

        def post(self, *a, **k):
            raise AssertionError("session must not be used when network is off")

    boom = _BoomSession()
    assert safe_get_json("https://example.com/api", session=boom) is None
    assert safe_get_text("https://example.com/api", session=boom) is None
    assert safe_post_json("https://example.com/api", session=boom, json={}) is None
    assert all(r["decision"] == "denied" for r in _audit_lines())


def test_run_osint_blocked_by_default():
    from osint.runner import run_osint
    res = run_osint("user@example.com", target_type="email")
    assert res.pipeline_status == "blocked"
    assert res.errors and "外网已关闭" in res.errors[0]
    assert _audit_lines()[-1]["decision"] == "denied"
