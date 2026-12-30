# OSINT 外网开关 + 审计日志设计

> 实现：`osint/net_gate.py` · 测试：`tests/test_osint_net_gate.py`

## 1. 开关（默认关）

| 环境变量 | 作用 | 默认 |
|----------|------|------|
| `FROGHACKER_OSINT_NET=1` | 允许 OSINT 出网（`1/true/yes/on`） | 关 |
| `FROGHACKER_OSINT_AUTHZ` | 授权单号 / 授权说明，写入每条审计 | 空 |
| `FROGHACKER_OSINT_ACTOR` | 操作者标识 | 系统用户名 |
| `FROGHACKER_OSINT_AUDIT_PATH` | 审计文件路径 | `data/osint/audit.jsonl` |

执行点（拒绝即返回空/blocked，不抛异常）：

1. `http_client.safe_get_json / safe_post_json / safe_get_text` —— 所有走统一 HTTP 层的源；
2. `runner.run_osint` —— 完整管线入口，拒绝时 `pipeline_status="blocked"`。

**已知边界（诚实）**：少数模块直接 `requests.get`（`breach_check` / `company_lookup` /
`domain_intel` 部分查询 / `email_lookup` / `live` / `metasearch` 等），程序内直接调用
这些函数仍会绕过 http_client 闸门；迁移到 `http_client` 是后续清理项。

## 2. 审计日志

- 文件：JSONL，追加写，一行一条，失败不阻塞业务（best-effort）。
- 字段：

| 字段 | 说明 |
|------|------|
| `ts` | UTC ISO 时间 |
| `actor` | 操作者（env 或系统用户） |
| `purpose` | `http_client:safe_get_json` / `run_osint` … |
| `target` | **只记 host**（不记 URL 路径/查询串，避免个人标识进日志） |
| `authz` | 授权单号/说明（`FROGHACKER_OSINT_AUTHZ`） |
| `decision` | `allowed` / `denied` |
| `network_enabled` | 记录时开关状态 |

示例：

```json
{"ts": "2026-12-29T02:00:00+00:00", "actor": "analyst", "purpose": "run_osint",
 "target": "example.com", "authz": "AUTH-2026-001", "decision": "allowed", "network_enabled": true}
```

## 3. 使用口径

- 默认离线：不设 `FROGHACKER_OSINT_NET=1` 时任何 OSINT 出网请求被拒并留痕。
- 开启前先写授权：`FROGHACKER_OSINT_AUTHZ=<授权单号>` 应与授权记录一致；授权记录与
  审计日志一起归档。
- 被拒记录同样保留（`denied`），用于证明「默认关」确实生效。
- 最近记录可用 `net_gate.read_audit(limit=N)` 查看。
