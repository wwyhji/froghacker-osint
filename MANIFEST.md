# MANIFEST — 开源剥离清单

本仓库（osint-oss）从蛙客主仓库 `tools/osint/` 剥离而来，按「四不碰」边界（攻击侧 / 专利数学引擎 / 检材案例 / 身份密钥）做了以下裁剪。

## 开源内容

- **出网闸门** `net_gate.py`：OSINT 外网开关（默认关，`FROGHACKER_OSINT_NET=1` 才放行）+ JSONL 审计（只记 host；设计见 `docs/osint-audit-design.md`）
- **数据模型** `artifacts.py`：`OsintArtifact` / `OsintGraph` / `ENTITY_TYPES` / `normalize` / `synonym_key`（同义撞击）
- **基础设施**：`cache.py`（TTL 缓存）、`rate_limiter.py`（per-source token bucket 贴限）、`reporter.py`（进度/格式化）、`http_client.py`（thread-local StealthSession + net_gate 闸门）
- **礼貌采集层**：`stealth_session.py`（StealthSession：UA 轮换 + 429/503 退避 + Retry-After + 检测不绕过）、`header_spoofer.py`（HeaderSpoofer 浏览器头轮换）、`challenge_detector.py`（ChallengeDetector WAF/CAPTCHA 检测）
- **图引擎**：`graph_engine.py`（detect_type / extract_entities / expand BFS 多跳）、`graph_viz.py`（自包含 HTML 渲染）
- **27 源适配器** `sources/`：crtsh / wayback / dns / whois / emailrep / hackertarget / urlscan / otx / github_api / blockchain / chainabuse / reddit / phone(简化) / bgpview / macvendor + 12 付费源（需 key）
- **能力模块**：email_lookup / username_search / domain_intel（含 TLS 证书 SAN / IP 地理 / HTTP 指纹）/ social_lookup / breach_check / company_lookup / metasearch（Bing + 百度）/ person_search（Maigret / Sherlock）/ crypto_search / verify / report / live / viz / gatherer（本地 CLI 联动）
- **编排**：runner（net_gate 闸门 + pipeline_status）/ osint_agent（confidence 排序）/ identity（网络·地理·域名画像）

## 剥离项

| 剥离项 | 原因 |
|--------|------|
| `cli.py` | CLIRegistry 平台耦合（其 net_gate 拦截逻辑见 net_gate 测试） |
| `runner._persist_osint_iocs` | IOC 持久化到 `knowledge/iocs/`（平台 ioc_harvester 依赖） |
| `osint_agent._ingest_alpha` / `osint_agent._embed` | AlphaLoop 摄入 / 语义排序（平台 + 数学引擎） |
| `phone_search.py` | 电信画像（phoneinfoga + 号段库，攻击侧） |
| `geolocation.py` | 视觉取证后端（vision.image_forensics + core.backends） |
| `sources/phone.py` 的 cn_mobile 分支 | telecom_fraud 号段库（攻击侧），仅保留国际区号→国家映射 |
| `identity.py` 的 `_telecom_profile` | telecom_fraud 依赖 |
| `runner.py` / `osint_agent.py` 的 AlphaLoop 摄入 | 知识库自充飞轮（平台耦合 + 专利） |
| `osint_agent.py` 的语义排序 `_embed` | kb.semantic_retriever + analytics.semantic_layer（数学引擎） |
| `graph_viz.py` 的 `render_html` | forensics.phone_graph（取证域），重写为自包含 HTML |
| `http_client.py` 的 `StealthSession` | 默认 HTTP 层仍用标准 requests.Session；StealthSession 仅以「礼貌子集」作为可选模块开源（见上） |
| anti_crawl 的 `ProxyPool` / `BrowserStealth` / `cli` | 代理池轮换规避封禁、浏览器指纹伪装（对抗）、CLIRegistry，未开源 |
| `swallow_trap` | 平台日志，try/except 兜底 |

## 依赖

- 必需：`requests`
- 可选：`dnspython`（`domain_intel` 的 DNS 查询，缺失时静默跳过）
