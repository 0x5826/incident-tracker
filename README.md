# Incident Tracker — 全球安全事件情报与态势追踪看板

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的**全球安全事件**采集、存量事态进展追踪与可视化看板（架构与交互体系对标 `vuln-tracker`）。

- **线上实时看板**：[https://incident-tracker.seckv.com/](https://incident-tracker.seckv.com/)
- **活跃事件接口**：[https://incident-tracker.seckv.com/incidents.json](https://incident-tracker.seckv.com/incidents.json)
- **IOC 防护接口**：[https://incident-tracker.seckv.com/iocs.json](https://incident-tracker.seckv.com/iocs.json)
- **近 24h 摘要接口**：[https://incident-tracker.seckv.com/latest.json](https://incident-tracker.seckv.com/latest.json)
- **CVE 关联接口**：[https://incident-tracker.seckv.com/cves.json](https://incident-tracker.seckv.com/cves.json)
- **AI 巡检与校对规范**：[`AGENTS.md`](./AGENTS.md)

## 核心特性

1. **多源自动化采集与 Diff 引擎**：每日从 29 个启用情报源（覆盖 BleepingComputer、The Hacker News、SecurityWeek、The Record、TechCrunch Security、Dark Reading、DataBreaches.net、CISA Advisories、Ransomware.live、SEC EDGAR 8-K、SFC/HKCERT、NCSC-UK、CERT-AgID、CERT-UA、iThome、ITmedia/ScanNetSecurity/Rocket Boys、Heise Security、DailySecu/KRCERT 及多语种金融安全检索源）拉取线索，入库自动追踪状态、归因、CVE、AI 信号与资损变化，并内置**简体中文防覆盖（`_keep_zh_or_new`）**、**泛首页 URL 隔离**、**日韩实体名规范化**与**单一国家码归一化（`normalize_single_country_codes`）**护栏。
2. **上下文受控的双引擎 AI 研判**：通过 `AGENTS.md` 瘦身拆分、`incident_cli.py` 渐进式索引与批量补丁、`fetch_evidence.py` UTF-8 无损网页缓存，以及 **3 路并发子代理 + 磁盘微批次 JSONL 交接**，在不丢一手事实、多语种线索与高危 `DISPUTED` 反查的前提下显著压缩上下文消耗；严格区分 0-Day 与 N-Day，并排除无具名受害主体与实体载荷的纯漏洞/KEV 通报（归口 `vuln-tracker`）。
3. **企业预防 IOC 与 CVE 关联导出**：自动从防误触格式（`[.]` / `hxxp`）抽取去重 IP、恶意域名、URL 与文件哈希输出至 `dashboard/iocs.json`（与过滤条件解耦展示）；同步导出 `dashboard/cves.json` 与 `dashboard/latest.json` 供外部智能体消费。
4. **双视图静态看板与冷热归档**：整合全球态势大盘与近 30 天活跃事件检索，支持按黑客组织/行业聚合视图、统一中文归属国家/地区显示、多选属性标签与互斥单选时间视图（今日发现 / 今日更新 / 近 24h 新增 / 近 24h 进展）、浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出及历史归档（`dashboard/archive/YYYY-MM.json`）按需加载。
5. **一键发布、白名单自动推送与通知**：内置 Cloudflare 预构建静态部署脚本、通过零异常 QA 门禁与严格路径白名单校验的 GitHub 自动推送脚本，以及 Telegram 摘要推送脚本。

## 架构流程

系统将**确定性 Python 脚本（0% AI）**与 **AI Agent 研判层**清晰拆层：脚本负责多源采集、模板化低风险宣称预处理、渐进式队列/索引、UTF-8 无损证据缓存、流式合库、QA 门禁与发布；AI Agent 聚焦独立多语种检索、噪音甄别、高保真简体中文化、存量进展核验与排查建议编写：

```mermaid
flowchart LR
    subgraph Script["确定性脚本层（0% AI）"]
        S1["多源采集与 DISPUTED 模板化：fetch_feeds.py"]
        S2["L0 总览与分页索引：incident_cli.py summary / index"]
        S3["UTF-8 无损证据缓存：fetch_evidence.py"]
        S4["事务补丁与流式合库：patch-batch / ingest_intel.py + qa"]
        S5["看板发布与白名单推送：build_dashboard.py"]
    end

    subgraph AI["AI Agent 研判层（3 路并发子代理，磁盘微批次交接）"]
        A1["路 1：监管 / 8-K / 英文重大中断 / AI 与供应链"]
        A2["路 2：8+ 语种非英语生态定向补盲"]
        A3["路 3：ONGOING 进展 / non-zh / 近 7 天高危 DISPUTED 反查"]
        A4["写出微批次 JSONL 至 data/staging/YYYY-MM-DD/"]
    end

    S1 --> S2
    S2 --> A1
    S2 --> A2
    S2 --> A3
    A1 -->|"fetch / read 无损取证"| S3
    A2 -->|"fetch / read 无损取证"| S3
    A3 -->|"fetch / read 无损取证"| S3
    S3 --> A4
    A4 -->|"track_*.jsonl + patches_*.jsonl + 回执"| S4
    S4 --> S5
    S4 -.->|"若 QA 非零则回修"| A3
```

### 职责分工说明

- **确定性脚本层（0% AI）**：
  1. `scripts/fetch_feeds.py`：拉取 29 个启用源并执行基础枚举推断；对 `RANSOMWARE` 类单方 `DISPUTED` 宣称确定性生成简体中文标题、摘要与时间线，同时完整保留原始线索文本与单一国家码推断，避免重复消耗推理 Token。
  2. `scripts/incident_cli.py`：按「L0 总览（`summary`）→ L1 分页索引（`index`，含 `WL` 订阅命中与 `M:` 缺项简码 `V/A/I/L/R`）→ L2 紧凑单条（`show --fields`）→ L3 单事务增量补丁（`patch` / `patch-batch`）→ 噪音清理（`delete`）与全库验收（`qa`）」运行，复用 `db.py` 全部归一化与防覆盖护栏。
  3. `scripts/fetch_evidence.py`：下载并净化外部公告与多语种网页正文，完整 UTF-8 存盘至 `data/evidence/YYYY-MM-DD/`，仅返回紧凑头与带行号候选锚点（`candidate_anchors_verify_only`，仅供核实、严禁直接入库），支持 `--lines` / `--grep` 无损查阅。
  4. `scripts/ingest_intel.py` 与 `scripts/build_dashboard.py`：支持单 `.json`、`.jsonl` 或 `data/staging/YYYY-MM-DD/` 目录流式合库（自动跳过 `patches*.jsonl`），默认仅清理早于今日的 `has_recent_update` 标记，支持 `--no-build` 与按 `incident_id` 安全合并写出 `data/daily_YYYY-MM-DD.json`；导出看板后发布至 Cloudflare，并经 `scripts/publish_daily_data.py` 按路径白名单推送每日数据至 GitHub。
- **AI Agent 研判层（核心人工替代环节）**：
  1. **路 1（监管与英文重大事件）**：独立检索 SEC 8-K（Item 1.05 / 8.01）、SFC/HKEX/HKCERT、FSA、BSE/NSE、ASX 与各国 CERT，覆盖重大中断、勒索、泄露、AI 驱动攻击、供应链与 0-Day/N-Day；新事件写入 `track_1.jsonl`，存量更新写入 `patches_1.jsonl`。
  2. **路 2（8+ 语种非英语补盲）**：按 [`docs/search_matrix.md`](./docs/search_matrix.md) 独立检索繁中、简中、日、韩、德、法、西/葡、乌/俄等原生关键词，避免非英语重大事件漏报；输出 `track_2.jsonl` / `patches_2.jsonl`。
  3. **路 3（存量进展与高危反查）**：核查 `ONGOING` / `INVESTIGATING` 存量事件的归因、漏洞、AI 细节、资损、IOC 与恢复动态，复核 `index --non-zh` 与近 7 天高危行业/关键域名 `DISPUTED` 条目是否已获官方或权威证实；输出 `patches_3.jsonl` / `track_3.jsonl`。
  4. **极简回执与 QA 闭环**：各子代理仅向主控返回 `path | count | top_3_titles | failed_or_blocked_sources`（防止限流或搜空导致静默漏报）；主控统一执行 `patch-batch`、`ingest_intel.py` 与 `qa`，确认 `BAD_META=0`、`EN_INC=0`、`EN_TL=0`、`MULTI_CC=0` 后发布。

## 目录结构

- `AGENTS.md`：精简版每日巡检 SOP 与五条硬红线（启动固定上下文 ~4.8 KB）
- `docs/field_specs.md`：按需加载的完整枚举、0-Day/N-Day 区分、单一国家码、IOC 防误触规范与 JSON 示例
- `docs/search_matrix.md`：按需加载的 3 路独立检索与 8+ 语种原生关键词矩阵
- `config/watchlist.json`：全局收录开关、重点订阅规则（命中结果已下沉至 `incident_cli.py index` 的 `WL` 列）、威胁组织别名映射与 29 个 RSS/JSON/SEC 8-K 采集源配置
- `data/incidents.db`：SQLite 主库（`incidents`、`timeline`、`daily_runs`）
- `data/raw/`：多源采集脚本每日拉取的原始合并 JSON
- `data/evidence/`：UTF-8 无损净化网页与元数据缓存（已纳入 `.gitignore`，不随白名单推送 GitHub）
- `data/staging/`：子代理微批次 `track_*.jsonl` / `patches_*.jsonl` 暂存目录（已纳入 `.gitignore`，不随白名单推送 GitHub）
- `dashboard/index.html`：交互式静态看板（整合态势大盘地图与近 30 天活跃事件检索，支持按黑客组织/行业聚合视图、浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出与历史归档按需加载）
- `dashboard/overview.html`：独立版全球态势大盘与受害者分布地图页
- `dashboard/data.js`：由 `scripts/build_dashboard.py` 自动导出的近 30 天活跃热数据包
- `dashboard/incidents.json` / `dashboard/iocs.json` / `dashboard/latest.json` / `dashboard/cves.json`：供外部智能体读取的纯 JSON 接口
- `dashboard/archive/`：超过 30 天且无近期进展的安全事件按月拆分归档（`index.json` + `YYYY-MM.json`）
- `dashboard/index_standalone.html` + `dashboard/overview_standalone.html`：内联地图与活跃数据后的单文件离线版
- `reports/YYYY-MM-DD.md`：每日 Markdown 日报归档（支持同日多次入库去重合并）
- `outbox/telegram_msg.txt`：待推送给 Telegram 的精简摘要队列（跨日自动重置）
- `scripts/`：
  - `fetch_feeds.py`：多源自动化采集脚本与低风险 `DISPUTED` 宣称确定性模板预处理
  - `fetch_evidence.py`：UTF-8 无损网页净化缓存与带行号候选锚点提取工具
  - `incident_cli.py`：L0 总览（`summary`）、分页索引（`index`）、紧凑查看（`show`）、增量/批量事务更新（`patch` / `patch-batch`）、清理（`delete`）与 `qa` 验收工具
  - `db.py`：SQLite 存储、自动 Diff 引擎、繁简/日韩防覆盖（`_detect_text_lang` / `_keep_zh_or_new`）、泛首页 URL 隔离、日韩实体名规范化与单一国家码归一化
  - `ingest_intel.py`：支持 `.json`、`.jsonl` 与 `staging` 目录流式入库、`--no-build`、`--reset-recent`、同日归档与日报合并
  - `build_dashboard.py`：导出 `dashboard/data.js`、`incidents.json`、`iocs.json`、`latest.json`、`cves.json`、`archive/` 与双页单文件离线版（支持 `--publish` / `--push-github`）
  - `deploy_cloudflare.py`：将静态产物发布到 Cloudflare 并绑定 `incident-tracker.seckv.com`
  - `publish_daily_data.py`：QA 门禁、JSON/HTML 完整性核验与严格路径白名单 GitHub 自动推送
  - `send_telegram.sh`：读取 `outbox/telegram_msg.txt` 并调用 Telegram Bot API 推送

## 核心追踪维度与过滤能力

默认开启全球全量披露安全事件收录（`always_include_all_global: true`），围绕披露细节结构化标记与过滤：
- **归属国家/地区（`country_codes`）**：按母公司总部或主要管辖权单一归属（无单一具名主体归为 `GLOBAL`），在列表、详情、打印视图与 Markdown 导出中统一显示中文国家/地区名。
- **黑客组织（`threat_actor`）**：支持按黑客组织下拉筛选、快捷筛选「已归因组织」，以及「按黑客组织」聚合视图。
- **利用漏洞（`related_cves`）**：自动关联并完整显示 CVE 编号，支持快捷筛选「利用漏洞」与 `/cves.json` 关联检索。
- **攻击方式（`attack_method` / `attack_vector`）**：结构化支持漏洞利用、钓鱼/社工、凭证/会话劫持、供应链投毒、错误配置、恶意软件、AI 驱动攻击、DDoS、内部人员滥用等 10 类筛选。
- **是否使用 AI（`ai_used` / `ai_usage_detail`）**：区分 `CONFIRMED`（使用 AI）/ `SUSPECTED`（疑似 AI）/ `NONE`，记录深度伪造、LLM 辅助等细节并支持 KPI 与开关一键过滤。
- **资损级别（`loss_level` / `loss_estimate`）**：按特大（≥ \$10M）、重大（\$1M–\$10M）、中等（\$100K–\$1M）、轻度（< \$100K）与待披露分级标记与筛选。
- **属性标签与互斥时间视图**：多选属性标签（持续威胁、使用 AI、披露 IOC、利用漏洞、已归因组织、供应链波及、数据泄露、涉及勒索）可与互斥单选时间视图（今日发现 / 今日更新 / 近 24h 新增 / 近 24h 进展）叠加组合筛选；列表默认按披露时间倒序并支持切换按更新时间排序。

## 快速使用

1. **打开看板**：
   ```bash
   open dashboard/index.html
   ```
2. **配置采集源与重点订阅**：编辑 `config/watchlist.json`，随后重建看板：
   ```bash
   python3 scripts/build_dashboard.py
   ```
3. **执行多源采集并查看 L0 总览与待审索引**：
   ```bash
   python3 scripts/fetch_feeds.py
   python3 scripts/incident_cli.py summary
   python3 scripts/incident_cli.py index --new-since YYYY-MM-DD --exclude-disputed --limit 30 --offset 0
   ```
4. **联网抓取与按需核对证据**（存盘至 `data/evidence/YYYY-MM-DD/`，按行或正则无损查阅）：
   ```bash
   python3 scripts/fetch_evidence.py fetch https://example.com/advisory
   python3 scripts/fetch_evidence.py read data/evidence/YYYY-MM-DD/<file>.txt --grep "CVE-2026" --context 2
   ```
5. **批量合入存量补丁与流式入库新事件**：
   ```bash
   python3 scripts/incident_cli.py patch-batch data/staging/YYYY-MM-DD/patches_1.jsonl
   python3 scripts/ingest_intel.py data/staging/YYYY-MM-DD/ ai-daily-intel --no-build
   ```
6. **全库验收、发布 Cloudflare 并白名单推送每日数据至 GitHub**：
   ```bash
   python3 scripts/incident_cli.py qa
   python3 scripts/build_dashboard.py --publish --push-github
   ```
   > 若仅需发布 Cloudflare，可单独运行 `python3 scripts/deploy_cloudflare.py`（需先完成 `cf auth login`）；若仅需同步数据产物，可单独运行 `python3 scripts/publish_daily_data.py`（支持 `--dry-run` 预检）。
7. **发送 Telegram 日报**（需配置 `TELEGRAM_TOKEN` 与 `TELEGRAM_CHAT_ID`）：
   ```bash
   bash scripts/send_telegram.sh
   ```
