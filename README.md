# Incident Tracker — 全球安全事件情报与态势追踪看板

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

轻量、零第三方依赖（纯 Python 3 标准库 + SQLite + 静态 HTML）的**全球安全事件**采集、存量事态进展追踪与可视化看板（架构与交互体系对标 `vuln-tracker`）。

> 若使用 AI 智能体（Claude Code / Codex / Cursor / OpenClaw / Gemini 等）接管每日巡检与数据校对，请直接阅读根目录的 [`AGENTS.md`](./AGENTS.md)。

## 目录结构

- `AGENTS.md`：AI 每日双引擎巡检、全量数据校对、中文化与验收规范（SOP）
- `config/watchlist.json`：全局收录开关、重点订阅规则、威胁组织别名映射与多源 RSS/JSON 采集配置
- `data/incidents.db`：SQLite 主库（`incidents`、`timeline`、`daily_runs`）
- `data/raw/`：多源采集脚本每日拉取的原始合并 JSON
- `dashboard/index.html`：交互式静态看板（整合态势大盘地图与近 30 天活跃事件检索，支持按黑客组织/行业聚合视图、浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出与历史归档按需加载）
- `dashboard/overview.html`：独立版全球态势大盘与受害者分布地图页
- `dashboard/data.js`：由 `scripts/build_dashboard.py` 自动导出的近 30 天活跃热数据包
- `dashboard/incidents.json`：供外部智能体直接读取的纯 JSON 活跃安全事件接口（发布后位于 `https://incident-tracker.seckv.com/incidents.json`）
- `dashboard/iocs.json`：自动提取去重后的企业快速预防 IOC 防护接口，按 IP、域名、URL/路径与文件哈希分类输出（发布后位于 `https://incident-tracker.seckv.com/iocs.json`）
- `dashboard/archive/`：超过 30 天且无近期进展的安全事件按月拆分归档（`index.json` + `YYYY-MM.json`）
- `dashboard/index_standalone.html` + `dashboard/overview_standalone.html`：内联地图与活跃数据后的单文件离线版，便于单独发送或分享
- `reports/YYYY-MM-DD.md`：每日 Markdown 日报归档
- `outbox/telegram_msg.txt`：待推送给 Telegram 的精简摘要队列
- `scripts/`：
  - `fetch_feeds.py`：多源自动化采集脚本（支持 RSS 2.0 / Atom / JSON 与 SEC EDGAR 8-K 检索，覆盖 BleepingComputer、The Hacker News、SecurityWeek、The Record、TechCrunch Security、Dark Reading、DataBreaches.net、CISA Advisories、Ransomware.live 与 SEC 8-K）
  - `db.py`：SQLite 存储、状态/归因/AI/资损/IOC 自动 Diff 引擎及中文防覆盖保护
  - `ingest_intel.py`：将结构化情报 JSON 写入数据库、生成日报并触发看板重建
  - `build_dashboard.py`：同步生成 `dashboard/data.js`、`dashboard/incidents.json`、`dashboard/iocs.json`、`dashboard/archive/` 与双页单文件离线版（支持 `--publish` 发布）
  - `deploy_cloudflare.py`：将 `dashboard/index_standalone.html`（作为 `index.html`）、`dashboard/overview_standalone.html`（作为 `overview.html`）、`incidents.json`、`iocs.json` 与 `archive/` 发布到 Cloudflare 并绑定 `incident-tracker.seckv.com`
  - `send_telegram.sh`：读取 `outbox/telegram_msg.txt` 并调用 Telegram Bot API 推送

## 核心追踪维度与过滤能力

默认开启全球全量披露安全事件收录（`always_include_all_global: true`），围绕披露细节结构化标记与过滤：
- **黑客组织（`threat_actor`）**：支持按黑客组织下拉筛选、快捷筛选「已归因组织」，以及「按黑客组织」聚合视图。
- **利用漏洞（`related_cves`）**：自动关联并高亮 CVE 编号，支持快捷筛选「利用漏洞」。
- **攻击方式（`attack_method` / `attack_vector`）**：结构化支持漏洞利用、钓鱼/社工、凭证/会话劫持、供应链投毒、错误配置、恶意软件、AI 驱动攻击、DDoS、内部人员滥用等 10 类筛选。
- **是否使用 AI（`ai_used` / `ai_usage_detail`）**：区分 `CONFIRMED`（使用 AI）/ `SUSPECTED`（疑似 AI）/ `NONE`，记录深度伪造、LLM 辅助等细节并支持 KPI 与开关一键过滤。
- **资损级别（`loss_level` / `loss_estimate`）**：按特大（≥ \$10M）、重大（\$1M–\$10M）、中等（\$100K–\$1M）、轻度（< \$100K）与待披露分级标记与筛选。
- **事态与影响信号**：持续威胁、供应链波及、数据泄露、涉及勒索、近 24h 新增/进展，以及自动 Diff 驱动的进展时间线。

## 快速使用

1. **打开看板**：
   ```bash
   open dashboard/index.html
   ```
2. **配置采集源与重点订阅**：编辑 `config/watchlist.json`，随后重建看板：
   ```bash
   python3 scripts/build_dashboard.py
   ```
3. **执行多源采集**：
   ```bash
   python3 scripts/fetch_feeds.py
   ```
4. **导入 AI 研判或手工整理的 JSON 安全事件**：
   ```bash
   python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel
   ```
5. **发布独立版看板到 Cloudflare**（访问域名 `https://incident-tracker.seckv.com/`，需先完成 `cf auth login`）：
   ```bash
   python3 scripts/deploy_cloudflare.py
   ```
   也可以在执行 `python3 scripts/build_dashboard.py --publish` 或 `python3 scripts/ingest_intel.py <json> <label> --publish` 时一步完成构建与发布。
6. **发送 Telegram 日报**（需配置 `TELEGRAM_TOKEN` 与 `TELEGRAM_CHAT_ID`）：
   ```bash
   bash scripts/send_telegram.sh
   ```
