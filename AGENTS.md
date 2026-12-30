# AGENTS.md — Incident Tracker 每日巡检与校对规范

本仓库为**零第三方依赖（纯 Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的全球安全事件情报库，默认收录全球全量公开披露安全事件（`config/watchlist.json` 无需人工通读，重点订阅命中已下沉到 `incident_cli.py index` 的 `WL` 列）。

## 五条硬红线（任何子代理必守）

1. **真实直链**：所有受害方、组织、CVE、资损、IOC 与 URL 须来自一手或权威披露，严禁编造或填入搜索重定向废链。
2. **单一国家码**：`country_codes` 仅填 **1 个**代码；具名机构按母公司总部/主要管辖权填唯一 ISO-2 码，无单一具名主体统一填 `["GLOBAL"]`。
3. **简体中文**：保留原名（受害方、黑客组织、CVE、MITRE TTP、IOC），其余研判字段统一精炼简体中文。
4. **0-Day / N-Day 区分**：官方已发布补丁后不得保留 `ZERO_DAY_CAMPAIGN`，须迁出为 `NDAY_EXPLOIT_CAMPAIGN` 或实际危害类型。
5. **纯漏洞禁入**：无具名受害机构、无攻击团伙、无实体载荷或 IOC 的纯 CISA KEV/修补红线通报归口 `vuln-tracker`，严禁独立入库。

> 完整枚举、字段规范与 JSON 示例按需读取 [docs/field_specs.md](docs/field_specs.md)；外部搜索词矩阵按路读取 [docs/search_matrix.md](docs/search_matrix.md)。

## 核心脚本与产物

- `scripts/fetch_feeds.py`：多源采集；预过滤纯漏洞通报与非事件行业新闻（MOU/年度普查/周报等，落盘 `data/raw/filtered_YYYY-MM-DD.json`），对 `gnews-*` 同批次按脚本聚类去重，并将命中近 14 天存量实体的续报 RSS 分流至线索池 `data/raw/pending_clues_YYYY-MM-DD.json`（不新建废单、不静默丢弃）；对未命中重点订阅且非高危行业/域名的单方 `DISPUTED` 宣称自动生成简体标准模板。
- `scripts/fetch_evidence.py`：UTF-8 无损网页净化与缓存（`data/evidence/<YYYY-MM-DD>/`），自动剥离导航/页脚/侧边栏壳与拦截搜索重定向/Google News 包装链，支持单次 `fetch <URL1> <URL2>...` 批量抓取（建议每批 4–6 条）并返回紧凑 `preview` 与带行号候选锚点（严禁直接作终值入库），支持 `read --lines` / `--grep`。
- `scripts/incident_cli.py`：L0 `summary`（含 `pending_clues`）、`clues` 线索池视图（标记 `UPD` 高优进展）、分页 `index`（`WL` 订阅命中、`M:` 缺项简码 `V/A/I/L/R` 对应 victim/actor/iocs/loss/response，`--watchlist-only` / `--exclude-disputed` / `--offset` / `--type`）、紧凑 `show`、`patch` / `patch-batch`（支持多文件原子提交与跨文件 `duplicate_ids` 预警；`summary` 译为简体时自动联动同步同源外文 `DISCLOSED` 时间线，避免二次回修）、`delete` / `delete-timeline` 与 `qa`。
- `scripts/db.py`：Schema、Diff 引擎、受害方中英别名跨源去重（7 天窗口）、繁简/日韩防覆盖、泛首页 URL 隔离与单一国家码归一化。
- `scripts/ingest_intel.py`：支持单 `.json` / `.jsonl` 或 `data/staging/<YYYY-MM-DD>/` 目录流式入库、`--no-build`、按 `incident_id` 合并写出 `data/daily_YYYY-MM-DD.json`；默认仅清理早于今日的 `has_recent_update`（`--reset-recent` 可显式全清）。
- `scripts/build_dashboard.py` + `scripts/deploy_cloudflare.py` + `scripts/publish_daily_data.py`：看板导出、Cloudflare 部署与白名单 QA 门禁 GitHub 自动推送。

## 每日 5 步 SOP

### Step 1：采集与 L0 总览
```bash
python3 scripts/fetch_feeds.py
python3 scripts/incident_cli.py summary
python3 scripts/incident_cli.py clues --limit 40
python3 scripts/incident_cli.py index --new-since YYYY-MM-DD --exclude-disputed --limit 30 --offset 0
python3 scripts/incident_cli.py index --non-zh --limit 30
```
> 严禁整份读取 `data/raw/feeds_*.json` 或 `data/daily_*.json`；先看 `summary`，再按需分页 `index` 和单条 `show --fields`（查时间线须加 `--with-timeline`，勿把 `timeline` 写入 `--fields`）。

### Step 2：3 路并发子代理检索与核验（磁盘微批次交接）
按 [docs/search_matrix.md](docs/search_matrix.md) 派发 3 个独立子代理（各自只读自己那一路），严格执行**写属权隔离**避免跨路重复修同一事件：
1. **路 1（监管/英文重大事件与供应链）**：新事件写 `data/staging/YYYY-MM-DD/track_1.jsonl`；对已入库事件仅增量追加 `add_refs` / `append_timeline` / `append_iocs` 写 `patches_1.jsonl`，不重写其 `summary`/`status`。
2. **路 2（8+ 语种非英语补盲）**：新事件写 `track_2.jsonl`；对已入库事件仅增量追加 `add_refs` / `append_timeline` / `append_iocs` 写 `patches_2.jsonl`，不重写其 `summary`/`status`。
3. **路 3（存量进展、`clues` 线索池、`non-zh` 与近 7 天高危 `DISPUTED` 反查）**：独占存量事件的 `title`/`summary`/`status` 翻译与状态更新，并统一消费 `incident_cli.py clues`（旧闻复述跳过、真新进展补 `patches_3.jsonl`、误命中新事写 `track_3.jsonl`）。

**子代理必须返回极简回执**：`path | count | top_3_titles | failed_or_blocked_sources`（防止限流/搜空造成静默漏报）。抓页统一走 `python3 scripts/fetch_evidence.py fetch '<URL1>' '<URL2>' ...` 批量核实正文（每批 4–6 条直链，URL 须单引号包裹防 `zsh` 展开 `?`）；内联 Python 校验/查询统一用 `<< 'EOF'` heredoc（避免 `python3 -c` f-string 引号转义报错）。

### Step 3：批量合入存量补丁与噪音清理
```bash
python3 scripts/incident_cli.py patch-batch data/staging/YYYY-MM-DD/patches_*.jsonl
# 单次原子提交所有补丁并检出跨文件 duplicate_ids；噪音用 delete <ID...> 清理
```

### Step 4：新事件流式入库与归档合并
```bash
python3 scripts/ingest_intel.py data/staging/YYYY-MM-DD/ ai-daily-intel --no-build
```
（自动跳过 `patches*.jsonl`，按 `incident_id` 安全合并进 `data/daily_YYYY-MM-DD.json` 且不冲掉同日 `has_recent_update`。）

### Step 5：全库验收、重建发布与白名单推送
```bash
python3 scripts/incident_cli.py qa
python3 scripts/build_dashboard.py --publish --push-github
```
验收须确认 `BAD_META=0`、`EN_INC=0`、`EN_TL=0`、`MULTI_CC=0`；`data/evidence/` 与 `data/staging/` 已在 `.gitignore` 中排除，不会干扰 `publish_daily_data.py` 白名单。
