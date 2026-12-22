# AGENTS.md — Incident Tracker 全球安全事件每日巡检与校对规范

本仓库是一个**零第三方依赖（纯 Python 3 标准库 + SQLite + 纯静态 HTML 看板）**的全球安全事件情报与态势追踪库，覆盖**全球所有公开发生与披露的安全事件**。任何加载本目录的 AI 智能体在执行每日更新、手工补充或数据修复时，必须严格遵循以下标准作业程序（SOP）。

## 1. 目录与核心文件

- `config/watchlist.json`：全局收录开关（默认 `always_include_all_global: true` 收录全球全量披露安全事件）、重点订阅高亮规则（`subscriptions`）、威胁组织别名映射（`actor_aliases`）与多源 RSS/JSON 采集配置（`feeds`）。
- `data/incidents.db`：SQLite 主库，包含 `incidents`、`timeline`、`daily_runs` 三张表。
- `data/raw/feeds_YYYY-MM-DD.json`：多源采集脚本输出的原始合并数据。
- `scripts/fetch_feeds.py`：多源自动化采集脚本（读取 `config/watchlist.json` 中启用的 RSS/Atom、JSON 与 SEC EDGAR 8-K 情报源），自动识别事件类型、攻击方式、关联 CVE、AI 使用信号与资损级别。
- `scripts/db.py`：数据库 Schema、状态/归因/漏洞/AI/资损/数据泄露/IOC 自动 Diff 引擎及中文防覆盖逻辑（`_keep_zh_or_new`）。
- `scripts/ingest_intel.py`：将结构化 JSON 写入 `data/incidents.db`、生成 `reports/YYYY-MM-DD.md` 与 `outbox/telegram_msg.txt`，并自动触发看板重建。
- `scripts/build_dashboard.py`：导出近 30 天活跃及持续发酵事件至 `dashboard/data.js`、`dashboard/incidents.json`、`dashboard/iocs.json`、`dashboard/index_standalone.html` 与 `dashboard/overview_standalone.html`，并将 30 天前无近期进展的历史记录按月拆分输出到 `dashboard/archive/`（支持 `--publish` 参数自动发布）。
- `scripts/deploy_cloudflare.py`：使用 `cf deploy --prebuilt` 将 `dashboard/index_standalone.html`（作为 `index.html`）、`dashboard/overview_standalone.html`（作为 `overview.html`）、`dashboard/incidents.json`、`dashboard/iocs.json`、`dashboard/latest.json`、`dashboard/cves.json` 与 `dashboard/archive/` 发布到 Cloudflare，并绑定域名 `incident-tracker.seckv.com`。
- `scripts/publish_daily_data.py`：在零异常验收（`BAD_META=0`、`EN_INC=0`、`EN_TL=0`）与 JSON/HTML 完整性门禁通过后，仅按严格白名单暂存每日数据、日报与导出看板产物并安全提交推送至 GitHub（严禁混入代码或配置变更）。
- `dashboard/index.html` + `dashboard/overview.html` + `dashboard/data.js`：日常静态看板（整合态势大盘地图与多维事件检索，支持浅色/深色自动跟随、一键复制、Markdown/JSON/PDF 导出）。
- `dashboard/index_standalone.html` + `dashboard/overview_standalone.html`：将 `world_map.js` 与 `data.js` 内联后的单文件离线版，用于外部分享与线上发布。

## 2. 每日「脚本 + AI 全量校对与检索」双引擎 SOP

每次执行每日巡检（推荐频率：每日约东八区 07:30，与 `vuln-tracker` 07:00 错峰）时，按顺序完成以下 5 步：

### Step 1：读取配置
读取 `config/watchlist.json`，确认全球全量收录模式、重点订阅高亮规则及已启用情报源。

### Step 2：运行多源采集脚本
```bash
python3 scripts/fetch_feeds.py
```

### Step 3：AI 全球全量安全事件「四路独立搜索」与存量核验
**严禁仅围绕 `fetch_feeds.py` 抓取结果做校对，必须脱离固定源独立开展联网泛搜索**，全面检索过去 24–48 小时**全球所有公开披露的安全事件**（不限行业与地区）：
1. **四路强制独立搜索矩阵**：
   - **监管与上市披露**：检索美国 SEC Form 8-K（Item 1.05 / Item 8.01 网络安全披露）、香港证监会（SFC）/港交所（HKEX）/HKCERT、日本金融厅（FSA）、印度 BSE/NSE（含 `suspicious activity` / `cloud` / `precautionary` 停摆披露）、ASX/金融监管通报及美欧亚各国 CERT 警报（`CISA`、`CERT-AgID / CSIRT Italia`、`NCSC-UK`、`BSI`、`ANSSI`、`JPCERT`、`ACSC`、`CERT-In`）；**注意：各国 CERT 发布的纯 CISA KEV 录入、修补红线（deadline）或厂商补丁公告若无具体具名受害组织或实体攻击活动，统一归口 `vuln-tracker`，不收录为本库安全事件**；
   - **重大业务中断与勒索/泄露**：检索全球金融、医疗、制造、零售、交通等关键行业 `cyberattack` / `outage` / `service disruption` / `systems offline` / `precautionary suspension` / `data breach` 事件；
   - **AI 驱动与供应链/0-Day**：专项检索 `AI-driven cyberattack`、大模型工具投毒、CI/CD 供应链攻击与在野 0-Day 攻击活动；
   - **“故障转入侵”与跨区域非英语补盲**：回溯近期持续多日未明原因的重大技术停摆或云异常预防性关停是否源于攻击活动，并按多语种原生检索词矩阵每日定向补盲，覆盖亚太与欧洲高价值非英语生态：
     - **繁体中文（港台供应链/金融/券商）**：`資安事件`、`駭客`、`黑客入侵`、`券商遭駭`、`未授權交易`、`勒索軟體`、`個資外洩`、`資料外洩`、`重大訊息 資安`；
     - **简体中文（内地/港股中资券商）**：`券商 被黑`、`证券 入侵`、`未授权交易`、`证监会 通函`、`黑客入侵`、`数据泄露`；
     - **日语（日企、券商与关键基础设施）**：`不正アクセス`、`情報漏洩`、`情報漏えい`、`ランサムウェア`、`サイバー攻撃`、`システム障害 お詫び`、`証券 不正アクセス`、`信託 不正アクセス`；
     - **韩语（金融/电信/财阀与 KISA）**：`해킹`、`랜섬웨어`、`개인정보 유출`、`침해사고`、`KISA`；
     - **德语与法语（欧洲工业/医疗/GDPR）**：`Cyberangriff` / `Datenleck` / `Erpressung`（德）、`cyberattaque` / `rançongiciel` / `fuite de données`（法）；
     - **西/葡与东欧（伊比利亚/拉美/乌俄前线）**：`ciberataque` / `brecha de datos` / `vazamento de dados`（西/葡）、`кібератака` / `CERT-UA`（乌/俄）；
2. **六大核心维度必核验**：针对每起事件，从官方声明、监管披露（如 SEC 8-K / 官方状态页 / CERT 警报）或权威安全研究报告中重点核实并提取：
   - **被攻击行业（`industry_category` + `industry`）**：规范归类所属行业枚举，并在 `industry` 补充具体细分行业；
   - **黑客组织（`threat_actor`）**：确认归因组织/勒索家族名（未归因填 `待归因`）；
   - **利用漏洞（`related_cves`）**：提取所有明确被利用的 CVE 编号（无漏洞利用留 `[]`）；
   - **攻击方式（`attack_method` + `attack_vector`）**：规范归类攻击方式并写明初始入侵路径；
   - **是否使用 AI（`ai_used` + `ai_usage_detail`）**：明确标记 `CONFIRMED` / `SUSPECTED` / `NONE`，若涉及 AI（如 Deepfake 语音/视频社工、LLM 钓鱼/多态木马、AI 自动化利用等）须在 `ai_usage_detail` 写明具体方式；
   - **资损级别（`loss_level` + `loss_estimate`）**：按标准分级（`CATASTROPHIC` ≥ \$10M、`MAJOR` \$1M–\$10M、`MODERATE` \$100K–\$1M、`MINOR` < \$100K、`NONE_OR_UNKNOWN`）并在 `loss_estimate` 注明披露来源的金额或业务损失规模；
3. **存量事件进展追踪**：核查 `ONGOING` / `INVESTIGATING` 状态事件的新增归因、漏洞披露、AI 研判、资损更新、IOC 发布或遏制恢复进展；
4. **重点 / 缺项强制联网补盲**：凡 `severity = CRITICAL`、`ai_used != NONE`、`loss_level` 为 `CATASTROPHIC`/`MAJOR` 或命中 `config/watchlist.json` 重点订阅的事件，若缺少 `victim`、`threat_actor`、`attack_vector`、`loss_estimate`、`iocs`、`detection_and_hunting`、`response_actions` 或 `mitigation`，**必须**追查官方公告或原研究团队报告正文补齐；若官方确未披露，明确注明待披露/待归因，严禁编造。

### Step 4：全量数据 AI 校对与中文化（必做）
1. **真实性红线**：所有受害方、黑客组织、CVE 编号、AI 使用细节、资损金额、IOC 与 URL 均须来自一手或权威披露，**严禁编造**；存疑或单方勒索宣称标为 `status: "DISPUTED"`。
2. **枚举规范**：
   - `industry_category`：`GOVERNMENT` / `FINANCE_CRYPTO` / `TECH_CLOUD` / `MANUFACTURING` / `HEALTHCARE` / `ENERGY_UTILITIES` / `TELECOM_ISP` / `RETAIL_COMMERCE` / `TRANSPORT_AVIATION` / `EDUCATION` / `CRITICAL_INFRA` / `CROSS_INDUSTRY` / `OTHER`
   - `incident_type`：`RANSOMWARE` / `DATA_BREACH` / `SUPPLY_CHAIN` / `APT_ESPIONAGE` / `ZERO_DAY_CAMPAIGN` / `NDAY_EXPLOIT_CAMPAIGN` / `CLOUD_IDENTITY` / `DDOS_OUTAGE` / `CRYPTO_HEIST` / `OTHER`
   - **0-Day 与 N-Day 严格区分原则**：`ZERO_DAY_CAMPAIGN` 仅用于厂商尚无正式补丁或处于未修补零日窗口期的在野利用事件；一旦官方已公开发布修复版本或补丁，存量事件更新时须将 `incident_type` 迁出为 `NDAY_EXPLOIT_CAMPAIGN`（或按实际危害主属性归为 `RANSOMWARE` / `DATA_BREACH` 等），并在 `timeline` 保留最初 0-Day 披露记录。
   - **`country_codes` 单一归属原则**：每起事件仅允许填写**1 个**归属代码（避免国家/地区排行重复计数）。具名受害机构/企业一律按**母公司总部或主要管辖权**填唯一 ISO-2 国家码（例如韩国 LG 集团多国工厂停产仅填 `["KR"]`，富士康仅填 `["TW"]`）；无单一具名受害主体的跨国/全球活动或联合执法行动统一填 `["GLOBAL"]`。受波及国家和业务范围仅写入 `summary` 与 `impact_scope`。
   - `attack_method`：`VULN_EXPLOIT` / `PHISHING_SOCIAL` / `CREDENTIAL_ABUSE` / `SUPPLY_CHAIN` / `MISCONFIG` / `MALWARE_LOADER` / `DDOS_FLOOD` / `INSIDER_ABUSE` / `AI_DRIVEN` / `UNKNOWN`
   - `ai_used`：`CONFIRMED` / `SUSPECTED` / `NONE`
   - `loss_level`：`CATASTROPHIC` / `MAJOR` / `MODERATE` / `MINOR` / `NONE_OR_UNKNOWN`
   - `status`：`ONGOING` / `INVESTIGATING` / `CONTAINED` / `RESOLVED` / `DISPUTED`
3. **噪音剔除、漏洞事件准入红线与中文化规范**：
   - **纯漏洞/KEV 通报准入红线**：仅涉及“CISA 列入 KEV / 联邦修补期限（redline/deadline）/ 厂商发布补丁”但**无具体具名受害机构、无已知黑客团伙、无实体恶意载荷或技术 IOC（IP、域名、哈希、URL）**的纯脆弱性通报，一律归口 `vuln-tracker`，**严禁作为独立安全事件入库**（若已有具名受害事件利用该漏洞，仅补充进对应事件的 `related_cves` 与 `timeline`）；
   - 剔除脚本自动抓取混入的非安全事件噪音（如纯漏洞播报/补丁通知而无实际受害主体或攻击活动、行业研讨会/综述报告、或缺乏权威佐证的杂项资讯，可从 `data/incidents.db` 清理；单方未证实勒索宣称须标为 `status: "DISPUTED"`）；
   - 保留原名（受害方、黑客组织、CVE、MITRE TTP、IOC），其余研判字段统一精炼 SOC 中文，严格区分 `response_actions`（官方/根治处置）与 `mitigation`（临时缓解），列表要点使用 `1. ...\n2. ...` 换行格式；
   - **IOC 结构化提取规范**：凡官方或权威安全研究披露了具体 IP、恶意域名、URL/恶意路径或文件哈希（MD5/SHA1/SHA256），须使用 `[.]` / `hxxp` 防误触格式明确写入 `iocs` 字段，便于 `extract_iocs()` 自动抽取至 `dashboard/iocs.json` 与前端「IOC 防护清单」视图供企业快速封堵预防；若确未公开技术 IOC，明确注明待披露。

### Step 5：入库、重建看板、零异常验收与发布
1. 将本次 AI 补盲、进展更新与深度研判结果写入 `data/daily_YYYY-MM-DD.json` 并入库：
   ```bash
   python3 scripts/ingest_intel.py data/daily_YYYY-MM-DD.json ai-daily-intel
   ```
2. 若对 `data/incidents.db` 做了批量汉化、字段修复或噪音清理，重新生成双版本看板：
   ```bash
   python3 scripts/build_dashboard.py
   ```
3. **交付前必须执行全库验收**，确认 `BAD_META=0`、`EN_INC=0`、`EN_TL=0`（同时清理所有临时 `tmp_*.json` 文件）：
   ```bash
   python3 - << 'EOF'
   import sqlite3
   conn = sqlite3.connect("data/incidents.db")
   conn.row_factory = sqlite3.Row
   has_zh = lambda s: any("\u4e00" <= ch <= "\u9fff" for ch in (s or ""))
   rows = conn.execute("SELECT * FROM incidents").fetchall()
   tl = conn.execute("SELECT id, incident_id, title, detail FROM timeline").fetchall()
   bad_meta = [r["incident_id"] for r in rows if not (r["victim"] or "").strip() or not (r["incident_type"] or "").strip()]
   en_inc = [(r["incident_id"], f) for r in rows for f in ("title", "summary", "response_actions") if (r[f] or "").strip() and not has_zh(r[f])]
   en_tl = [r["id"] for r in tl if ((r["title"] or "").strip() and not has_zh(r["title"])) or ((r["detail"] or "").strip() and not has_zh(r["detail"]))]
   print(f"TOTAL={len(rows)} TIMELINE={len(tl)} BAD_META={len(bad_meta)} EN_INC={len(en_inc)} EN_TL={len(en_tl)}")
   EOF
   ```
4. **发布最新独立版看板到 Cloudflare 并自动推送数据产物到 GitHub（零异常验收通过后必做）**：
   将最新的 `dashboard/index_standalone.html` 等产物发布至 Cloudflare（`https://incident-tracker.seckv.com/`），并在通过 QA 与白名单校验后自动提交推送数据/日报/静态产物至 GitHub：
   ```bash
   python3 scripts/build_dashboard.py --publish --push-github
   ```
   > 也可在仅需同步数据时单独运行 `python3 scripts/publish_daily_data.py`（支持 `--dry-run` 预检）；该机制严格排除 `scripts/`、`config/`、`AGENTS.md`、`dashboard/index.html`、`dashboard/overview.html` 等代码与配置变更，若暂存区已存在非白名单文件会自动中止。常规代码与配置改动仍须走人工确认与 `code-review-checker` 审查。

## 3. 入库 JSON 结构示例（`data/daily_YYYY-MM-DD.json`）

```json
{
  "incidents": [
    {
      "incident_id": "INC-20261215-EXAMPLE",
      "title": "示例金融机构遭遇 AI 深度伪造社工与边界漏洞组合入侵事件",
      "victim": "Example Bank",
      "industry": "银行业与零售金融",
      "industry_category": "FINANCE_CRYPTO",
      "region": "欧洲",
      "incident_type": "DATA_BREACH",
      "threat_actor": "Scattered Spider",
      "severity": "CRITICAL",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": true,
      "ransom_demanded": true,
      "supply_chain_impact": false,
      "ai_used": "CONFIRMED",
      "ai_usage_detail": "攻击者使用 AI 语音克隆冒充 IT 运维诱骗客服重置 MFA。",
      "loss_level": "CATASTROPHIC",
      "loss_estimate": "披露直接与应急处置损失预计超过 $1,500 万美元",
      "attack_method": "VULN_EXPLOIT",
      "attack_vector": "先通过 AI 语音钓鱼获取初始凭据，再利用边缘网关漏洞横向提权。",
      "related_cves": ["CVE-2026-XXXXX"],
      "mitre_ttps": "T1566.004, T1190, T1567",
      "impact_scope": "1. 核心客户门户中断 18 小时；\n2. 约 45 万条客户资料疑似外泄。",
      "iocs": "1. 恶意回连域名：example-c2[.]invalid",
      "detection_and_hunting": "1. 核查边缘网关版本与 CVE-2026-XXXXX 修补状态；\n2. 审计近 30 天 MFA 重置与高权账号异常登录；\n3. 回溯出站 DNS/代理日志排查上述 IOC。",
      "summary": "简明 SOC 中文事件态势与技术概要。",
      "response_actions": "1. 升级边缘网关至官方安全版本；\n2. 强制全员重置高危凭据并启用防钓鱼 FIDO2 MFA。",
      "mitigation": "1. 临时收紧高权限 MFA 重置人工复核流程；\n2. 封禁披露的恶意回连基础设施。",
      "official_url": "<官方公告 URL>",
      "agent_prompt": "",
      "references": ["<官方公告或权威报告 URL>"],
      "incident_date": "2026-12-14",
      "disclosed_date": "2026-12-15",
      "timeline": [
        {
          "event_date": "2026-12-15",
          "event_type": "DISCLOSED",
          "title": "官方发布安全事件公告并披露初步影响",
          "detail": "确认发生未授权访问及数据窃取，正在配合监管与外部取证团队调查。",
          "source_url": "<来源公告 URL>"
        }
      ]
    }
  ]
}
```
