# 全球独立检索矩阵（按路按需加载）

子代理仅加载自己负责的那一路，严禁无差别全量检索。核实正文时统一使用 `python3 scripts/fetch_evidence.py fetch <URL>` 缓存并按行读取，不要直接贴入整页 HTML。

## 路 1：监管披露、重大业务中断与 AI / 供应链 / 0-Day（英文主路）

- **监管与上市披露**：美国 SEC Form 8-K（Item 1.05 / Item 8.01）、香港证监会（SFC）/港交所（HKEX）/HKCERT、日本金融厅（FSA）、印度 BSE/NSE（`suspicious activity` / `cloud` / `precautionary`）、ASX 与各国 CERT（`CISA`、`CERT-AgID / CSIRT Italia`、`NCSC-UK`、`BSI`、`ANSSI`、`JPCERT`、`ACSC`、`CERT-In`）。
  - *排除*：纯 CISA KEV 录入、联邦修补期限（deadline）或厂商补丁公告（无具名受害组织或实体攻击活动）统一归口 `vuln-tracker`。
- **重大中断、勒索与数据泄露**：覆盖金融、医疗、制造、零售、交通等关键行业 `cyberattack` / `outage` / `service disruption` / `systems offline` / `precautionary suspension` / `data breach`。
- **AI 驱动、供应链与 0-Day**：`AI-driven cyberattack`、大模型工具投毒（如 Claude Code/Codex/MCP/npm）、CI/CD 供应链攻击与在野 0-Day 活动。
- **“故障转入侵”回溯**：复核持续多日未明原因的技术停摆或云异常预防性关停是否已披露源于网络攻击。

## 路 2：8+ 语种非英语生态定向补盲

- **繁体中文（港台供应链/金融/券商）**：`資安事件`、`駭客`、`黑客入侵`、`券商遭駭`、`未授權交易`、`勒索軟體`、`個資外洩`、`資料外洩`、`重大訊息 資安`
- **简体中文（内地/港股中资券商）**：`券商 被黑`、`证券 入侵`、`未授权交易`、`证监会 通函`、`黑客入侵`、`数据泄露`
- **日语（日企、券商与关键基础设施）**：`不正アクセス`、`情報漏洩`、`情報漏えい`、`ランサムウェア`、`サイバー攻撃`、`システム障害 お詫び`、`証券 不正アクセス`、`信託 不正アクセス`
- **韩语（金融/电信/财阀与 KISA）**：`해킹`、`랜섬웨어`、`개인정보 유출`、`침해사고`、`KISA`
- **德语与法语（欧洲工业/医疗/GDPR）**：`Cyberangriff` / `Datenleck` / `Erpressung`（德）、`cyberattaque` / `rançongiciel` / `fuite de données`（法）
- **西/葡与东欧（伊比利亚/拉美/乌俄前线）**：`ciberataque` / `brecha de datos` / `vazamento de dados`（西/葡）、`кібератака` / `CERT-UA`（乌/俄）

## 路 3：存量进展核验、`non-zh` 修复与近 7 天 `DISPUTED` 反查

- 先跑 `python3 scripts/incident_cli.py index --status ONGOING --exclude-disputed --limit 30` 与 `--watchlist-only` 锁定重点存量，联网核查归因、漏洞、AI 研判、资损更新、IOC 与恢复进展。
- 跑 `python3 scripts/incident_cli.py index --non-zh --limit 40` 核对遗留繁体/日文/韩文标题（保留品牌原名除外）。
- 跑 `python3 scripts/incident_cli.py index --status DISPUTED --since <7天前> --limit 30`，对高危行业（`GOVERNMENT` / `FINANCE_CRYPTO` / `HEALTHCARE` / `ENERGY_UTILITIES` / `TRANSPORT_AVIATION` / `CRITICAL_INFRA`）与 `.gov` / `.mil` / `.edu` 受害方反查是否已有官方或权威媒体证实；一旦证实，通过 `patches_3.jsonl` 升级状态与来源。
