# 字段与入库规范（按需加载）

本文件用于全新事件入库（`data/staging/YYYY-MM-DD/track_*.jsonl` / `data/daily_YYYY-MM-DD.json`）及 `incident_cli.py patch` 字段校对。

## 1. 核心枚举值

- `industry_category`：`GOVERNMENT` / `FINANCE_CRYPTO` / `TECH_CLOUD` / `MANUFACTURING` / `HEALTHCARE` / `ENERGY_UTILITIES` / `TELECOM_ISP` / `RETAIL_COMMERCE` / `TRANSPORT_AVIATION` / `EDUCATION` / `CRITICAL_INFRA` / `CROSS_INDUSTRY` / `OTHER`
- `incident_type`：`RANSOMWARE` / `DATA_BREACH` / `SUPPLY_CHAIN` / `APT_ESPIONAGE` / `ZERO_DAY_CAMPAIGN` / `NDAY_EXPLOIT_CAMPAIGN` / `CLOUD_IDENTITY` / `DDOS_OUTAGE` / `CRYPTO_HEIST` / `OTHER`
- `attack_method`：`VULN_EXPLOIT` / `PHISHING_SOCIAL` / `CREDENTIAL_ABUSE` / `SUPPLY_CHAIN` / `MISCONFIG` / `MALWARE_LOADER` / `DDOS_FLOOD` / `INSIDER_ABUSE` / `AI_DRIVEN` / `UNKNOWN`
- `ai_used`：`CONFIRMED` / `SUSPECTED` / `NONE`
- `loss_level`：`CATASTROPHIC`（≥ \$10M）/ `MAJOR`（\$1M–\$10M）/ `MODERATE`（\$100K–\$1M）/ `MINOR`（< \$100K）/ `NONE_OR_UNKNOWN`
- `status`：`ONGOING` / `INVESTIGATING` / `CONTAINED` / `RESOLVED` / `DISPUTED`

## 2. 六大必核验维度

1. **被攻击行业（`industry_category` + `industry`）**：规范枚举并在 `industry` 写明细分行业。
2. **黑客组织（`threat_actor`）**：归因组织/勒索家族名（未归因填 `待归因`）。
3. **利用漏洞（`related_cves`）**：提取所有明确被利用的 CVE 编号（无则留 `[]`）。
4. **攻击方式（`attack_method` + `attack_vector`）**：规范枚举并写明初始入侵路径。
5. **是否使用 AI（`ai_used` + `ai_usage_detail`）**：涉及 Deepfake、LLM 钓鱼/多态木马、ARTEX/自主代理等须在 `ai_usage_detail` 写明。
6. **资损级别（`loss_level` + `loss_estimate`）**：注明披露来源的金额或业务停摆规模。

## 3. 分类与数据卫生硬规则

- **0-Day 与 N-Day 严格区分**：`ZERO_DAY_CAMPAIGN` 仅用于厂商尚无正式补丁或未修补零日窗口期；一旦官方已发布修复版本，须迁出为 `NDAY_EXPLOIT_CAMPAIGN`（或按危害主属性归为 `RANSOMWARE` / `DATA_BREACH`），并在 `timeline` 保留最初 0-Day 披露记录。
- **`country_codes` 单一归属原则**：每起事件仅填 **1 个**代码。具名机构/企业一律按**母公司总部或主要管辖权**填唯一 ISO-2 码（如韩国 LG 多国停产仅填 `["KR"]`，富士康仅填 `["TW"]`）；无单一具名受害主体的跨国/全球活动或联合执法行动统一填 `["GLOBAL"]`。波及国家与范围仅写入 `summary` 与 `impact_scope`。
- **纯漏洞/KEV 准入红线**：仅涉及“CISA 列入 KEV / 联邦修补期限 / 厂商补丁公告”但无具名受害机构、无攻击团伙、无实体恶意载荷或技术 IOC 的纯脆弱性通报，统一归口 `vuln-tracker`，严禁作为独立事件入库（仅关联进已有对应事件的 `related_cves` / `timeline`）。
- **IOC 结构化防误触格式**：具体 IP、恶意域名、URL 或哈希（MD5/SHA1/SHA256）须使用 `[.]` / `hxxp` 写入 `iocs` 字段，便于 `extract_iocs()` 自动抽取至 `dashboard/iocs.json`；未公开技术 IOC 时注明待披露，严禁编造。
- **中文化与处置分层**：保留原名（受害方、黑客组织、CVE、MITRE TTP、IOC），其余研判字段统一精炼简体中文；严格区分 `response_actions`（官方/根治处置）与 `mitigation`（临时缓解），多要点使用 `1. ...\n2. ...` 换行格式。

## 4. 入库 JSON 示例

```json
{
  "incident_id": "INC-20261215-EXAMPLE",
  "title": "示例金融机构遭遇 AI 深度伪造社工与边界漏洞组合入侵事件",
  "victim": "Example Bank",
  "industry": "银行业与零售金融",
  "industry_category": "FINANCE_CRYPTO",
  "region": "欧洲（德国）",
  "country_codes": ["DE"],
  "region_group": "EUROPE",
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
  "detection_and_hunting": "1. 核查边缘网关版本与 CVE-2026-XXXXX 修补状态；\n2. 审计近 30 天 MFA 重置与高权账号异常登录。",
  "summary": "简明 SOC 中文事件态势与技术概要。",
  "response_actions": "1. 升级边缘网关至官方安全版本；\n2. 强制全员重置高危凭据并启用防钓鱼 FIDO2 MFA。",
  "mitigation": "1. 临时收紧高权限 MFA 重置人工复核流程；\n2. 封禁披露的恶意回连基础设施。",
  "official_url": "<直链官方公告 URL>",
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
```
