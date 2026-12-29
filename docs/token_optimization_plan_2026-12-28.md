# Incident-Tracker Token 消耗优化行动计划（2026-12-28）

> 基于 `incident-tracker` 当前架构源码（`scripts/fetch_feeds.py`、`scripts/fetch_evidence.py`、`scripts/incident_cli.py`、`scripts/db.py`、`scripts/ingest_intel.py`、`AGENTS.md`）及 `2026-12-25` / `2026-12-28` / `2026-12-29` 真实运行数据（单日 RSS 新增 60–93 条但被 AI 删掉 41–72 条、废单率 49%–73%、单日抓取 98–169 个证据页、跨路补丁重叠 16 次）梳理。

## 一、优化行动总表

| 优先级 | 优化项目 | 具体方案（含落地点与护栏） | 实施难度 | 预估收益（Token / 成本） | 信息准确度影响 | 信息完整性影响 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | **RSS 前置非事件去噪 + 跨源实体聚类防重复建单** | 1. 在 `scripts/fetch_feeds.py` 入库前增加**确定性非事件黑名单**，过滤 MOU/签约、年度综述/调查报告、研讨会、获奖、产品发布等英/日/韩/繁中常见非安全事件噪音词。<br>2. 增加**近 7 天跨源实体聚类**：基于库内既有 `victim`、CVE 编号及标题核心实体词重合度，命中的 RSS 条目不再直接新建 `INC-*` 主记录，而是写入“疑似重复/进展线索”队列，由 `incident_cli.py` 以紧凑单行呈现给 AI 决定合并或忽略。<br>3. 收紧或降权高废单率聚合源（如 Google News 单日废单 13–20 条）。<br>4. **护栏**：黑名单拦截条目另存至 `data/raw/filtered_YYYY-MM-DD.json` 供抽查；跨源聚类只挂线索不静默丢弃。 | **中**<br>（~100 行代码） | **总 Token 降 35%–45%**<br>（直接砍掉 50%–73% 的 RSS 废单建单、无效抓页核实与 `delete_*.txt` 删除轮次） | **持平**<br>减少重复事件分叉与误建单，聚焦真事件深度核验。 | **极低风险（可控）**<br>黑名单严格限定明确营销/报告类词汇，且聚类仅做候选合并、不静默丢弃新进展。 |
| **P0** | **`fetch_evidence.py` 批量抓页 + HTML 壳噪声过滤 + 拦截搜索重定向链** | 1. 移植 `vuln-tracker` 的 HTML 壳噪声过滤，在 `_SKIP_TAGS` 及解析器中剔除 `nav`/`header`/`footer`/`aside` 及常见导航/登录/侧边栏 class 与 role（消除 DailySecu、iThome、ScanNetSecurity 等页面前 15–50 行菜单噪声）。<br>2. 将 `fetch` 参数从单 `url` 升级为 `nargs="+"`，支持单次批量抓取 3–6 个 URL，大幅压缩工具往返次数。<br>3. 在 `fetch_evidence.py` 入口直接拦截已知搜索代理重定向链（实测 `12-25` 占当日抓页 24.9%），返回明确提示要求改用真实直链。<br>4. 可选在 `fetch` 回显中附带净化后正文前 15 行预览，减少一次 `read` 往返。 | **低–中**<br>（~80 行代码） | **抓页/读页环节输入 Token 降 45%–60%**<br>（总 Token 降 15%–25%；大幅削减 124–169 次串行抓页造成的 $O(N^2)$ 上下文重放与多次翻页 `read`） | **提升**<br>直达正文、避免菜单行挤占 `--lines 1-80` 窗口导致的漏读与截断。 | **无损失**<br>完整净化正文依然无损落盘至 `data/evidence/YYYY-MM-DD/` 供按需 `read`。 |
| **P0** | **`timeline` 随 `summary` 汉化自动同步** | 1. 在 `scripts/db.py` / `scripts/incident_cli.py` 中，当 `title`/`summary` 被 patch 更新为简体中文时，自动同步覆盖同 `incident_id` 下 `event_type='DISCLOSED'` 且原 `detail` 与旧外文 `summary` 前 80–100 字符一致的初始时间线行。<br>2. **护栏**：仅匹配前缀重合的初始 `DISCLOSED` 行，含独立增量进展的时间线记录不自动覆盖。 | **低**<br>（~30 行代码） | **总 Token 降 5%–10%**<br>（实测 `12-29` 98.7% 非中文 timeline 与 summary 完全重合，可彻底省去 `patches_tl_fix.jsonl` 与 `delete_timeline_*.txt` 回修轮次） | **提升**<br>消除主表 `summary` 与时间线 `detail` 二次翻译导致的措辞打架或数据遗漏。 | **无损失**<br>所有独立进展时间线均保留正常翻译与核验。 |
| **P1** | **3 路子代理存量写权限隔离（消除跨路重叠修补）** | 1. Step 1 主控派发 3 路前，通过 `incident_cli.py` 明确按 `incident_id` 划分写边界：<br>• **路 3**：独占存量 `ONGOING` 进展核验、`non-zh` 修复与近 7 天高危 `DISPUTED` 反查。<br>• **路 1 / 路 2**：聚焦各自语种的新事件发现；若命中库内已有事件，仅允许输出本语种新增的 `add_refs`、`append_timeline`、`append_iocs`，禁止重复重写 `summary`/`impact_scope`/`response_actions` 全字段。<br>2. 在 `incident_cli.py patch-batch` 增加跨文件重复 `incident_id` 冲突提示。 | **低**<br>（更新 SOP + 少量 CLI 辅助） | **总 Token 降 10%–15%**<br>（消除实测 `12-29` 中 16 次跨路重复查证与全字段重复输出，如 Blackboard 三路重写、Coinbase 两路重写） | **提升**<br>防止后合入的 patch 覆盖另一路掌握更全一手信息的研判内容。 | **无损失**<br>不同语种的新增直链、IOC 与时间线仍通过增量字段完整合并。 |

## 二、刚性消耗项（不建议压缩）

以下环节构成 `incident-tracker` 的核心情报壁垒，强行压缩会直接导致漏报或准确度下降，应保持当前投入：

1. **路 1（监管/英文）与路 2（8+ 语种非英语）主动检索矩阵**：覆盖 SEC Form 8-K、日韩港台及欧陆一手披露，是超越常规 RSS 聚合的核心价值。
2. **确认事件的 6 维研判与 IOC 提取**：行业分类、归因组织、关联 CVE、攻击路径、AI 涉入判断、资损分级及 defanged IOC 需跨多源交叉核实，必须由强模型阅读一手正文完成。
3. **近 7 天高危行业 `DISPUTED` 勒索宣称反查**：需要实时全网核实受害机构或监管是否已发正式确认，无法靠确定性规则替代。

## 三、推荐分阶段落地顺序

- [ ] **Phase 1（零失真速赢）**：落地 P0「`fetch_evidence.py` 批量抓页 + 壳噪声过滤 + 拦重定向链」+ P0「`timeline` 随 `summary` 汉化自动同步」+ P1「3 路子代理存量写权限隔离」。零完整度损失，先回收 ~30%–40% Token。
- [ ] **Phase 2（头号卡点治理）**：落地 P0「RSS 前置非事件黑名单 + 近 7 天跨源实体聚类（线索池模式）」并观察 3 天 `filtered_*.json` 误杀率。综合后单日总 Token 可降至当前的 **35%–50%**。
