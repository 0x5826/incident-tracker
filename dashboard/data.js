window.INCIDENT_TRACKER_DATA = {
  "generated_at": "2026-12-16T13:45:06+08:00",
  "count": 11,
  "timeline_window_days": 7,
  "timeline_cutoff_date": "2026-12-09",
  "watchlist": {
    "settings": {
      "always_include_all_global": true,
      "always_include_critical": true,
      "always_include_supply_chain": true,
      "always_include_zero_day_campaign": true,
      "always_include_ransomware_major": true,
      "always_include_ai_incidents": true,
      "default_min_severity": "LOW",
      "timezone": "America/Los_Angeles"
    },
    "feeds": [
      {
        "id": "bleepingcomputer",
        "name": "BleepingComputer",
        "type": "rss",
        "url": "https://www.bleepingcomputer.com/feed/",
        "enabled": true,
        "default_severity": "HIGH"
      },
      {
        "id": "thehackernews",
        "name": "The Hacker News",
        "type": "rss",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "enabled": true,
        "default_severity": "HIGH"
      },
      {
        "id": "securityweek",
        "name": "SecurityWeek",
        "type": "rss",
        "url": "https://feeds.feedburner.com/securityweek",
        "enabled": true,
        "default_severity": "HIGH"
      },
      {
        "id": "cisa-advisories",
        "name": "CISA Advisories",
        "type": "rss",
        "url": "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
        "enabled": true,
        "default_severity": "CRITICAL"
      },
      {
        "id": "ransomware-live",
        "name": "Ransomware.live",
        "type": "json",
        "url": "https://api.ransomware.live/v2/recentvictims",
        "enabled": true,
        "default_incident_type": "RANSOMWARE",
        "default_severity": "HIGH",
        "default_status": "DISPUTED",
        "priority_sectors_only": true,
        "max_items": 15
      }
    ],
    "subscriptions": [
      {
        "id": "supply-chain-oss",
        "name": "开源与供应链安全",
        "category": "供应链",
        "priority": "P0",
        "min_severity": "MEDIUM",
        "keywords": [
          "supply chain",
          "npm",
          "pypi",
          "github actions",
          "docker",
          "ci/cd",
          "供应链",
          "投毒"
        ]
      },
      {
        "id": "cloud-identity",
        "name": "云服务与身份基础设施",
        "category": "云与身份",
        "priority": "P0",
        "min_severity": "HIGH",
        "keywords": [
          "aws",
          "azure",
          "gcp",
          "okta",
          "cloudflare",
          "entra",
          "sso",
          "oauth",
          "云服务",
          "凭证泄露"
        ]
      },
      {
        "id": "ai-powered-threats",
        "name": "AI 驱动攻击与深度伪造",
        "category": "AI 威胁",
        "priority": "P0",
        "min_severity": "LOW",
        "keywords": [
          "deepfake",
          "ai-generated",
          "ai-powered",
          "llm",
          "voice cloning",
          "深度伪造",
          "人工智能",
          "大模型攻击"
        ]
      }
    ],
    "actor_aliases": {}
  },
  "incidents": [
    {
      "incident_id": "INC-20261112-BINANCE-TRADER",
      "title": "朝鲜组织 TraderTraitor 借篡改 AI 编程工具实施 60 亿美元 Binance 加密资产窃取案（FBI 追回 12 亿）",
      "victim": "Binance",
      "industry": "加密货币与金融科技",
      "region": "全球",
      "incident_type": "CRYPTO_HEIST",
      "threat_actor": "TraderTraitor",
      "severity": "CRITICAL",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": false,
      "ransom_demanded": false,
      "supply_chain_impact": false,
      "attack_vector": "以投毒 AI 编程工具安装包与伪造技术面试编程题为诱饵，展开历时数月的高级定向社工与终端渗透，接管 3 名钱包基础设施工程师主机并转移热/冷钱包资产。",
      "mitre_ttps": "T1566, T1195.002, T1078",
      "impact_scope": "1. 创下加密行业史上最大规模单起盗窃案，总损失约 60 亿美元；\n2. FBI 已标记超过 600 个涉案洗钱钱包地址，并成功查扣其中 12 亿美元资产；\n3. Binance 披露 2026 年全年共拦截 57 起疑似朝鲜关联攻击。",
      "iocs": "1. 关注 FBI 公布的 600 余个 TraderTraitor 关联涉案链上洗钱地址；\n2. 排查开发机通过非官方搜索引擎广告下载的 Homebrew / AI 编程工具脚本。",
      "detection_and_hunting": "1. 全面审计研发与钱包运维终端的 Homebrew 第三方 Tap 及 AI 编程工具安装来源；\n2. 对照 FBI 公布的链上黑名单地址拦截涉案资金流转；\n3. 加强针对技术面试「在线编程作业/仓库克隆」场景的沙箱隔离检查。",
      "summary": "Binance 公布史上最大规模 60 亿美元加密资产被盗案的初步调查报告，FBI 正式将该案归因于朝鲜国家级黑客组织 TraderTraitor。攻击者历时数月，先借篡改的 AI 编程工具安装包与伪造编程作业攻陷三名工程师电脑，进而实施巨额资产盗取。11 月 12 日 FBI 宣布已追回其中 12 亿美元。",
      "response_actions": "1. 强制研发与资金运维人员仅从企业受控软件源安装 AI 工具与包管理器依赖；\n2. 对核心钱包签名与生产变更实施硬件多签、物理隔离与零信任审批。",
      "mitigation": "1. 严禁在生产/办公主力机上运行外部面试编程测试代码；\n2. 定期开展针对朝鲜系社工套路（虚假招聘、投毒开源工具）的红蓝演练。",
      "official_url": "https://www.securityweek.com/fbi-says-us-seized-1-2-billion-worth-of-cryptocurrency-stolen-from-binance/",
      "agent_prompt": "",
      "incident_date": "2026-06-01",
      "disclosed_date": "2026-11-12",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "CONFIRMED",
      "ai_usage_detail": "攻击链始于 2026 年 6 月一名钱包 DevOps 工程师在搜索引擎查找热门 AI 编程工具时误装了被篡改的 Homebrew 安装包，攻击者借此摸清钱包团队架构，并结合伪造编程测试题逐步渗透 3 名工程师终端最终盗走 60 亿美元加密资产。",
      "loss_level": "CATASTROPHIC",
      "loss_estimate": "被盗加密资产约 $60 亿美元；FBI 于 2026 年 11 月 12 日宣布已查扣追回其中 $12 亿美元",
      "attack_method": "PHISHING_SOCIAL",
      "industry_category": "FINANCE_CRYPTO",
      "country_codes": [
        "GLOBAL"
      ],
      "region_group": "GLOBAL",
      "matched_subs": [
        "supply-chain-oss"
      ],
      "related_cves": [],
      "references": [
        "https://www.securityweek.com/fbi-says-us-seized-1-2-billion-worth-of-cryptocurrency-stolen-from-binance/",
        "https://www.securityweek.com/rigged-coding-assignment-abused-ai-tool-opened-path-to-6-billion-binance-heist/"
      ],
      "actor_key": "tradertraitor",
      "actor_label": "TraderTraitor",
      "timeline": [
        {
          "event_date": "2026-11-12",
          "event_type": "LOSS_UPDATED",
          "title": "FBI 宣布成功查扣追回 Binance 被盗的 12 亿美元加密资产",
          "detail": "美方持续追踪并冻结超过 600 个涉案洗钱地址，剩余资产仍在追缴中。",
          "source_url": "https://www.securityweek.com/fbi-says-us-seized-1-2-billion-worth-of-cryptocurrency-stolen-from-binance/"
        },
        {
          "event_date": "2026-11-04",
          "event_type": "DISCLOSED",
          "title": "Binance 发布 60 亿美元被盗案初步报告，披露被篡改 AI 工具与编程题入侵链",
          "detail": "确认 3 名工程师终端在历时数月的渗透中遭攻陷，FBI 归因于朝鲜 TraderTraitor。",
          "source_url": "https://www.securityweek.com/rigged-coding-assignment-abused-ai-tool-opened-path-to-6-billion-binance-heist/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261214-NEMESIIS-USGOV",
      "title": "Microsoft .NET NemesIIS 漏洞遭 AI 驱动规模化利用，逾 80 台美国政府服务器沦陷",
      "victim": "美国多家联邦与州级政府机构服务器",
      "industry": "政府与公共部门",
      "region": "北美（美国）",
      "incident_type": "ZERO_DAY_CAMPAIGN",
      "threat_actor": "Weaxor / 疑似使用 Artex 的攻击者",
      "severity": "CRITICAL",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": false,
      "ransom_demanded": true,
      "supply_chain_impact": false,
      "attack_vector": "利用 Microsoft .NET Framework 代码注入漏洞 NemesIIS（CVE-2026-145705，CVSS 9.8）远程未认证植入 Webshell 并快速下发勒索载荷。",
      "mitre_ttps": "T1190, T1505.003, T1486",
      "impact_scope": "1. 2026 年 12 月 9 日至 10 日不足 13 小时内，81 台美国政府服务器被植入 Webshell，其中 31 台遭完全系统级接管；\n2. 披露后 48 小时内全球已出现数千起针对暴露 IIS/ASP.NET 主机的利用与自传播蠕虫扫描；\n3. Censys 数据显示补丁发布次日仅个位数比例主机完成修复。",
      "iocs": "1. 重点排查暴露在公网的 Microsoft IIS / ASP.NET 服务器近期异常 HTTP 请求及新增 Webshell 文件；\n2. 关注 Weaxor 勒索载荷落地行为与异常 ASP.NET 机器密钥窃取迹象。",
      "detection_and_hunting": "1. 立即盘点所有公网暴露的 IIS + ASP.NET 主机并核查微软 2026 年 12 月安全更新补丁状态；\n2. 检查 IIS 目录中 12 月 8 日以来新增或被修改的 .aspx/.ashx Webshell 文件；\n3. 审计 ASP.NET MachineKey 是否已遭窃取并强制轮换。",
      "summary": "微软 12 月补丁日披露的 .NET Framework 严重代码注入漏洞 NemesIIS（CVE-2026-145705）迅速遭到大规模在野利用。研究机构发现攻击者借助自主 AI 代理 Artex 在 13 小时内攻陷 81 台美国政府服务器，同时出现自传播蠕虫与 1 分钟内加密的 Weaxor 勒索攻击。",
      "response_actions": "1. 立即为所有暴露在公网的 IIS / ASP.NET 服务器安装微软 12 月安全补丁并重启生效；\n2. 在边界 WAF/IPS 阻断针对 CVE-2026-145705 的异常 HTTP 利用请求；\n3. 对已暴露主机开展 Webshell 排查并轮换 ASP.NET 密钥。",
      "mitigation": "1. 优先隔离尚未打补丁的公网 IIS 服务器；\n2. 仅打补丁不足以清除已植入的 Webshell 与被盗密钥，须同步完成取证与密钥重置。",
      "official_url": "https://www.securityweek.com/us-government-servers-hacked-via-nemesiis-flaw-in-ai-driven-attacks/",
      "agent_prompt": "",
      "incident_date": "2026-12-09",
      "disclosed_date": "2026-12-14",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "CONFIRMED",
      "ai_usage_detail": "Infrawatch 监测显示攻击者疑似使用自主 AI 代理框架 Artex，在 13 小时内并行执行至少 928 项任务，在 81 台美国政府服务器上植入 Webshell 并完全控制其中 31 台；另有 ThreatDown 监测到未认证 HTTP 请求在 1 分钟内即触发 Weaxor 勒索软件执行。",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "尚未披露具体财务损失，但已波及 81 台美国政府 IIS/ASP.NET 服务器及全球数千台暴露主机",
      "attack_method": "VULN_EXPLOIT",
      "industry_category": "GOVERNMENT",
      "country_codes": [
        "US"
      ],
      "region_group": "NORTH_AMERICA",
      "matched_subs": [],
      "related_cves": [
        "CVE-2026-145705"
      ],
      "references": [
        "https://www.securityweek.com/us-government-servers-hacked-via-nemesiis-flaw-in-ai-driven-attacks/",
        "https://www.darkreading.com/vulnerabilities-threats/self-spreading-nemesiis-worm-vulnerable-servers",
        "https://www.darkreading.com/vulnerabilities-threats/nemesiis-exploitation-surges-attackers-asp-net-keys"
      ],
      "actor_key": "weaxor-artex",
      "actor_label": "Weaxor / 疑似使用 Artex 的攻击者",
      "timeline": [
        {
          "event_date": "2026-12-15",
          "event_type": "UPDATE",
          "title": "监测到自传播 NemesIIS 蠕虫与 Weaxor 勒索快速利用",
          "detail": "ThreatDown 记录到攻击者在收到未认证 HTTP 请求后不到 1 分钟即执行 Weaxor 勒索软件。",
          "source_url": "https://www.darkreading.com/vulnerabilities-threats/self-spreading-nemesiis-worm-vulnerable-servers"
        },
        {
          "event_date": "2026-12-14",
          "event_type": "AI_CONFIRMED",
          "title": "确认 AI 代理驱动攻击攻陷 81 台美国政府服务器",
          "detail": "攻击者疑似使用 Artex 自主代理在 13 小时内执行 928 项任务并植入 Webshell。",
          "source_url": "https://www.securityweek.com/us-government-servers-hacked-via-nemesiis-flaw-in-ai-driven-attacks/"
        },
        {
          "event_date": "2026-12-08",
          "event_type": "DISCLOSED",
          "title": "微软发布 12 月补丁日修复 NemesIIS（CVE-2026-145705）",
          "detail": "CVSS 评分 9.8，属 .NET Framework 低复杂度远程代码注入漏洞。",
          "source_url": "https://www.darkreading.com/vulnerabilities-threats/nemesiis-exploitation-surges-attackers-asp-net-keys"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
      "title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
      "victim": "多家部署 Mitel MiCollab（10.3 及以下版本）的企业组织",
      "industry": "企业通信与多行业",
      "region": "全球",
      "incident_type": "ZERO_DAY_CAMPAIGN",
      "threat_actor": "待归因",
      "severity": "CRITICAL",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": true,
      "ransom_demanded": false,
      "supply_chain_impact": false,
      "attack_vector": "在补丁发布前 1 天利用 Mitel MiCollab AWV 组件 5 个漏洞（含 CVSS 10.0 命令注入 CVE-2026-133323 与 CVSS 9.0 XML 注入 CVE-2026-133303）植入 Webshell，随后窃取 LDAP 凭据横向接管 Active Directory。",
      "mitre_ttps": "T1190, T1505.003, T1078, T1005",
      "impact_scope": "1. 影响 Mitel MiCollab 10.3 及更早版本，CISA 已将 5 个关联漏洞全部纳入 KEV 强制修复目录；\n2. 至少两家受害组织被发现存在持久化 HTTPS 隧道或业务数据库遭窃取。",
      "iocs": "1. C2 服务器 IP：204.76.203[.]204、204.76.203[.]216\n2. 恶意域名：204.76-203-204.sslip[.]io\n3. 外传与工具下载路径：204.76.203[.]204/bkup/、204.76.203[.]204/bkdl/",
      "detection_and_hunting": "1. 在防火墙/DNS/代理日志中检索上述 C2 IP（204.76.203[.]204 等）与 sslip.io 域名外联记录；\n2. 检查 MiCollab 10.3 及更早版本是否已升级至 10.3.0.18 或更高版本；\n3. 审计 MiCollab LDAP 服务账号在 Active Directory 中的异常认证与数据库导出行为。",
      "summary": "CISA 将 Mitel MiCollab AWV 组件的 5 个漏洞（含 CVSS 10.0 的 CVE-2026-133323）紧急纳入 KEV 目录。Accenture Apex Labs 披露，未知攻击者在官方发布补丁前即将其作为 0-Day 武器化，疑似借助 AI 辅助在 32 分钟内完成从边界突破到域控认证的极速入侵并窃取业务数据库。",
      "response_actions": "1. 立即升级 Mitel MiCollab 至 10.3.0.18 或更高修复版本；\n2. 封禁全部披露的 C2 IP 与域名，并对 MiCollab 服务器进行 Webshell 与持久化通道取证；\n3. 强制重置 MiCollab 所配置的 LDAP/AD 凭据及域内高权密码。",
      "mitigation": "1. 无法立即升级的实例应即刻限制对 AWV 组件的公网外部访问；\n2. 将统一通信系统与核心域控及业务数据库进行网络分段隔离。",
      "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html",
      "agent_prompt": "",
      "incident_date": "2026-11-15",
      "disclosed_date": "2026-11-26",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "SUSPECTED",
      "ai_usage_detail": "Accenture Apex Labs 研判该 0-Day 窃密活动疑似由 AI 辅助执行：攻击者在发出首个请求后 12 分钟运行首条命令，30 分钟获取 MiCollab 服务器 root 权限，32 分钟即利用 LDAP 连接器凭据认证至域控并在数小时内窃取核心业务数据库。",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "尚未披露具体金额，已确认导致受害企业核心业务数据库敏感资料外泄",
      "attack_method": "VULN_EXPLOIT",
      "industry_category": "CROSS_INDUSTRY",
      "country_codes": [
        "GLOBAL"
      ],
      "region_group": "GLOBAL",
      "matched_subs": [],
      "related_cves": [
        "CVE-2026-133323",
        "CVE-2026-133303",
        "CVE-2026-133311",
        "CVE-2026-133275",
        "CVE-2026-133324"
      ],
      "references": [
        "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      ],
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "timeline": [
        {
          "event_date": "2026-11-26",
          "event_type": "VULN_LINKED",
          "title": "CISA 将 5 个 MiCollab 漏洞纳入 KEV，Accenture 披露疑似 AI 辅助 0-Day 攻击与 IOC",
          "detail": "确认补丁前即出现 Webshell 植入与 32 分钟极速域控渗透，并公开 C2 基础设施 IOC。",
          "source_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
        },
        {
          "event_date": "2026-11-16",
          "event_type": "DISCLOSED",
          "title": "Mitel 发布 MiCollab 10.3.0.18 补丁修复 5 个高危漏洞",
          "detail": "涉及 CVE-2026-133323（CVSS 10.0）等 5 个 AWV 组件漏洞。",
          "source_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
        }
      ],
      "extracted_iocs": {
        "ips": [
          "204.76.203.204",
          "204.76.203.216"
        ],
        "domains": [
          "204.76-203-204.sslip.io"
        ],
        "urls": [
          "204.76.203.204/bkup/",
          "204.76.203.204/bkdl/"
        ],
        "hashes": [],
        "total": 5
      },
      "has_ioc": true
    },
    {
      "incident_id": "INC-20261126-DANFOSS-IRGC",
      "title": "伊朗 IRGC 关联组织 Shahid Kaveh 疑利用 Danfoss 冷链控制器漏洞攻击欧洲连锁超市",
      "victim": "欧洲多家连锁超市（部署 Danfoss AK-SM 800A/8xxA 制冷控制器）",
      "industry": "零售与工业控制（ICS/OT）",
      "region": "欧洲（法国等）",
      "incident_type": "APT_ESPIONAGE",
      "threat_actor": "Shahid Kaveh",
      "severity": "CRITICAL",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": false,
      "ransom_demanded": false,
      "supply_chain_impact": false,
      "attack_vector": "利用暴露在公网的 Danfoss AK-SM 800A 系列制冷控制器认证绕过、路径遍历与命令执行漏洞（CVE-2023-25915 等）远程操控工业控制设备。",
      "mitre_ttps": "T0886, T0855, T1190",
      "impact_scope": "1. 2026 年 10 月起欧洲多家连锁超市冷链设备遭遇高影响攻击，法国官方将其归因于伊朗 IRGC 关联组织 Shahid Kaveh（又名 Cyber Aveng3rs）；\n2. CISA 已将 3 个历史漏洞纳入 KEV，并同步警告 5.4.0 及以下版本存在尚未修复的栈溢出漏洞 CVE-2026-129713（CVSS 9.8）。",
      "iocs": "1. 核查 Danfoss AK-SM 8xxA 控制器异常 HTTP/S POST 请求、非授权 Web 报告导出及制冷参数篡改记录。",
      "detection_and_hunting": "1. 立即排查组织内是否存在直接暴露于公网的 Danfoss AK-SM 800A / 8xxA 工业控制器；\n2. 核查设备固件版本（5.4.0 及以下受未修补 CVE-2026-129713 影响）及 Strict Mode 开启状态。",
      "summary": "CISA 将 Danfoss AK-SM 800A 系列制冷控制器的 3 个在野利用漏洞纳入 KEV，并预警新披露的未修补严重栈溢出漏洞 CVE-2026-129713（CVSS 9.8）。法国当局已将近期针对欧洲连锁超市的破坏性工控攻击归因于伊朗 IRGC 关联组织 Shahid Kaveh（Cyber Aveng3rs）。",
      "response_actions": "1. 立即切断所有 Danfoss 工控设备的公网直接暴露，仅允许经由受保护 VPN 远程访问；\n2. 强制启用控制器 Strict Mode 并更换高强度密码；\n3. 密切跟进 Danfoss 5.5.x 修复版本发布并第一时间升级。",
      "mitigation": "1. 将 OT/ICS 控制系统网络与企业办公网络通过防火墙严格隔离；\n2. 监控工控网关异常重启与未认证 CGI 请求。",
      "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html",
      "agent_prompt": "",
      "incident_date": "2026-10-15",
      "disclosed_date": "2026-11-26",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "暂无具体财务估损披露，造成欧洲多家零售门店冷链控制系统高影响冲击",
      "attack_method": "VULN_EXPLOIT",
      "industry_category": "RETAIL_COMMERCE",
      "country_codes": [
        "FR"
      ],
      "region_group": "EUROPE",
      "matched_subs": [],
      "related_cves": [
        "CVE-2023-25915",
        "CVE-2023-25914",
        "CVE-2025-41450",
        "CVE-2026-129713"
      ],
      "references": [
        "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      ],
      "actor_key": "shahid-kaveh",
      "actor_label": "Shahid Kaveh",
      "timeline": [
        {
          "event_date": "2026-11-26",
          "event_type": "VULN_LINKED",
          "title": "CISA 将 3 个 Danfoss 漏洞纳入 KEV 并预警未修复漏洞 CVE-2026-129713",
          "detail": "CVE-2026-129713（CVSS 9.8）影响 5.4.0 及以下版本，官方预计在 5.5.x 修复。",
          "source_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
        },
        {
          "event_date": "2026-10-15",
          "event_type": "ATTRIBUTION",
          "title": "法国将欧洲连锁超市工控攻击归因于伊朗组织 Shahid Kaveh",
          "detail": "攻击针对零售门店冷链控制系统，疑似利用 Danfoss 控制器漏洞。",
          "source_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261203-FOXCONN-WHITEARMOR",
      "title": "富士康确认部分服务器遭入侵，WhiteArmor 勒索组织索要 1,500 万美元赎金",
      "victim": "富士康（Foxconn）",
      "industry": "电子制造",
      "region": "亚太 / 全球",
      "incident_type": "RANSOMWARE",
      "threat_actor": "WhiteArmor",
      "severity": "HIGH",
      "status": "INVESTIGATING",
      "is_active_threat": true,
      "data_leaked": true,
      "ransom_demanded": true,
      "supply_chain_impact": false,
      "attack_vector": "攻击者入侵富士康部分服务器并窃取数 GB 数据，具体初始入侵路径尚未公开。",
      "mitre_ttps": "T1567, T1486",
      "impact_scope": "1. 富士康确认部分系统受网络攻击影响；\n2. WhiteArmor 勒索组织宣称窃取招聘与员工记录等数 GB 敏感资料，并提出 1,500 万美元赎金敲诈。",
      "iocs": "1. 暂未披露公开技术 IOC，建议制造业企业持续关注 WhiteArmor 关联基础设施情报。",
      "detection_and_hunting": "1. 审计招聘系统、HR 门户及公网暴露服务器的异常大流量数据导出行为；\n2. 排查内网异常高权登录与批量文件打包行为。",
      "summary": "全球电子制造巨头富士康确认其部分服务器遭遇网络攻击。此前 WhiteArmor 勒索组织宣称窃取了该公司数 GB 的招聘与员工记录，并威胁索要 1,500 万美元赎金。事件目前仍在调查评估中。",
      "response_actions": "1. 隔离受影响服务器并排查横向移动与凭据泄露范围；\n2. 对可能受影响的员工与候选人开展防社工诈骗提示。",
      "mitigation": "1. 对 HR 与招聘数据库实施严格访问控制与 DLP 外传阻断；\n2. 定期开展公网资产暴露面收敛与漏洞修复。",
      "official_url": "https://www.securityweek.com/foxconn-confirms-server-hack-amid-15-million-extortion-attempt/",
      "agent_prompt": "",
      "incident_date": "2026-12-03",
      "disclosed_date": "2026-12-03",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "CATASTROPHIC",
      "loss_estimate": "勒索组织索要 $1,500 万美元赎金（企业尚未披露实际直接财务损失）",
      "attack_method": "UNKNOWN",
      "industry_category": "MANUFACTURING",
      "country_codes": [
        "TW",
        "GLOBAL"
      ],
      "region_group": "APAC",
      "matched_subs": [],
      "related_cves": [],
      "references": [
        "https://www.securityweek.com/foxconn-confirms-server-hack-amid-15-million-extortion-attempt/"
      ],
      "actor_key": "whitearmor",
      "actor_label": "WhiteArmor",
      "timeline": [
        {
          "event_date": "2026-12-03",
          "event_type": "DISCLOSED",
          "title": "富士康确认服务器遭网络攻击，WhiteArmor 索要 1,500 万美元",
          "detail": "勒索组织声称窃取招聘与员工记录，富士康证实部分系统受影响。",
          "source_url": "https://www.securityweek.com/foxconn-confirms-server-hack-amid-15-million-extortion-attempt/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261214-SHAI-HULUD-AI",
      "title": "Shai-Hulud 变种「AI Hulud」供应链蠕虫投毒 AI 编程代理配置，波及逾 400 个 GitHub 仓库",
      "victim": "GitHub 开发者账号及多个知名开源项目个人 Fork 仓库",
      "industry": "软件开发与开源供应链",
      "region": "全球",
      "incident_type": "SUPPLY_CHAIN",
      "threat_actor": "Shai-Hulud",
      "severity": "HIGH",
      "status": "ONGOING",
      "is_active_threat": true,
      "data_leaked": true,
      "ransom_demanded": false,
      "supply_chain_impact": true,
      "attack_vector": "劫持开发者 GitHub 令牌后向其仓库写入伪造提交时间的 AI 编程代理恶意配置文件，借助 AI 代理自动执行能力触发窃密木马并横向感染 CI/CD 与云环境。",
      "mitre_ttps": "T1195.001, T1059, T1552",
      "impact_scope": "1. 截至 12 月 14 日已感染约 50 个被劫持 GitHub 账号的 400 余个仓库；\n2. 12 月 7 日单次 44 分钟爆发即感染 345 个仓库，涵盖 ant-design、beekeeper-studio、mautic、firebase-ios-sdk 等项目的个人 Fork；\n3. 窃取开发者凭据、云密钥并试图污染 CI/CD 流水线。",
      "iocs": "1. 检查仓库根目录及隐藏配置中异常的 Claude Code session-start hook、Cursor rules、VS Code folder-open tasks 与 Gemini CLI 配置；\n2. 核查提交历史中存在伪造提交时间戳的配置文件变更。",
      "detection_and_hunting": "1. 扫描本地及企业 Git 仓库中的 AI 代理与 IDE 自动执行配置文件；\n2. 审计开发者 GitHub PAT / SSH 密钥近 30 天异常写入与陌生仓库提交记录；\n3. 检查开发机是否存在不明外部加载器回连与云密钥读取行为。",
      "summary": "Air Security 披露 Shai-Hulud 窃密蠕虫最新变种「AI Hulud」正在快速蔓延。该蠕虫无需软件漏洞，通过向开发者已信任的 GitHub 仓库植入恶意 AI 编程代理配置文件，诱导 Claude Code、Gemini CLI、Cursor 等代理在打开目录时自动执行加载器，窃取开发与云凭据并持续自我传播。",
      "response_actions": "1. 在所有 AI 编程代理与 IDE 中默认关闭目录打开自动执行（auto-run）功能，改为每次显式人工确认；\n2. 吊销并轮换疑似受影响开发者的 GitHub 令牌、云访问密钥与 CI/CD 机密；\n3. 在代码审查与 CI 阶段增加对 AI 代理配置文件变更的强制安全拦截。",
      "mitigation": "1. 避免在 AI 编程代理可读写环境中存放长期有效的生产凭据；\n2. 克隆第三方或非官方 Fork 仓库前先在无代理环境下审查隐藏配置文件。",
      "official_url": "https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents",
      "agent_prompt": "",
      "incident_date": "2026-12-07",
      "disclosed_date": "2026-12-14",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "CONFIRMED",
      "ai_usage_detail": "攻击者向 GitHub 仓库植入针对 Claude Code（session-start hook）、Gemini CLI、Cursor（always-on rule）与 VS Code（folder-open task）的恶意 AI 代理配置文件，开发者打开仓库即由 AI 代理自动执行恶意加载器窃取凭据并自我扩散。",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "暂无直接财务估损披露，已波及约 50 个被劫持 GitHub 账号下超 400 个代码仓库",
      "attack_method": "SUPPLY_CHAIN",
      "industry_category": "TECH_CLOUD",
      "country_codes": [
        "GLOBAL"
      ],
      "region_group": "GLOBAL",
      "matched_subs": [
        "supply-chain-oss"
      ],
      "related_cves": [],
      "references": [
        "https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents"
      ],
      "actor_key": "shai-hulud",
      "actor_label": "Shai-Hulud",
      "timeline": [
        {
          "event_date": "2026-12-14",
          "event_type": "DISCLOSED",
          "title": "Air Security 公开披露 AI Hulud 供应链攻击活动",
          "detail": "确认受影响规模已超 400 个仓库与 50 个账号，且仍在持续传播。",
          "source_url": "https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents"
        },
        {
          "event_date": "2026-12-07",
          "event_type": "UPDATE",
          "title": "AI Hulud 蠕虫在 44 分钟内爆发感染 345 个 GitHub 仓库",
          "detail": "利用被劫持开发者令牌向知名项目个人 Fork 植入恶意 AI 代理配置文件。",
          "source_url": "https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261214-AKIRA-TAKEDOWN",
      "title": "多国联合执法行动「Dystopia」摧毁 Akira 勒索组织 300+ 服务器并查扣 300 万欧元",
      "victim": "全球逾 12,000 家企业与机构（含美国至少 1,830 起医院、学校与关键基础设施受害案）",
      "industry": "跨行业（医疗、教育、金融与关键基础设施）",
      "region": "全球（欧美与日本多国联合执法）",
      "incident_type": "RANSOMWARE",
      "threat_actor": "Akira",
      "severity": "CRITICAL",
      "status": "CONTAINED",
      "is_active_threat": false,
      "data_leaked": true,
      "ransom_demanded": true,
      "supply_chain_impact": false,
      "attack_vector": "主要利用被盗登录凭据（如无 MFA 的 VPN 账号）或边界网络设备漏洞入侵企业内网，窃取敏感数据后加密系统实施双重勒索。",
      "mitre_ttps": "T1078, T1190, T1486, T1567",
      "impact_scope": "1. 自 2023 年 3 月活跃以来累计波及全球约 12,000 家组织，美国确认受害至少 1,830 起；\n2. 执法部门在 12 月 9 日联合行动中查封 300 余台服务器与域名，并在罗马尼亚逮捕 1 名防弹主机运营商嫌疑人；\n3. FBI 向超过 1,000 家潜在受害机构发出预警，成功阻止数十起加密攻击。",
      "iocs": "1. 执法部门已扣押 Akira 核心基础设施、日志与钱包线索，企业仍需防范残余分支及防弹主机迁移后的新基础设施。",
      "detection_and_hunting": "1. 检查面向公网的 VPN 与远程访问入口是否全面启用 MFA 及最新补丁；\n2. 核查内部网络是否存在残留的 Akira 窃密工具与横向移动痕迹；\n3. 关注执法机构或合作安全厂商可能发布的免费解密与预警通告。",
      "summary": "欧美及日本等十余国执法与司法机构联合私营安全公司发起「Dystopia」行动，于 12 月 9 日成功查封知名勒索组织 Akira 逾 300 台服务器和域名，查扣约 300 万欧元资金并在罗马尼亚逮捕一名关键防弹主机运营者。该组织累计在全球勒索约 3.815 亿美元，目前核心基础设施已遭重大打击。",
      "response_actions": "1. 持续加固 VPN/边界设备认证策略，全面推行防钓鱼 MFA；\n2. 保持离线不可变备份，防范 Akira 残余成员重组新品牌卷土重来。",
      "mitigation": "1. 限制公网暴露管理端口并强制执行最小权限访问控制；\n2. 对异常大流量外传与批量文件加密行为配置 EDR 自动隔离规则。",
      "official_url": "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html",
      "agent_prompt": "",
      "incident_date": "2026-12-09",
      "disclosed_date": "2026-12-14",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "CATASTROPHIC",
      "loss_estimate": "累计在全球勒索约 €3.55 亿（约 $3.815 亿美元），2025 年 9 月以来获利约 $2.407 亿美元；本次查扣 €300 万（$322 万）",
      "attack_method": "CREDENTIAL_ABUSE",
      "industry_category": "CROSS_INDUSTRY",
      "country_codes": [
        "US",
        "JP",
        "GLOBAL"
      ],
      "region_group": "GLOBAL",
      "matched_subs": [],
      "related_cves": [],
      "references": [
        "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html"
      ],
      "actor_key": "akira",
      "actor_label": "Akira",
      "timeline": [
        {
          "event_date": "2026-12-14",
          "event_type": "OFFICIAL_STATEMENT",
          "title": "欧警署与美国司法部正式公布 Akira 打击战果",
          "detail": "确认该组织累计涉及 12,000 家受害企业及约 3.815 亿美元勒索资金。",
          "source_url": "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html"
        },
        {
          "event_date": "2026-12-09",
          "event_type": "CONTAINED",
          "title": "多国联合开展 Dystopia 执法收网行动",
          "detail": "查封 Akira 逾 300 台服务器与域名，查扣约 300 万欧元加密资产与法币。",
          "source_url": "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261211-RYANAIR-APEXX",
      "title": "Ryanair 第三方支付服务商 APEXX 发生数据泄露，约 50 万名乘客信息受影响",
      "victim": "Ryanair（经第三方支付服务商 APEXX）",
      "industry": "航空与支付服务",
      "region": "欧洲（爱尔兰）",
      "incident_type": "DATA_BREACH",
      "threat_actor": "待归因",
      "severity": "HIGH",
      "status": "INVESTIGATING",
      "is_active_threat": false,
      "data_leaked": true,
      "ransom_demanded": false,
      "supply_chain_impact": true,
      "attack_vector": "第三方支付服务提供商 APEXX 环境发生数据泄露，间接导致下游航司 Ryanair 乘客数据暴露。",
      "mitre_ttps": "T1199",
      "impact_scope": "1. 约 50 万名 Ryanair 乘客个人信息在第三方支付服务商 APEXX 侧暴露；\n2. APEXX 表示核心业务仍正常运行，具体入侵细节与完整影响范围仍在调查中。",
      "iocs": "1. 暂未公开技术 IOC，建议关注 APEXX 与 Ryanair 后续官方通告。",
      "detection_and_hunting": "1. 排查与 APEXX 支付接口相关的 Webhook、API 密钥与历史对账日志；\n2. 监控针对已泄露乘客的精准钓鱼邮件与退款诈骗活动。",
      "summary": "爱尔兰航空公司 Ryanair 披露，其第三方支付服务商 APEXX 发生数据泄露事件，导致约 50 万名乘客的个人信息暴露。目前 APEXX 正在调查事件范围与根因，尚未公布具体攻击者归因及技术细节。",
      "response_actions": "1. 评估与 APEXX 集成的商户侧支付令牌与 API 凭据安全性，必要时轮换密钥；\n2. 向受影响乘客发出防钓鱼与银行卡异常交易提醒。",
      "mitigation": "1. 对第三方支付与数据处理供应商实施最小数据共享原则；\n2. 定期审计外部供应商合规与安全事件响应 SLA。",
      "official_url": "https://www.bleepingcomputer.com/news/security/ryanair-data-breach-at-payment-provider-impacts-500-000-passengers/",
      "agent_prompt": "",
      "incident_date": "2026-12-11",
      "disclosed_date": "2026-12-11",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "尚未披露具体财务损失，约 50 万名乘客个人信息受波及",
      "attack_method": "SUPPLY_CHAIN",
      "industry_category": "FINANCE_CRYPTO",
      "country_codes": [
        "IE"
      ],
      "region_group": "EUROPE",
      "matched_subs": [],
      "related_cves": [],
      "references": [
        "https://www.bleepingcomputer.com/news/security/ryanair-data-breach-at-payment-provider-impacts-500-000-passengers/"
      ],
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "timeline": [
        {
          "event_date": "2026-12-11",
          "event_type": "DISCLOSED",
          "title": "Ryanair 披露第三方支付商 APEXX 数据泄露波及 50 万乘客",
          "detail": "APEXX 确认正在调查事件范围，服务维持正常运转。",
          "source_url": "https://www.bleepingcomputer.com/news/security/ryanair-data-breach-at-payment-provider-impacts-500-000-passengers/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261211-CZECH-INTERIOR",
      "title": "捷克内政部遭遇高强度网络攻击，被迫紧急断网下线 IT 系统以防数据窃取",
      "victim": "捷克共和国公共管理与内政部（Ministry of the Interior）",
      "industry": "政府与公共部门",
      "region": "欧洲（捷克）",
      "incident_type": "DDOS_OUTAGE",
      "threat_actor": "待归因",
      "severity": "HIGH",
      "status": "CONTAINED",
      "is_active_threat": false,
      "data_leaked": false,
      "ransom_demanded": false,
      "supply_chain_impact": false,
      "attack_vector": "官方形容攻击「非常严重且强力」并伴随异常高频操作，具体初始入侵路径及攻击类型仍在取证分析中。",
      "mitre_ttps": "T1498",
      "impact_scope": "1. 捷克内政部预防性切断与公网连接并下线部分 IT 系统；\n2. 官方称核心基础登记库与行政登记系统未直接受攻击，快速断网大概率阻止了数据外泄。",
      "iocs": "1. 官方尚未对外公布攻击源 IP 与恶意样本 IOC。",
      "detection_and_hunting": "1. 政务及关联合作机构应加强高频异常操作与公网入口流量监测；\n2. 核查应急断网与核心业务隔离预案可用性。",
      "summary": "捷克内政部于 12 月 11 日证实遭遇一次高强度网络攻击，为防止事态扩大及数据外泄，部门紧急将相关 IT 系统从公网下线隔离。官员表示基础政务登记系统未直接受损，目前数字取证工作仍在进行，尚未公布归因组织。",
      "response_actions": "1. 保持受影响系统隔离直至完整取证确认无持久化后门；\n2. 加强政务边界流量清洗与异常高频操作告警阈值。",
      "mitigation": "1. 对核心政务数据库实施网络微隔离与只读备份保护；\n2. 演练分级断网与快速恢复流程。",
      "official_url": "https://www.bleepingcomputer.com/news/security/czech-government-shuts-down-it-systems-to-contain-cyberattack/",
      "agent_prompt": "",
      "incident_date": "2026-12-11",
      "disclosed_date": "2026-12-11",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "暂无财务估损披露，引发政府部门 IT 系统临时离线停摆",
      "attack_method": "UNKNOWN",
      "industry_category": "GOVERNMENT",
      "country_codes": [
        "CZ"
      ],
      "region_group": "EUROPE",
      "matched_subs": [],
      "related_cves": [],
      "references": [
        "https://www.bleepingcomputer.com/news/security/czech-government-shuts-down-it-systems-to-contain-cyberattack/"
      ],
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "timeline": [
        {
          "event_date": "2026-12-11",
          "event_type": "DISCLOSED",
          "title": "捷克内政部确认遭遇严重网络攻击并下线 IT 系统",
          "detail": "官方评估快速断网阻止了数据窃取，具体攻击类型与归因仍在取证调查中。",
          "source_url": "https://www.bleepingcomputer.com/news/security/czech-government-shuts-down-it-systems-to-contain-cyberattack/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261202-PCLOUD-PASS",
      "title": "pCloud 确认密码管理器 pCloud Pass 遭入侵，加密密码库副本与邮箱被访问",
      "victim": "pCloud（pCloud Pass 密码管理器）",
      "industry": "云服务与密码管理",
      "region": "欧洲（瑞士）",
      "incident_type": "DATA_BREACH",
      "threat_actor": "待归因",
      "severity": "HIGH",
      "status": "CONTAINED",
      "is_active_threat": false,
      "data_leaked": true,
      "ransom_demanded": false,
      "supply_chain_impact": false,
      "attack_vector": "攻击者利用 pCloud Pass 系统漏洞获取未授权访问权限，读取部分用户邮箱与加密密码库副本，并尝试登录用户账号触发 2FA 告警。",
      "mitre_ttps": "T1190, T1530, T1110",
      "impact_scope": "1. 2026 年 11 月 27 日发生入侵，当日数小时内被检测并阻断；\n2. 攻击者可读取受影响账号的明文邮箱及客户端加密后的 pCloud Pass 密码库副本；\n3. 官方强制注销所有活跃会话导致大量用户集中重登，一度引发短信验证码延迟。",
      "iocs": "1. 重点留意 2026 年 11 月 27 日前后异常的 pCloud 登录尝试与非本人触发的 2FA 告警通知。",
      "detection_and_hunting": "1. 企业如使用 pCloud Pass，立即核查员工是否收到官方受影响通知；\n2. 检查是否存在弱主密码或跨站复用主密码风险，防范离线暴力破解加密库。",
      "summary": "瑞士云存储服务商 pCloud 更新安全通告，确认在 11 月 27 日针对 pCloud Pass 的网络攻击中，攻击者不仅访问了部分用户邮箱，还获取了经客户端加密的密码库副本。尽管主密码未存储在服务端，但若主密码强度不足或存在复用，仍面临离线破解风险。",
      "response_actions": "1. 受影响用户立即更换高强度独立主密码，并优先轮换密码库中关键金融、邮箱与生产账号凭据；\n2. 为所有核心服务启用基于应用或硬件密钥的 2FA。",
      "mitigation": "1. 禁止主密码在任何其他网站复用；\n2. 警惕针对已泄露邮箱地址的定向钓鱼邮件。",
      "official_url": "https://www.bleepingcomputer.com/news/security/pcloud-confirms-hackers-accessed-encrypted-password-vaults/",
      "agent_prompt": "",
      "incident_date": "2026-11-27",
      "disclosed_date": "2026-12-02",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "尚未披露财务损失，受影响用户邮箱及客户端加密密码库副本被访问",
      "attack_method": "VULN_EXPLOIT",
      "industry_category": "TECH_CLOUD",
      "country_codes": [
        "CH"
      ],
      "region_group": "EUROPE",
      "matched_subs": [
        "cloud-identity"
      ],
      "related_cves": [],
      "references": [
        "https://www.bleepingcomputer.com/news/security/pcloud-confirms-hackers-accessed-encrypted-password-vaults/"
      ],
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "timeline": [
        {
          "event_date": "2026-12-02",
          "event_type": "DATA_LEAK",
          "title": "pCloud 通知用户加密密码库副本亦遭访问",
          "detail": "确认攻击者在入侵窗口内可获取加密状态的 pCloud Pass 密码库副本。",
          "source_url": "https://www.bleepingcomputer.com/news/security/pcloud-confirms-hackers-accessed-encrypted-password-vaults/"
        },
        {
          "event_date": "2026-11-27",
          "event_type": "DISCLOSED",
          "title": "pCloud 首次披露 pCloud Pass 遭遇网络攻击并修复漏洞",
          "detail": "确认少量用户邮箱暴露、强制登出全部会话并通知监管机构。",
          "source_url": "https://www.bleepingcomputer.com/news/security/pcloud-confirms-hackers-accessed-encrypted-password-vaults/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    },
    {
      "incident_id": "INC-20261127-SAP-GITHUB",
      "title": "SAP 确认检测到 GitHub 异常入侵活动，攻击者疑用被盗员工令牌复制并篡改源代码",
      "victim": "SAP",
      "industry": "企业级软件",
      "region": "欧洲（德国）",
      "incident_type": "CLOUD_IDENTITY",
      "threat_actor": "待归因",
      "severity": "HIGH",
      "status": "INVESTIGATING",
      "is_active_threat": false,
      "data_leaked": true,
      "ransom_demanded": false,
      "supply_chain_impact": true,
      "attack_vector": "据报道攻击者窃取并使用 SAP 员工 GitHub 访问令牌，对内部代码仓库执行未授权复制与代码篡改操作。",
      "mitre_ttps": "T1078, T1528, T1213.003",
      "impact_scope": "1. SAP 证实检测到针对其 GitHub 环境的异常活动；\n2. 报道称攻击者借助被盗员工令牌访问并篡改了部分源代码仓库，具体是否波及对外发布组件仍在核查。",
      "iocs": "1. 暂未公布公开 IOC，建议下游客户关注 SAP 官方安全通告与软件签名校验信息。",
      "detection_and_hunting": "1. 关注 SAP 官方安全公告，核验近期下载的 SAP 开源组件或工具包校验和；\n2. 借鉴该事件自查本企业 GitHub 员工长期 PAT 令牌与分支保护规则。",
      "summary": "德国企业软件巨头 SAP 确认在 GitHub 上检测到可疑未授权活动。外部报道指出，攻击者涉嫌利用被盗的员工访问令牌复制并篡改了部分源代码。目前 SAP 正展开调查，尚未公布是否对生产发行版造成供应链影响。",
      "response_actions": "1. 立即排查企业自身使用的 SAP 开源或 GitHub 托管组件版本变更记录；\n2. 在企业内部代码托管平台强制启用短期 OIDC 令牌、强制代码签名与双人审批合并。",
      "mitigation": "1. 禁用长期个人访问令牌（Classic PAT），统一采用细粒度短期令牌；\n2. 对关键代码库开启异常克隆与非工作时段提交告警。",
      "official_url": "https://www.securityweek.com/sap-confirms-cyberattack-source-code-reportedly-compromised/",
      "agent_prompt": "",
      "incident_date": "2026-11-27",
      "disclosed_date": "2026-11-27",
      "first_seen_at": "2026-12-16T09:20:29+08:00",
      "last_updated_at": "2026-12-16T09:20:29+08:00",
      "has_recent_update": true,
      "ai_used": "NONE",
      "ai_usage_detail": "",
      "loss_level": "NONE_OR_UNKNOWN",
      "loss_estimate": "尚未披露财务损失，疑似涉及部分 GitHub 源代码被复制与篡改",
      "attack_method": "CREDENTIAL_ABUSE",
      "industry_category": "TECH_CLOUD",
      "country_codes": [
        "DE"
      ],
      "region_group": "EUROPE",
      "matched_subs": [
        "supply-chain-oss"
      ],
      "related_cves": [],
      "references": [
        "https://www.securityweek.com/sap-confirms-cyberattack-source-code-reportedly-compromised/"
      ],
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "timeline": [
        {
          "event_date": "2026-11-27",
          "event_type": "DISCLOSED",
          "title": "SAP 确认遭遇 GitHub 异常入侵活动",
          "detail": "报道称攻击者利用被盗员工令牌复制并篡改源代码，SAP 启动调查。",
          "source_url": "https://www.securityweek.com/sap-confirms-cyberattack-source-code-reportedly-compromised/"
        }
      ],
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      },
      "has_ioc": false
    }
  ],
  "archived_summary": [
    {
      "incident_id": "INC-20261102-CHAINALYSIS-AGENTIC",
      "title": "Chainalysis 披露遭「进攻性 AI 代理技术」网络攻击并导致客户信息泄露",
      "disclosed_date": "2026-11-02",
      "incident_date": "2026-10-31",
      "severity": "HIGH",
      "status": "INVESTIGATING",
      "is_active_threat": false,
      "industry_category": "FINANCE_CRYPTO",
      "industry": "区块链安全与情报分析",
      "incident_type": "DATA_BREACH",
      "attack_method": "AI_DRIVEN",
      "ai_used": "CONFIRMED",
      "loss_level": "NONE_OR_UNKNOWN",
      "actor_key": "unattributed",
      "actor_label": "待归因 / 未知组织",
      "country_codes": [
        "US"
      ],
      "region_group": "NORTH_AMERICA",
      "related_cves": [],
      "has_ioc": false,
      "extracted_iocs": {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "total": 0
      }
    }
  ],
  "archive_meta": {
    "generated_at": "2026-12-16T13:45:06+08:00",
    "cutoff_date": "2026-11-16",
    "window_days": 30,
    "total_archived": 1,
    "months": [
      {
        "month": "2026-11",
        "file": "2026-11.json",
        "count": 1,
        "critical_count": 0,
        "ai_count": 1,
        "major_loss_count": 0
      }
    ]
  },
  "ioc_feed": {
    "generated_at": "2026-12-16T13:45:06+08:00",
    "incident_count": 1,
    "indicator_count": 5,
    "summary": {
      "ip": 2,
      "domain": 1,
      "url": 2,
      "hash": 0
    },
    "ips": [
      "204.76.203.204",
      "204.76.203.216"
    ],
    "domains": [
      "204.76-203-204.sslip.io"
    ],
    "urls": [
      "204.76.203.204/bkup/",
      "204.76.203.204/bkdl/"
    ],
    "hashes": [],
    "items": [
      {
        "type": "ip",
        "value": "204.76.203.204",
        "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
        "incident_title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
        "severity": "CRITICAL",
        "status": "ONGOING",
        "threat_actor": "待归因 / 未知组织",
        "industry_category": "CROSS_INDUSTRY",
        "disclosed_date": "2026-11-26",
        "is_active_window": true,
        "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      },
      {
        "type": "ip",
        "value": "204.76.203.216",
        "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
        "incident_title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
        "severity": "CRITICAL",
        "status": "ONGOING",
        "threat_actor": "待归因 / 未知组织",
        "industry_category": "CROSS_INDUSTRY",
        "disclosed_date": "2026-11-26",
        "is_active_window": true,
        "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      },
      {
        "type": "domain",
        "value": "204.76-203-204.sslip.io",
        "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
        "incident_title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
        "severity": "CRITICAL",
        "status": "ONGOING",
        "threat_actor": "待归因 / 未知组织",
        "industry_category": "CROSS_INDUSTRY",
        "disclosed_date": "2026-11-26",
        "is_active_window": true,
        "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      },
      {
        "type": "url",
        "value": "204.76.203.204/bkup/",
        "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
        "incident_title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
        "severity": "CRITICAL",
        "status": "ONGOING",
        "threat_actor": "待归因 / 未知组织",
        "industry_category": "CROSS_INDUSTRY",
        "disclosed_date": "2026-11-26",
        "is_active_window": true,
        "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      },
      {
        "type": "url",
        "value": "204.76.203.204/bkdl/",
        "incident_id": "INC-20261126-MICOLLAB-AI-0DAY",
        "incident_title": "Mitel MiCollab 五个漏洞遭疑似 AI 辅助 0-Day 入侵，32 分钟内接管域控并窃取业务库",
        "severity": "CRITICAL",
        "status": "ONGOING",
        "threat_actor": "待归因 / 未知组织",
        "industry_category": "CROSS_INDUSTRY",
        "disclosed_date": "2026-11-26",
        "is_active_window": true,
        "official_url": "https://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html"
      }
    ]
  },
  "recent_events": [
    {
      "incident_id": "INC-20261214-NEMESIIS-USGOV",
      "event_date": "2026-12-15",
      "event_type": "UPDATE",
      "title": "监测到自传播 NemesIIS 蠕虫与 Weaxor 勒索快速利用",
      "detail": "ThreatDown 记录到攻击者在收到未认证 HTTP 请求后不到 1 分钟即执行 Weaxor 勒索软件。",
      "source_url": "https://www.darkreading.com/vulnerabilities-threats/self-spreading-nemesiis-worm-vulnerable-servers",
      "victim": "美国多家联邦与州级政府机构服务器",
      "incident_type": "ZERO_DAY_CAMPAIGN",
      "severity": "CRITICAL",
      "threat_actor": "Weaxor / 疑似使用 Artex 的攻击者"
    },
    {
      "incident_id": "INC-20261214-AKIRA-TAKEDOWN",
      "event_date": "2026-12-14",
      "event_type": "OFFICIAL_STATEMENT",
      "title": "欧警署与美国司法部正式公布 Akira 打击战果",
      "detail": "确认该组织累计涉及 12,000 家受害企业及约 3.815 亿美元勒索资金。",
      "source_url": "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html",
      "victim": "全球逾 12,000 家企业与机构（含美国至少 1,830 起医院、学校与关键基础设施受害案）",
      "incident_type": "RANSOMWARE",
      "severity": "CRITICAL",
      "threat_actor": "Akira"
    },
    {
      "incident_id": "INC-20261214-SHAI-HULUD-AI",
      "event_date": "2026-12-14",
      "event_type": "DISCLOSED",
      "title": "Air Security 公开披露 AI Hulud 供应链攻击活动",
      "detail": "确认受影响规模已超 400 个仓库与 50 个账号，且仍在持续传播。",
      "source_url": "https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents",
      "victim": "GitHub 开发者账号及多个知名开源项目个人 Fork 仓库",
      "incident_type": "SUPPLY_CHAIN",
      "severity": "HIGH",
      "threat_actor": "Shai-Hulud"
    },
    {
      "incident_id": "INC-20261214-NEMESIIS-USGOV",
      "event_date": "2026-12-14",
      "event_type": "AI_CONFIRMED",
      "title": "确认 AI 代理驱动攻击攻陷 81 台美国政府服务器",
      "detail": "攻击者疑似使用 Artex 自主代理在 13 小时内执行 928 项任务并植入 Webshell。",
      "source_url": "https://www.securityweek.com/us-government-servers-hacked-via-nemesiis-flaw-in-ai-driven-attacks/",
      "victim": "美国多家联邦与州级政府机构服务器",
      "incident_type": "ZERO_DAY_CAMPAIGN",
      "severity": "CRITICAL",
      "threat_actor": "Weaxor / 疑似使用 Artex 的攻击者"
    },
    {
      "incident_id": "INC-20261211-CZECH-INTERIOR",
      "event_date": "2026-12-11",
      "event_type": "DISCLOSED",
      "title": "捷克内政部确认遭遇严重网络攻击并下线 IT 系统",
      "detail": "官方评估快速断网阻止了数据窃取，具体攻击类型与归因仍在取证调查中。",
      "source_url": "https://www.bleepingcomputer.com/news/security/czech-government-shuts-down-it-systems-to-contain-cyberattack/",
      "victim": "捷克共和国公共管理与内政部（Ministry of the Interior）",
      "incident_type": "DDOS_OUTAGE",
      "severity": "HIGH",
      "threat_actor": "待归因"
    },
    {
      "incident_id": "INC-20261211-RYANAIR-APEXX",
      "event_date": "2026-12-11",
      "event_type": "DISCLOSED",
      "title": "Ryanair 披露第三方支付商 APEXX 数据泄露波及 50 万乘客",
      "detail": "APEXX 确认正在调查事件范围，服务维持正常运转。",
      "source_url": "https://www.bleepingcomputer.com/news/security/ryanair-data-breach-at-payment-provider-impacts-500-000-passengers/",
      "victim": "Ryanair（经第三方支付服务商 APEXX）",
      "incident_type": "DATA_BREACH",
      "severity": "HIGH",
      "threat_actor": "待归因"
    },
    {
      "incident_id": "INC-20261214-AKIRA-TAKEDOWN",
      "event_date": "2026-12-09",
      "event_type": "CONTAINED",
      "title": "多国联合开展 Dystopia 执法收网行动",
      "detail": "查封 Akira 逾 300 台服务器与域名，查扣约 300 万欧元加密资产与法币。",
      "source_url": "https://thehackernews.com/2026/12/police-seize-over-300-servers-and.html",
      "victim": "全球逾 12,000 家企业与机构（含美国至少 1,830 起医院、学校与关键基础设施受害案）",
      "incident_type": "RANSOMWARE",
      "severity": "CRITICAL",
      "threat_actor": "Akira"
    }
  ],
  "runs": [
    {
      "run_at": "2026-12-16T09:20:29+08:00",
      "source": "ai-daily-intel",
      "total_processed": 12,
      "new_count": 12,
      "updated_count": 0
    }
  ]
};
