#!/usr/bin/env python3
"""SQLite storage and progress-diff engine for incident-tracker."""

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "incidents.db"
WATCHLIST_PATH = BASE_DIR / "config" / "watchlist.json"

_CIRCLED_NUM_RE = re.compile(r"[\u2460-\u2473]")

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

LOSS_LEVEL_RANK = {
    "CATASTROPHIC": 4,
    "MAJOR": 3,
    "MODERATE": 2,
    "MINOR": 1,
    "NONE_OR_UNKNOWN": 0,
}

VALID_INCIDENT_TYPES = {
    "RANSOMWARE",
    "DATA_BREACH",
    "SUPPLY_CHAIN",
    "APT_ESPIONAGE",
    "ZERO_DAY_CAMPAIGN",
    "NDAY_EXPLOIT_CAMPAIGN",
    "CLOUD_IDENTITY",
    "DDOS_OUTAGE",
    "CRYPTO_HEIST",
    "OTHER",
}

VALID_ATTACK_METHODS = {
    "VULN_EXPLOIT",
    "PHISHING_SOCIAL",
    "CREDENTIAL_ABUSE",
    "SUPPLY_CHAIN",
    "MISCONFIG",
    "MALWARE_LOADER",
    "DDOS_FLOOD",
    "INSIDER_ABUSE",
    "AI_DRIVEN",
    "UNKNOWN",
}

VALID_AI_STATES = {"CONFIRMED", "SUSPECTED", "NONE"}

VALID_INDUSTRY_CATEGORIES = {
    "GOVERNMENT",
    "FINANCE_CRYPTO",
    "TECH_CLOUD",
    "MANUFACTURING",
    "HEALTHCARE",
    "ENERGY_UTILITIES",
    "TELECOM_ISP",
    "RETAIL_COMMERCE",
    "TRANSPORT_AVIATION",
    "EDUCATION",
    "CRITICAL_INFRA",
    "CROSS_INDUSTRY",
    "OTHER",
}

INDUSTRY_CATEGORY_HINTS = [
    ("CROSS_INDUSTRY", ("跨行业", "多行业", "cross-industry", "multiple sectors", "various industries")),
    ("GOVERNMENT", ("政府", "政务", "公共部门", "内政部", "联邦", "国防", "军队", "government", "federal", "ministry", "municipality", "public sector")),
    ("FINANCE_CRYPTO", ("金融", "银行", "銀行", "信托", "信託", "保险", "保險", "支付", "加密", "区块链", "交易所", "证券", "證券", "証券", "증권", "券商", "finance", "bank", "fintech", "payment", "crypto", "blockchain", "exchange", "insurance", "broker", "brokerage", "securities", "trust bank")),
    ("HEALTHCARE", ("医疗", "医院", "医药", "健康", "诊所", "healthcare", "hospital", "medical", "pharma", "clinic")),
    ("ENERGY_UTILITIES", ("能源", "电力", "石油", "天然气", "水务", "公用事业", "energy", "oil", "gas", "power", "utility", "water")),
    ("TRANSPORT_AVIATION", ("航空", "航司", "交通", "物流", "航运", "铁路", "港口", "aviation", "airline", "transport", "logistics", "shipping", "rail")),
    ("RETAIL_COMMERCE", ("零售", "超市", "电商", "消费", "商超", "retail", "supermarket", "e-commerce", "ecommerce", "store")),
    ("MANUFACTURING", ("制造", "工厂", "电子制造", "汽车", "半导体", "工业", "manufacturing", "factory", "automotive", "semiconductor", "industrial")),
    ("TELECOM_ISP", ("电信", "运营商", "通信", "宽带", "telecom", "isp", "carrier", "telecommunications")),
    ("EDUCATION", ("教育", "高校", "大学", "学校", "科研", "education", "university", "school", "college", "research")),
    ("CRITICAL_INFRA", ("关键基础设施", "工控", "ics", "scada", "ot", "critical infrastructure")),
    ("TECH_CLOUD", ("软件", "开源", "云服务", "密码管理", "科技", "互联网", "saas", "开发者", "供应链", "tech", "software", "cloud", "saas", "developer", "github", "it ")),
]

COUNTRY_HINTS = [
    ("US", ("美国", "北美（美国", "united states", "u.s.", "us government", "federal", "american")),
    ("CA", ("加拿大", "canada", "canadian")),
    ("GB", ("英国", "united kingdom", "u.k.", "uk", "britain", "british")),
    ("DE", ("德国", "germany", "german")),
    ("FR", ("法国", "france", "french")),
    ("IE", ("爱尔兰", "ireland", "irish")),
    ("CZ", ("捷克", "czech", "czechia")),
    ("CH", ("瑞士", "switzerland", "swiss")),
    ("NL", ("荷兰", "netherlands", "dutch")),
    ("ES", ("西班牙", "spain", "spanish")),
    ("IT", ("意大利", "italy", "italian", "italia", "cert-agid")),
    ("PL", ("波兰", "poland", "polish")),
    ("RO", ("罗马尼亚", "romania", "romanian")),
    ("SE", ("瑞典", "sweden", "swedish")),
    ("NO", ("挪威", "norway", "norwegian")),
    ("FI", ("芬兰", "finland", "finnish")),
    ("UA", ("乌克兰", "ukraine", "ukrainian")),
    ("RU", ("俄罗斯", "russia")),
    ("CN", ("中国大陆", "中国（", "china")),
    ("TW", ("台湾", "富士康", "foxconn", "taiwan", "taiwanese")),
    ("HK", ("香港", "hong kong", "pcpd")),
    ("JP", ("日本", "japan", "japanese")),
    ("KR", ("韩国", "south korea")),
    ("IN", ("印度", "india", "indian")),
    ("SG", ("新加坡", "singapore")),
    ("AU", ("澳大利亚", "澳洲", "australia", "australian")),
    ("NZ", ("新西兰", "new zealand")),
    ("BR", ("巴西", "brazil", "brazilian")),
    ("MX", ("墨西哥", "mexico", "mexican")),
    ("IL", ("以色列", "israel", "israeli")),
    ("AE", ("阿联酋", "uae", "dubai")),
    ("SA", ("沙特", "saudi")),
    ("ZA", ("南非", "south africa")),
]

REGION_GROUP_HINTS = [
    ("NORTH_AMERICA", ("北美", "美国", "加拿大", "north america", "united states", "canada")),
    ("EUROPE", ("欧洲", "欧美", "欧盟", "英国", "德国", "法国", "意大利", "瑞士", "爱尔兰", "捷克", "荷兰", "西班牙", "europe", "eu")),
    ("APAC", ("亚太", "亚洲", "中国", "台湾", "香港", "日本", "韩国", "印度", "新加坡", "澳大利亚", "apac", "asia")),
    ("LATAM", ("拉美", "南美", "巴西", "墨西哥", "latin america", "south america")),
    ("MEA", ("中东", "非洲", "以色列", "阿联酋", "沙特", "南非", "middle east", "africa")),
]

VALID_STATUSES = {
    "ONGOING",
    "INVESTIGATING",
    "CONTAINED",
    "RESOLVED",
    "DISPUTED",
}


def normalize_numbered_list(text: str) -> str:
    """Normalize inline or circled numbered lists into newline-separated `1. ` lines."""
    s = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not s:
        return ""

    def _replace_circled(m):
        num = ord(m.group(0)) - 0x2460 + 1
        return f"\n{num}. "

    s = _CIRCLED_NUM_RE.sub(_replace_circled, s)

    has_alt_list = bool(
        re.search(
            r"(?:^|[\s：:；;。])(?:[（(]1[）)]|1[)、])[ \t]*[\u4e00-\u9fffA-Za-z<\[]",
            s,
        )
    )
    s = re.sub(
        r"(?m)^[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*(?=[\u4e00-\u9fffA-Za-z<\[]|\S)",
        lambda m: f"{m.group(1) or m.group(2)}. ",
        s,
    )
    s = re.sub(
        r"([：:;；。])[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*(?=[\u4e00-\u9fffA-Za-z<\[])",
        lambda m: f"{m.group(1)}\n{m.group(2) or m.group(3)}. ",
        s,
    )

    s = re.sub(
        r"([：:])[ \t]*(?=1\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
        r"\1\n",
        s,
    )
    s = re.sub(
        r"([；;。])[ \t]*(?=(?:\d{1,2})\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
        r"\1\n",
        s,
    )
    if re.search(r"(?:^|[\s：:；;。])1\.(?!\d)", s):
        s = re.sub(
            r"([^\n\d])[ \t]+(?=(?:[2-9]|1\d|20)\.(?!\d)(?:[ \t]+|(?=[\u4e00-\u9fffA-Za-z])))",
            r"\1\n",
            s,
        )
    if has_alt_list:
        s = re.sub(
            r"([^\n\d])[ \t]+(?=(?:[（(](?:[2-9]|1\d|20)[）)]|(?:[2-9]|1\d|20)[)、])[ \t]*[\u4e00-\u9fffA-Za-z<\[])",
            r"\1\n",
            s,
        )
        s = re.sub(
            r"(?m)^[ \t]*(?:[（(](\d{1,2})[）)]|(\d{1,2})[)、])[ \t]*",
            lambda m: f"{m.group(1) or m.group(2)}. ",
            s,
        )

    lines = []
    for raw_line in s.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"^(\d{1,2})\.(?!\d)[ \t]*", r"\1. ", line)
        lines.append(line)
    return "\n".join(lines)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    victim TEXT DEFAULT '',
    industry TEXT DEFAULT '',
    industry_category TEXT DEFAULT 'OTHER',
    region TEXT DEFAULT '',
    country_codes TEXT DEFAULT '[]',
    region_group TEXT DEFAULT 'GLOBAL',
    incident_type TEXT DEFAULT 'OTHER',
    threat_actor TEXT DEFAULT '',
    severity TEXT DEFAULT 'HIGH',
    status TEXT DEFAULT 'ONGOING',
    is_active_threat INTEGER DEFAULT 0,
    data_leaked INTEGER DEFAULT 0,
    ransom_demanded INTEGER DEFAULT 0,
    supply_chain_impact INTEGER DEFAULT 0,
    ai_used TEXT DEFAULT 'NONE',
    ai_usage_detail TEXT DEFAULT '',
    loss_level TEXT DEFAULT 'NONE_OR_UNKNOWN',
    loss_estimate TEXT DEFAULT '',
    matched_subs TEXT DEFAULT '[]',
    related_cves TEXT DEFAULT '[]',
    attack_method TEXT DEFAULT 'UNKNOWN',
    attack_vector TEXT DEFAULT '',
    mitre_ttps TEXT DEFAULT '',
    impact_scope TEXT DEFAULT '',
    iocs TEXT DEFAULT '',
    detection_and_hunting TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    response_actions TEXT DEFAULT '',
    mitigation TEXT DEFAULT '',
    official_url TEXT DEFAULT '',
    agent_prompt TEXT DEFAULT '',
    references_json TEXT DEFAULT '[]',
    incident_date TEXT DEFAULT '',
    disclosed_date TEXT DEFAULT '',
    first_seen_at TEXT NOT NULL,
    last_updated_at TEXT NOT NULL,
    has_recent_update INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    event_date TEXT NOT NULL,
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT DEFAULT '',
    source_url TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(incident_id, event_date, event_type, title)
);

CREATE TABLE IF NOT EXISTS daily_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at TEXT NOT NULL,
    source TEXT NOT NULL,
    total_processed INTEGER DEFAULT 0,
    new_count INTEGER DEFAULT 0,
    updated_count INTEGER DEFAULT 0,
    notes TEXT DEFAULT ''
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(incidents)")}
    migrations = [
        ("ai_used", "TEXT DEFAULT 'NONE'"),
        ("ai_usage_detail", "TEXT DEFAULT ''"),
        ("loss_level", "TEXT DEFAULT 'NONE_OR_UNKNOWN'"),
        ("loss_estimate", "TEXT DEFAULT ''"),
        ("attack_method", "TEXT DEFAULT 'UNKNOWN'"),
        ("industry_category", "TEXT DEFAULT 'OTHER'"),
        ("country_codes", "TEXT DEFAULT '[]'"),
        ("region_group", "TEXT DEFAULT 'GLOBAL'"),
    ]
    for col_name, col_def in migrations:
        if col_name not in cols:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}")
            conn.commit()
    to_backfill = conn.execute(
        "SELECT incident_id, industry, victim, title, summary FROM incidents WHERE industry_category IS NULL OR industry_category = '' OR industry_category = 'OTHER'"
    ).fetchall()
    updated_backfill = False
    for r in to_backfill:
        inferred = infer_industry_category(r["industry"], r["victim"], r["title"], r["summary"])
        if inferred != "OTHER":
            conn.execute(
                "UPDATE incidents SET industry_category = ? WHERE incident_id = ?",
                (inferred, r["incident_id"]),
            )
            updated_backfill = True
    if updated_backfill:
        conn.commit()
    geo_backfill = conn.execute(
        "SELECT incident_id, region, victim, title, summary FROM incidents WHERE country_codes IS NULL OR country_codes = '' OR country_codes = '[]'"
    ).fetchall()
    updated_geo = False
    for r in geo_backfill:
        codes, rgroup = infer_geo_tags(r["region"], r["victim"], r["title"], r["summary"])
        conn.execute(
            "UPDATE incidents SET country_codes = ?, region_group = ? WHERE incident_id = ?",
            (json.dumps(codes, ensure_ascii=False), rgroup, r["incident_id"]),
        )
        updated_geo = True
    if updated_geo:
        conn.commit()
    return conn


def load_watchlist() -> dict:
    with open(WATCHLIST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_severity(sev: str | None, fallback: str = "HIGH") -> str:
    s = str(sev or "").strip().upper()
    return s if s in SEVERITY_RANK else fallback


def normalize_incident_type(itype: str | None) -> str:
    s = str(itype or "").strip().upper()
    return s if s in VALID_INCIDENT_TYPES else "OTHER"


def normalize_attack_method(method: str | None) -> str:
    s = str(method or "").strip().upper()
    return s if s in VALID_ATTACK_METHODS else "UNKNOWN"


def normalize_ai_used(val) -> str:
    if isinstance(val, bool):
        return "CONFIRMED" if val else "NONE"
    s = str(val or "").strip().upper()
    if s in VALID_AI_STATES:
        return s
    if s in ("TRUE", "YES", "1"):
        return "CONFIRMED"
    return "NONE"


def normalize_loss_level(level: str | None) -> str:
    s = str(level or "").strip().upper()
    return s if s in LOSS_LEVEL_RANK else "NONE_OR_UNKNOWN"


def infer_industry_category(industry: str = "", victim: str = "", title: str = "", summary: str = "") -> str:
    primary = str(industry or "").strip().lower()
    if primary:
        for cat, kws in INDUSTRY_CATEGORY_HINTS:
            if any(k in primary for k in kws):
                return cat
    fallback_text = " ".join([str(victim or ""), str(title or ""), str(summary or "")]).lower()
    for cat, kws in INDUSTRY_CATEGORY_HINTS:
        if cat == "CROSS_INDUSTRY":
            continue
        if any(k in fallback_text for k in kws):
            return cat
    return "OTHER"


def normalize_industry_category(cat: str | None, industry: str = "", victim: str = "", title: str = "", summary: str = "") -> str:
    s = str(cat or "").strip().upper()
    if s in VALID_INDUSTRY_CATEGORIES and s != "OTHER":
        return s
    inferred = infer_industry_category(industry, victim, title, summary)
    if inferred != "OTHER":
        return inferred
    return s if s in VALID_INDUSTRY_CATEGORIES else "OTHER"


def _geo_kw_match(kw: str, text: str) -> bool:
    if not kw or not text:
        return False
    if kw.isascii():
        left = r"(?<![a-z0-9])" if kw[0].isalnum() else ""
        right = r"(?![a-z0-9])" if kw[-1].isalnum() else ""
        if left or right:
            return re.search(f"{left}{re.escape(kw)}{right}", text) is not None
    return kw in text


def normalize_single_country_codes(codes: list[str] | None) -> list[str]:
    """Enforce single-country attribution: 1 specific ISO-2 code, else ['GLOBAL']."""
    cleaned = list(dict.fromkeys(str(c).strip().upper() for c in (codes or []) if str(c).strip()))
    specific = [c for c in cleaned if c != "GLOBAL"]
    if len(specific) == 1:
        return specific
    return ["GLOBAL"]


def infer_geo_tags(region: str = "", victim: str = "", title: str = "", summary: str = "") -> tuple[list[str], str]:
    reg_strip = str(region or "").strip().upper()
    reg_low = str(region or "").strip().lower()
    if reg_low.startswith(("全球", "global", "跨区域", "多国")):
        return ["GLOBAL"], "GLOBAL"

    valid_iso2 = {iso2 for iso2, _ in COUNTRY_HINTS}
    codes: list[str] = []
    if len(reg_strip) == 2 and reg_strip in valid_iso2:
        codes.append(reg_strip)
    primary = f"{region or ''} {victim or ''}".lower()
    for iso2, kws in COUNTRY_HINTS:
        if any(_geo_kw_match(k, primary) for k in kws):
            codes.append(iso2)
    if any(_geo_kw_match(k, primary) for k in ("全球", "global", "worldwide", "多国")):
        codes.append("GLOBAL")
    if not codes:
        fallback = f"{title or ''}".lower()
        for iso2, kws in COUNTRY_HINTS:
            if any(_geo_kw_match(k, fallback) for k in kws):
                codes.append(iso2)
    codes = normalize_single_country_codes(codes)

    rgroup = "GLOBAL"
    for grp, kws in REGION_GROUP_HINTS:
        if any(_geo_kw_match(k, reg_low) for k in kws):
            rgroup = grp
            break
    if rgroup == "GLOBAL" and codes != ["GLOBAL"]:
        for grp, kws in REGION_GROUP_HINTS:
            if any(_geo_kw_match(k, primary) for k in kws):
                rgroup = grp
                break
    return codes, rgroup


def normalize_status(status: str | None) -> str:
    s = str(status or "").strip().upper()
    return s if s in VALID_STATUSES else "ONGOING"


def match_subscriptions(item: dict, watchlist: dict) -> list[str]:
    haystack = " ".join([
        str(item.get("incident_id", "")),
        str(item.get("title", "")),
        str(item.get("victim", "")),
        str(item.get("industry", "")),
        str(item.get("region", "")),
        str(item.get("threat_actor", "")),
        str(item.get("incident_type", "")),
        str(item.get("attack_method", "")),
        str(item.get("attack_vector", "")),
        str(item.get("ai_usage_detail", "")),
        str(item.get("loss_estimate", "")),
        str(item.get("summary", "")),
        str(item.get("impact_scope", "")),
        " ".join(item.get("related_cves") or []),
    ]).lower()

    item_sev = normalize_severity(item.get("severity"), "MEDIUM")
    default_min = normalize_severity(
        watchlist.get("settings", {}).get("default_min_severity"), "LOW"
    )
    matched = []
    for sub in watchlist.get("subscriptions", []):
        kws = sub.get("keywords", [])
        if any(str(kw).lower() in haystack for kw in kws):
            min_sev = normalize_severity(sub.get("min_severity"), default_min)
            if SEVERITY_RANK.get(item_sev, 0) >= SEVERITY_RANK.get(min_sev, 0):
                matched.append(sub["id"])
    return matched


_TRAD_ONLY_CHARS = frozenset("體個資駭網電聯國證業發會計進報點數萬億與產處線實開關從無為總導機說儲廣據錄際護帳碼憑鑑訊註閱轉擴響應變檢視擊侵洩")
_SIMP_ONLY_CHARS = frozenset("体个资骇网电联国证业发会计进报点数万亿与产处线实开关从无为总导机说储广据录际护帐码凭鉴讯注阅转扩响应变检视击侵泄")
_QUOTED_SPAN_RE = re.compile(r"「[^」]*」|『[^』]*』|“[^”]*”|\"[^\"]*\"|（[^）]*）|\([^)]*\)")


def _detect_text_lang(text: str) -> str:
    """Classify text script/variant into 'ko' | 'ja' | 'zh-hant' | 'zh-hans' | 'other'."""
    s = (text or "").strip()
    if not s:
        return "other"
    unquoted = _QUOTED_SPAN_RE.sub("", s)
    hangul_cnt = len(re.findall(r"[\uac00-\ud7a3]", unquoted))
    kana_cnt = len(re.findall(r"[\u3040-\u30ff]", unquoted))
    han_cnt = len(re.findall(r"[\u4e00-\u9fff]", unquoted))
    trad_cnt = sum(1 for ch in unquoted if ch in _TRAD_ONLY_CHARS)
    simp_cnt = sum(1 for ch in unquoted if ch in _SIMP_ONLY_CHARS)
    hiragana_cnt = len(re.findall(r"[\u3040-\u309f]", unquoted))
    if hangul_cnt > 0 and (han_cnt == 0 or hangul_cnt >= han_cnt * 0.25 or simp_cnt == 0):
        return "ko"
    if kana_cnt >= 2 and (
        han_cnt == 0
        or simp_cnt == 0
        or (kana_cnt / max(han_cnt, 1) >= 0.20 and (hiragana_cnt > 0 or kana_cnt / max(han_cnt, 1) >= 0.45))
    ):
        return "ja"
    if kana_cnt >= 1 and han_cnt > 0 and kana_cnt / max(han_cnt, 1) >= 0.25 and simp_cnt == 0:
        return "ja"
    if re.search(r"[\u4e00-\u9fff]", s) is None:
        return "other"
    if trad_cnt >= 2 and trad_cnt > simp_cnt:
        return "zh-hant"
    return "zh-hans"


def _keep_zh_or_new(new_val, old_val) -> str:
    new_s = (new_val or "").strip()
    old_s = (old_val or "").strip()
    if not new_s:
        return old_s
    if not old_s:
        return new_s
    old_lang = _detect_text_lang(old_s)
    new_lang = _detect_text_lang(new_s)
    if old_lang == "zh-hans" and new_lang != "zh-hans":
        return old_s
    if old_lang == "zh-hant" and new_lang not in ("zh-hans", "zh-hant"):
        return old_s
    return new_s


_OFFICIAL_HOSTS = (
    "sec.gov", "cisa.gov", "bsi.bund.de", "ncsc.gov.uk", "cyber.gov.au",
    "msrc.microsoft.com", "fortiguard.com", "support.apple.com", "adobe.com",
)
_RESEARCH_HOSTS = (
    "unit42.paloaltonetworks.com", "microsoft.com", "blog.talosintelligence.com",
    "mandiant.com", "cloud.google.com", "crowdstrike.com", "sentinelone.com",
    "sophos.com", "bitdefender.com", "watchtowr.com", "rapid7.com", "wiz.io",
    "akamai.com", "cloudflare.com", "kaspersky.com", "eset.com",
)
_MEDIA_HOSTS = (
    "bleepingcomputer.com", "therecord.media", "thehackernews.com",
    "securityweek.com", "darkreading.com", "techcrunch.com",
    "databreaches.net", "krebsonsecurity.com", "arstechnica.com",
    "reuters.com", "bloomberg.com", "zdnet.com", "cybersecuritydive.com",
)
_DISPUTED_HOSTS = ("ransomware.live", "ransomlook.org")
_VICTIM_LEGAL_SUFFIX_RE = re.compile(
    r"(?:[\s,]+(?:s\.?p\.?a|s\.?r\.?l|s\.?a\.?s|s\.?a|b\.?v|n\.?v|k\.?k|a/s|l\.?p|inc|incorporated|corp|corporation|ltd|limited|llc|llp|group|holdings|holding|co|company|plc|ag|nv|gmbh|pty|oyj|ab|as|se)\.?)+\s*$",
    re.I,
)
_TITLE_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "their", "after", "amid", "over", "into",
    "onto", "via", "under", "about", "more", "than", "says", "said", "reports", "reported", "discloses",
    "disclosed", "confirms", "confirmed", "warns", "warning", "alert", "blames", "claims", "claimed",
    "cyberattack", "cyberattacks", "cyber", "attack", "attacks", "attackers", "hackers", "hacked",
    "breach", "breached", "data", "leak", "leaked", "exposed", "stolen", "steal", "steals", "flaw",
    "flaws", "bug", "bugs", "vulnerability", "vulnerabilities", "critical", "severe", "high", "new",
    "security", "incident", "incidents", "exploited", "exploit", "exploits", "actively", "wild",
    "malware", "ransomware", "gang", "gangs", "group", "company", "giant", "major", "server", "servers",
    "system", "systems", "service", "services", "disruption", "disruptions", "outage", "offline",
    "users", "customer", "customers", "client", "clients", "records", "files", "network", "networks",
    "update", "updates", "patch", "patched", "zero", "campaign", "threat", "actors", "target", "targets",
    "targeting", "impacting", "affected", "affecting", "million", "thousand",
}
_CROWD_VICTIM_MARKERS = ("多家", "全球", "暴露", "用户", "机构", "企业", "部门", "系统", "终端", "未具名", "逾 ", "超过")


def source_authority_score(url: str = "", status: str = "") -> int:
    """Rank source reliability: official/SEC/CERT (40) > vendor research (30) > security media (20) > leak tracker (10)."""
    u = str(url or "").strip().lower()
    st = str(status or "").strip().upper()
    if u:
        host = urlparse(u).netloc.lower()
        if host.startswith("www."):
            host = host[4:]
        if any(h == host or host.endswith("." + h) for h in _DISPUTED_HOSTS):
            return 10
        if host.endswith(".gov") or ".gov." in host or host.startswith(("cert.", "investor.", "investors.", "ir.", "trust.", "status.", "security.")) or "investors." in host or any(h == host or host.endswith("." + h) for h in _OFFICIAL_HOSTS):
            return 40
        if "github.com" in host and "/security/advisories" in u:
            return 40
        if any(h == host or host.endswith("." + h) for h in _RESEARCH_HOSTS):
            return 30
        if any(h == host or host.endswith("." + h) for h in _MEDIA_HOSTS):
            return 20
        return 15
    return 10 if st == "DISPUTED" else 15


def best_source_authority(item: dict) -> int:
    urls = [item.get("official_url", "")] + list(item.get("references") or [])
    scores = [source_authority_score(u, item.get("status", "")) for u in urls if u]
    return max(scores) if scores else source_authority_score("", item.get("status", ""))


_VICTIM_CORP_ZH_RE = re.compile(
    r"(?:株式会社|有限会社|合同会社|一般社団法人|公益財団法人|独立行政法人|주식회사|재단법인|사단법인|股份有限公司|集团有限公司|控股有限公司|有限责任公司|有限公司)"
)
_GENERIC_VICTIM_KEYS = frozenset({
    "公司", "集团", "银行", "政府", "平台", "企业", "机构", "协会", "中心",
    "日本", "韩国", "美国", "中国", "台湾", "香港", "英国", "德国", "法国", "印度", "全球",
    "株式会社", "有限会社", "合同会社", "unknown", "none", "n/a", "未具名",
    "energy", "insurance", "power", "health", "healthcare", "bank", "banking", "finance",
    "hospital", "clinic", "telecom", "cloud", "software", "tech", "retail", "media",
    "group", "corp", "company", "security", "network", "systems", "services", "solutions",
    "global", "national",
})


def _is_specific_article_url(url: str) -> bool:
    """Reject empty or bare-homepage URLs so unrelated stories never collide on domain roots."""
    s = str(url or "").strip()
    if not s:
        return False
    parsed = urlparse(s)
    if not parsed.netloc:
        return False
    path = (parsed.path or "").strip("/")
    query = (parsed.query or "").strip()
    if not path and not query:
        return False
    if path.lower() in ("index.html", "index.htm", "index.php", "home", "news") and not query:
        return False
    return True


_CROWD_TAIL_SPLIT_RE = re.compile(r"\s*(?:以及|及其|及|并波及|波及|并影响)(?=.*(?:全球|多家|多个|部分|高校|客户|机构|企业|用户|部门|医院|学校|银行|系统))")


def normalize_victim_key(victim: str) -> str:
    """Extract canonical named-entity key for victim matching; returns '' for generic descriptions."""
    raw = str(victim or "").strip()
    if not raw:
        return ""
    head = _CROWD_TAIL_SPLIT_RE.split(raw, maxsplit=1)[0].strip()
    candidate = head if (head and head != raw and not any(m in head for m in _CROWD_VICTIM_MARKERS)) else raw
    if any(m in candidate for m in _CROWD_VICTIM_MARKERS) and (len(candidate) > 16 or re.match(r"^(?:多家|多个|部分|全球|未具名).*(?:企业|机构|组织|公司|部门|用户|系统|平台|设施)$", candidate)):
        return ""
    paren_matches = re.findall(r"\(([^)]*)\)|（([^）]*)）", candidate)
    paren_latin = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9 ._-]{2,}", " ".join(m for pair in paren_matches for m in pair if m))
    cleaned = re.sub(r"\([^)]*\)|（[^）]*）", " ", candidate)
    cleaned = _VICTIM_CORP_ZH_RE.sub(" ", cleaned)
    cleaned = re.sub(r"^the\s+", "", cleaned.strip(), flags=re.I)
    cleaned = _VICTIM_LEGAL_SUFFIX_RE.sub(" ", cleaned)
    cleaned = re.sub(r"[^a-z0-9\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3-]+", " ", cleaned.lower())
    cleaned = " ".join(tok.strip("-") for tok in cleaned.split() if tok.strip("-"))
    if not cleaned and paren_latin:
        for cand_latin in paren_latin:
            if _RELATIONAL_PAREN_RE.search(cand_latin.strip()):
                continue
            cand_norm = re.sub(r"[^a-z0-9-]+", " ", cand_latin.lower()).strip()
            cand_norm = " ".join(tok.strip("-") for tok in cand_norm.split() if tok.strip("-"))
            if cand_norm and not _is_qualifier_alias(cand_norm):
                cleaned = cand_norm
                break
    min_len = 4 if cleaned.isascii() else 2
    if len(cleaned) < min_len or cleaned in _GENERIC_VICTIM_KEYS:
        return ""
    return cleaned


_ALIAS_QUALIFIER_STOPWORDS = frozenset({
    "us", "uk", "usa", "eu", "uae", "korea", "south korea", "north korea", "japan", "china",
    "taiwan", "hong kong", "united states", "america", "europe", "asia", "apac", "emea", "latam",
    "global", "germany", "france", "britain", "canada", "australia", "india", "singapore",
    "russia", "ukraine", "brazil", "mexico", "spain", "italy", "netherlands", "sweden",
    "switzerland", "poland", "turkey", "israel", "saudi arabia", "indonesia", "vietnam",
    "thailand", "malaysia", "philippines",
    "south", "north", "east", "west", "central", "regional", "local", "national", "international",
    "subsidiary", "division", "branch", "affiliate", "unit", "office", "hq", "headquarters",
    "formerly", "formerly known as",
    "healthcare", "hospital", "clinic", "finance", "banking", "bank", "insurance", "semiconductor",
    "telecom", "government", "education", "university", "college", "school", "energy", "retail",
    "manufacturing", "cloud", "software", "tech", "city", "county", "state", "ministry", "agency",
    "department", "authority", "police", "court", "airline", "hotel", "pharmacy", "utility",
    "manufacturer", "vendor", "provider", "supplier", "contractor", "partner", "customer", "client",
    "corp", "corporation", "inc", "incorporated", "ltd", "limited", "llc", "llp", "plc",
    "co", "company", "group", "holdings", "holding", "gmbh", "ag", "sa", "bv", "nv", "kk", "pty",
    "株式会社", "有限会社", "合同会社", "股份有限公司", "有限责任公司", "有限公司", "控股",
    "半导体", "医疗", "医疗机构", "医院", "诊所", "金融", "银行", "保险", "政府", "电信", "教育",
    "大学", "学校", "能源", "零售", "制造", "航空", "酒店", "药房", "法院", "警方",
    "子公司", "母公司", "分公司", "关联公司", "第三方", "供应商", "外包商", "服务商", "分支机构",
    "办事处", "总部", "研究院", "实验室", "集团", "公司", "企业", "机构", "部门", "单位",
    "客户", "合作伙伴", "供应链",
    "韩国", "日本", "美国", "中国", "台湾", "香港", "欧洲", "亚太", "全球",
    "俄罗斯", "英国", "德国", "法国", "加拿大", "澳大利亚", "印度", "新加坡",
    "巴西", "意大利", "西班牙", "荷兰", "乌克兰", "以色列",
})
_CJK_QUALIFIER_STOPWORDS = tuple(
    sorted((w for w in _ALIAS_QUALIFIER_STOPWORDS if not w.isascii()), key=len, reverse=True)
)
_RELATIONAL_PAREN_RE = re.compile(
    r"^(?:(?:now|formerly|previously)\s+)?(?:(?:a|an|the)\s+)?(?:(?:us|uk|eu|global|regional|local|former|wholly[- ]owned)\s+)*"
    r"(?:subsidiary|division|branch|unit|affiliate|brand|product|service|part|member|owned|operated|acquired|parent)\s+(?:of|by|from)\b"
    r"|^(?:隶属|属于|旗下|母公司[为是:：]?|子公司[为是:：]?|含\s*|包括|波及|涉及|受影响|连带)",
    re.I,
)


def _is_qualifier_alias(alias: str) -> bool:
    """Return True if a parenthesized alias is too short or purely a geo/sector/role qualifier."""
    if not alias or alias in _ALIAS_QUALIFIER_STOPWORDS:
        return True
    if alias.isascii() and len(alias) < 4:
        return True
    if not alias.isascii() and len(alias) < 2:
        return True
    tokens = alias.split()
    if tokens and all(
        tok in _ALIAS_QUALIFIER_STOPWORDS or (tok.isascii() and len(tok) <= 2) or tok.isdigit()
        for tok in tokens
    ):
        return True
    if not alias.isascii():
        rem = alias
        for w in _CJK_QUALIFIER_STOPWORDS:
            rem = rem.replace(w, " ")
        rem = "".join(rem.split())
        if len(rem) < 2:
            return True
    return False


def extract_victim_aliases(victim: str) -> list[str]:
    """Return canonical victim key plus any distinct parenthesized aliases (excluding geo/sector/role/relational qualifiers)."""
    raw = str(victim or "").strip()
    if not raw:
        return []
    aliases: list[str] = []
    primary = normalize_victim_key(raw)
    if primary:
        aliases.append(primary)
    for pair in re.findall(r"\(([^)]*)\)|（([^）]*)）", raw):
        inner = (pair[0] or pair[1] or "").strip()
        if not inner or _RELATIONAL_PAREN_RE.search(inner):
            continue
        for part in re.split(r"[/、,，;；|]", inner):
            seg = part.strip()
            if not seg or _RELATIONAL_PAREN_RE.search(seg):
                continue
            k = normalize_victim_key(seg)
            if k and not _is_qualifier_alias(k) and k not in aliases:
                aliases.append(k)
    return aliases


def _alias_in_text(alias: str, text_lower: str) -> bool:
    min_len = 4 if alias.isascii() else 3
    if len(alias) < min_len or not text_lower:
        return False
    return bool(
        re.search(
            rf"(?<![a-z0-9\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3-]){re.escape(alias)}(?![a-z0-9\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3-])",
            text_lower,
        )
    )


def _trim_timeline_detail(text: str, limit: int = 240) -> str:
    """Truncate timeline detail cleanly without chopping mid-token (e.g., CVE IDs) when possible."""
    if len(text) <= limit:
        return text
    # Allow slight extension (up to +32 chars) to finish an in-progress ASCII token or sentence
    end = limit
    while end < len(text) and end < limit + 32 and re.match(r"[A-Za-z0-9._-]", text[end]):
        end += 1
    chunk = text[:end]
    for sep in ("。", "；", "; ", ". "):
        pos = chunk.rfind(sep, int(limit * 0.65))
        if pos != -1:
            return chunk[: pos + len(sep)].strip()
    return chunk.strip()


def sync_disclosed_timeline_zh(
    conn: sqlite3.Connection,
    incident_id: str,
    old_summary: str | None,
    new_summary: str | None,
) -> int:
    """Sync DISCLOSED timeline detail/title when summary is translated or refined in Simplified Chinese.

    Only updates DISCLOSED rows whose detail is empty or mirrors old_summary (prefix/substring),
    preserving independent progress timeline rows and specific non-generic titles untouched.
    """
    new_s = " ".join(str(new_summary or "").split())
    if not new_s or _detect_text_lang(new_s) != "zh-hans":
        return 0
    old_s = " ".join(str(old_summary or "").split())
    old_prefix = old_s[:60].lower() if old_s else ""

    rows = conn.execute(
        "SELECT id, title, detail FROM timeline WHERE incident_id = ? AND event_type = 'DISCLOSED'",
        (incident_id,),
    ).fetchall()
    synced = 0
    trimmed_new = _trim_timeline_detail(new_s, limit=240)
    for r in rows:
        cur_detail = " ".join(str(r["detail"] or "").split())
        cur_title = str(r["title"] or "").strip()
        detail_non_zh = bool(cur_detail) and _detect_text_lang(cur_detail) != "zh-hans"
        title_non_zh = bool(cur_title) and _detect_text_lang(cur_title) != "zh-hans"

        should_sync_detail = False
        if not cur_detail:
            should_sync_detail = True
        elif old_s:
            d_low = cur_detail.lower()
            if (
                (old_prefix and (d_low.startswith(old_prefix) or old_s.lower().startswith(d_low[:60])))
                or cur_detail == old_s[:220]
                or cur_detail == old_s[:240]
                or cur_detail == _trim_timeline_detail(old_s, limit=240)
            ):
                should_sync_detail = True
        elif detail_non_zh:
            should_sync_detail = True

        if not should_sync_detail:
            continue

        next_detail = trimmed_new
        next_title = "公开披露安全事件" if title_non_zh else r["title"]
        if next_detail != r["detail"] or next_title != r["title"]:
            conn.execute(
                "UPDATE timeline SET title = ?, detail = ? WHERE id = ?",
                (next_title, next_detail, r["id"]),
            )
            synced += 1
    return synced


def extract_title_tokens(title: str) -> set[str]:
    tokens = set()
    for m in re.finditer(r"[a-z0-9][a-z0-9_-]{2,}", str(title or "").lower()):
        tok = m.group(0).strip("-_")
        if len(tok) >= 4 and tok not in _TITLE_STOPWORDS and not tok.isdigit():
            tokens.add(tok)
    return tokens


def _parse_iso_day(date_str: str):
    s = str(date_str or "").strip()[:10]
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except ValueError:
        return None


def _dates_within_days(d1: str, d2: str, max_days: int = 3) -> bool:
    dt1 = _parse_iso_day(d1)
    dt2 = _parse_iso_day(d2)
    if dt1 is None or dt2 is None:
        return False
    return abs((dt1 - dt2).days) <= max_days


def _record_urls(rec: dict) -> set[str]:
    urls = set()
    for u in [rec.get("official_url", "")] + list(rec.get("references") or []):
        s = str(u or "").strip()
        if _is_specific_article_url(s):
            urls.add(s)
    return urls


def _strip_relational_parens(text: str) -> str:
    """Remove parenthetical parent/subsidiary qualifiers from titles before cross-record alias matching."""
    def _repl(m: re.Match) -> str:
        inner = (m.group(1) or m.group(2) or "").strip()
        return " " if _RELATIONAL_PAREN_RE.search(inner) else m.group(0)
    return re.sub(r"\(([^)]*)\)|（([^）]*)）", _repl, text)


def records_match(a: dict, b: dict, day_window: int = 3) -> bool:
    """Return True if two records describe the same real-world security incident across sources."""
    if _record_urls(a) & _record_urls(b):
        return True

    da = a.get("disclosed_date") or a.get("incident_date") or ""
    db = b.get("disclosed_date") or b.get("incident_date") or ""
    if not _dates_within_days(da, db, max_days=day_window):
        return False

    victim_a_raw = str(a.get("victim") or "").strip()
    victim_b_raw = str(b.get("victim") or "").strip()
    aliases_a = extract_victim_aliases(victim_a_raw)
    aliases_b = extract_victim_aliases(victim_b_raw)
    if aliases_a and aliases_b:
        for va in aliases_a:
            for vb in aliases_b:
                if va == vb and len(va) >= (4 if va.isascii() else 2):
                    return True
                shorter, longer = (va, vb) if len(va) <= len(vb) else (vb, va)
                if len(shorter) >= 4 and _alias_in_text(shorter, longer):
                    return True
        return False

    if aliases_a and not aliases_b and not victim_b_raw:
        title_b = _strip_relational_parens(str(b.get("title", ""))).lower()
        if any(_alias_in_text(va, title_b) for va in aliases_a):
            return True
    if aliases_b and not aliases_a and not victim_a_raw:
        title_a = _strip_relational_parens(str(a.get("title", ""))).lower()
        if any(_alias_in_text(vb, title_a) for vb in aliases_b):
            return True

    if bool(aliases_a) != bool(aliases_b):
        return False

    cc_a = {str(c).strip().upper() for c in (a.get("country_codes") or []) if str(c).strip()}
    cc_b = {str(c).strip().upper() for c in (b.get("country_codes") or []) if str(c).strip()}
    if cc_a and cc_b and cc_a != cc_b:
        return False

    cves_a = {str(c).strip().upper() for c in (a.get("related_cves") or []) if str(c).strip()}
    cves_b = {str(c).strip().upper() for c in (b.get("related_cves") or []) if str(c).strip()}
    shared_cves = cves_a & cves_b
    ta = extract_title_tokens(a.get("title", ""))
    tb = extract_title_tokens(b.get("title", ""))
    common_tokens = ta & tb
    if shared_cves and not aliases_a and not aliases_b:
        return True

    if len(common_tokens) >= 3 and min(len(ta), len(tb)) > 0:
        if len(common_tokens) / min(len(ta), len(tb)) >= 0.45:
            return True
    return False


def merge_incident_pair(cur: dict, rec: dict) -> dict:
    """Merge secondary-source incident metadata into primary record by authority and completeness."""
    ai_rank = {"NONE": 0, "SUSPECTED": 1, "CONFIRMED": 2}
    cur_auth = best_source_authority(cur)
    rec_auth = best_source_authority(rec)

    if SEVERITY_RANK.get(rec.get("severity", ""), 0) > SEVERITY_RANK.get(cur.get("severity", ""), 0):
        cur["severity"] = rec["severity"]
    if LOSS_LEVEL_RANK.get(rec.get("loss_level", "NONE_OR_UNKNOWN"), 0) > LOSS_LEVEL_RANK.get(cur.get("loss_level", "NONE_OR_UNKNOWN"), 0):
        cur["loss_level"] = rec["loss_level"]
        cur["loss_estimate"] = _keep_zh_or_new(rec.get("loss_estimate", ""), cur.get("loss_estimate", ""))
    if ai_rank.get(str(rec.get("ai_used", "NONE")).upper(), 0) > ai_rank.get(str(cur.get("ai_used", "NONE")).upper(), 0):
        cur["ai_used"] = rec["ai_used"]
        cur["ai_usage_detail"] = _keep_zh_or_new(rec.get("ai_usage_detail", ""), cur.get("ai_usage_detail", ""))

    for flag in ("is_active_threat", "data_leaked", "ransom_demanded", "supply_chain_impact"):
        cur[flag] = bool(cur.get(flag) or rec.get(flag))

    if rec_auth > cur_auth and rec.get("official_url"):
        cur["official_url"] = rec["official_url"]
        if str(cur.get("status", "")).upper() == "DISPUTED" and str(rec.get("status", "")).upper() != "DISPUTED":
            cur["status"] = rec["status"]
    elif not cur.get("official_url") and rec.get("official_url"):
        cur["official_url"] = rec["official_url"]

    for field in ("title", "victim", "industry", "industry_category", "region", "threat_actor", "attack_method", "summary"):
        cur_val = cur.get(field) or ""
        rec_val = rec.get(field) or ""
        if not rec_val:
            continue
        if not cur_val or cur_val in ("UNKNOWN", "OTHER", "待归因"):
            cur[field] = rec_val
        elif field in ("title", "summary"):
            cur[field] = _keep_zh_or_new(rec_val, cur_val) if len(str(rec_val)) > len(str(cur_val)) else cur_val

    cur["related_cves"] = list(dict.fromkeys((cur.get("related_cves") or []) + (rec.get("related_cves") or [])))
    cur["references"] = list(dict.fromkeys((cur.get("references") or []) + (rec.get("references") or [])))
    cur["matched_subs"] = list(dict.fromkeys((cur.get("matched_subs") or []) + (rec.get("matched_subs") or [])))

    seen_ev = {(ev.get("event_date", ""), ev.get("event_type", ""), ev.get("title", "")) for ev in (cur.get("timeline") or [])}
    merged_tl = list(cur.get("timeline") or [])
    for ev in rec.get("timeline") or []:
        key = (ev.get("event_date", ""), ev.get("event_type", ""), ev.get("title", ""))
        if key not in seen_ev:
            seen_ev.add(key)
            merged_tl.append(ev)
    cur["timeline"] = merged_tl
    return cur


def _find_matching_existing(conn: sqlite3.Connection, item: dict, refs: list[str], related_cves: list[str]):
    """Locate an already-ingested record for the same real-world incident when IDs differ across sources."""
    url_set = {u for u in [item.get("official_url", "")] + refs if _is_specific_article_url(u)}
    rows = conn.execute("SELECT * FROM incidents ORDER BY disclosed_date DESC, last_updated_at DESC LIMIT 200").fetchall()
    if url_set:
        for r in rows:
            existing_urls = {
                u for u in [r["official_url"] or ""] + list(json.loads(r["references_json"] or "[]"))
                if _is_specific_article_url(u)
            }
            if url_set & existing_urls:
                return r

    cand = {
        "victim": item.get("victim", ""),
        "title": item.get("title", ""),
        "disclosed_date": item.get("disclosed_date", ""),
        "incident_date": item.get("incident_date", ""),
        "related_cves": related_cves,
        "country_codes": [str(c).strip().upper() for c in (item.get("country_codes") or []) if str(c).strip()],
        "official_url": item.get("official_url", ""),
        "references": refs,
    }
    for r in rows:
        ex_dict = {
            "victim": r["victim"] or "",
            "title": r["title"] or "",
            "disclosed_date": r["disclosed_date"] or "",
            "incident_date": r["incident_date"] or "",
            "related_cves": json.loads(r["related_cves"] or "[]"),
            "country_codes": json.loads(r["country_codes"] or "[]"),
            "official_url": r["official_url"] or "",
            "references": json.loads(r["references_json"] or "[]"),
        }
        if records_match(ex_dict, cand, day_window=7):
            return r
    return None


def upsert_incident(
    conn: sqlite3.Connection, item: dict, watchlist: dict
) -> tuple[str, list[str]]:
    """
    Insert or update a security incident record and automatically detect progress diffs.
    Returns (action, changes) where action is 'new' | 'updated' | 'unchanged' | 'skipped'.
    """
    incident_id = (item.get("incident_id") or item.get("id") or "").strip().upper()
    if not incident_id:
        return "skipped", []

    matched = item.get("matched_subs") or match_subscriptions(item, watchlist)
    settings = watchlist.get("settings", {})
    severity = normalize_severity(item.get("severity"), "HIGH")
    incident_type = normalize_incident_type(item.get("incident_type"))
    attack_method = normalize_attack_method(item.get("attack_method"))
    ai_used = normalize_ai_used(item.get("ai_used"))
    loss_level = normalize_loss_level(item.get("loss_level"))
    industry_category = normalize_industry_category(
        item.get("industry_category"),
        item.get("industry", ""),
        item.get("victim", ""),
        item.get("title", ""),
        item.get("summary", ""),
    )
    raw_codes = [str(c).strip().upper() for c in (item.get("country_codes") or []) if str(c).strip()]
    has_explicit_cc = bool(raw_codes)
    has_explicit_region = bool(str(item.get("region") or "").strip())
    has_explicit_rg = bool(str(item.get("region_group") or "").strip())
    inf_codes, inf_rgroup = infer_geo_tags(
        item.get("region", ""), item.get("victim", ""), item.get("title", ""), item.get("summary", "")
    )
    country_codes = normalize_single_country_codes(raw_codes) if has_explicit_cc else inf_codes
    region_group = str(item.get("region_group") or "").strip().upper() or inf_rgroup
    status = normalize_status(item.get("status"))

    is_active_threat = 1 if item.get("is_active_threat") else 0
    data_leaked = 1 if item.get("data_leaked") else 0
    ransom_demanded = 1 if item.get("ransom_demanded") else 0
    supply_chain_impact = 1 if (item.get("supply_chain_impact") or incident_type == "SUPPLY_CHAIN") else 0

    include = bool(
        settings.get("always_include_all_global", True)
        or matched
        or item.get("force_include")
    )
    if settings.get("always_include_critical", True) and severity == "CRITICAL":
        include = True
    if settings.get("always_include_supply_chain", True) and supply_chain_impact:
        include = True
    if settings.get("always_include_zero_day_campaign", True) and incident_type in ("ZERO_DAY_CAMPAIGN", "NDAY_EXPLOIT_CAMPAIGN"):
        include = True
    if settings.get("always_include_ransomware_major", True) and incident_type == "RANSOMWARE" and severity in ("CRITICAL", "HIGH"):
        include = True
    if settings.get("always_include_ai_incidents", True) and ai_used != "NONE":
        include = True

    if not include:
        return "skipped", []

    ts = now_iso()
    today = ts[:10]
    refs = list(dict.fromkeys(r for r in (item.get("references") or []) if r))
    related_cves = list(dict.fromkeys(str(c).strip().upper() for c in (item.get("related_cves") or []) if str(c).strip()))
    if attack_method == "UNKNOWN" and related_cves:
        attack_method = "VULN_EXPLOIT"

    cur = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
    existing = cur.fetchone()
    if existing is None:
        existing = _find_matching_existing(conn, item, refs, related_cves)
        if existing is not None:
            incident_id = existing["incident_id"]

    changes: list[str] = []

    if existing is None:
        conn.execute(
            """
            INSERT INTO incidents (
                incident_id, title, victim, industry, industry_category, region, country_codes, region_group, incident_type, threat_actor,
                severity, status, is_active_threat, data_leaked, ransom_demanded, supply_chain_impact,
                ai_used, ai_usage_detail, loss_level, loss_estimate,
                matched_subs, related_cves, attack_method, attack_vector, mitre_ttps, impact_scope,
                iocs, detection_and_hunting, summary, response_actions, mitigation,
                official_url, agent_prompt, references_json, incident_date, disclosed_date,
                first_seen_at, last_updated_at, has_recent_update
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                incident_id,
                item.get("title", incident_id),
                item.get("victim", ""),
                item.get("industry", ""),
                industry_category,
                item.get("region", ""),
                json.dumps(country_codes, ensure_ascii=False),
                region_group,
                incident_type,
                item.get("threat_actor", ""),
                severity,
                status,
                is_active_threat,
                data_leaked,
                ransom_demanded,
                supply_chain_impact,
                ai_used,
                item.get("ai_usage_detail", ""),
                loss_level,
                item.get("loss_estimate", ""),
                json.dumps(matched, ensure_ascii=False),
                json.dumps(related_cves, ensure_ascii=False),
                attack_method,
                item.get("attack_vector", ""),
                item.get("mitre_ttps", ""),
                normalize_numbered_list(item.get("impact_scope", "")),
                normalize_numbered_list(item.get("iocs", "")),
                normalize_numbered_list(item.get("detection_and_hunting", "")),
                item.get("summary", ""),
                normalize_numbered_list(item.get("response_actions", "")),
                normalize_numbered_list(item.get("mitigation", "")),
                item.get("official_url", ""),
                item.get("agent_prompt", ""),
                json.dumps(refs, ensure_ascii=False),
                item.get("incident_date", ""),
                item.get("disclosed_date", today),
                ts,
                ts,
            ),
        )
        provided_events = item.get("timeline", [])
        if provided_events:
            for ev in provided_events:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        ev.get("event_date", today),
                        ev.get("event_type", "UPDATE"),
                        ev.get("title", "收录事件"),
                        ev.get("detail", ""),
                        ev.get("source_url", refs[0] if refs else ""),
                        ts,
                    ),
                )
        else:
            conn.execute(
                """
                INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    item.get("disclosed_date") or today,
                    "DISCLOSED",
                    "首次收录安全事件",
                    (item.get("summary") or "")[:240],
                    refs[0] if refs else item.get("official_url", ""),
                    ts,
                ),
            )
        changes.append("首次收录")
        return "new", changes

    # Diff existing record
    old_refs = json.loads(existing["references_json"] or "[]")
    merged_refs = list(dict.fromkeys(old_refs + refs))
    old_subs = json.loads(existing["matched_subs"] or "[]")
    merged_subs = list(dict.fromkeys(old_subs + matched))
    old_cves = json.loads(existing["related_cves"] or "[]")
    merged_cves = list(dict.fromkeys(old_cves + related_cves))
    added_cves = [c for c in related_cves if c not in old_cves]

    new_actor = (item.get("threat_actor") or "").strip()
    old_actor = (existing["threat_actor"] or "").strip()
    new_is_unattr = not new_actor or new_actor.lower() in ("unknown", "未知") or new_actor.startswith("待归因")
    old_is_unattr = not old_actor or old_actor.lower() in ("unknown", "未知") or old_actor.startswith("待归因")
    if not new_is_unattr and old_is_unattr:
        changes.append(f"黑客组织归因确认: {new_actor}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "ATTRIBUTION", f"确认归因黑客组织：{new_actor}", "", refs[0] if refs else "", ts),
        )
    final_actor = old_actor if (new_is_unattr and not old_is_unattr) else (new_actor or old_actor)

    old_codes = json.loads(existing["country_codes"] or "[]")
    old_region = str(existing["region"] or "").strip()
    if has_explicit_cc:
        final_country_codes = country_codes
    elif has_explicit_region:
        final_country_codes = inf_codes
    elif old_codes and (old_region or old_codes != ["GLOBAL"]):
        final_country_codes = old_codes
    else:
        final_country_codes = country_codes

    old_rgroup = str(existing["region_group"] or "").strip().upper()
    if has_explicit_rg:
        final_region_group = region_group
    elif has_explicit_region:
        final_region_group = inf_rgroup
    elif old_rgroup and (old_region or old_rgroup != "GLOBAL"):
        final_region_group = old_rgroup
    else:
        final_region_group = region_group

    if (has_explicit_cc or has_explicit_region) and final_country_codes != old_codes:
        changes.append(f"受波及地区修正: {','.join(old_codes)} → {','.join(final_country_codes)}")
    elif (has_explicit_rg or has_explicit_region) and final_region_group != old_rgroup:
        changes.append(f"所属大区修正: {old_rgroup} → {final_region_group}")

    if added_cves:
        changes.append(f"新增利用漏洞: {', '.join(added_cves)}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "VULN_LINKED", f"确认利用漏洞：{', '.join(added_cves)}", "", refs[0] if refs else "", ts),
        )

    old_ai = normalize_ai_used(existing["ai_used"])
    ai_rank = {"NONE": 0, "SUSPECTED": 1, "CONFIRMED": 2}
    final_ai = ai_used if ai_rank[ai_used] > ai_rank[old_ai] else old_ai
    if ai_rank[ai_used] > ai_rank[old_ai]:
        ai_label = "确认使用 AI 技术" if ai_used == "CONFIRMED" else "疑似使用 AI 技术"
        changes.append(ai_label)
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "AI_CONFIRMED", ai_label, item.get("ai_usage_detail", ""), refs[0] if refs else "", ts),
        )

    old_loss = normalize_loss_level(existing["loss_level"])
    final_loss = loss_level if LOSS_LEVEL_RANK[loss_level] > LOSS_LEVEL_RANK[old_loss] else old_loss
    if LOSS_LEVEL_RANK[loss_level] > LOSS_LEVEL_RANK[old_loss]:
        changes.append(f"资损级别上调: {old_loss} → {loss_level}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "LOSS_UPDATED", f"资损级别更新为 {loss_level}", item.get("loss_estimate", ""), refs[0] if refs else "", ts),
        )

    if data_leaked and not existing["data_leaked"]:
        changes.append("确认存在数据泄露")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "DATA_LEAK", "确认发生数据窃取/泄露", "", refs[0] if refs else "", ts),
        )

    if ransom_demanded and not existing["ransom_demanded"]:
        changes.append("确认涉及勒索敲诈")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "RANSOM_CLAIM", "勒索组织认领或提出赎金要求", "", refs[0] if refs else "", ts),
        )

    if existing["incident_type"] == "ZERO_DAY_CAMPAIGN" and incident_type == "NDAY_EXPLOIT_CAMPAIGN":
        changes.append("官方已发布修复方案，归类转为已披露漏洞利用")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "PATCHED", "官方已发布修复版本，由 0-Day 转为已披露漏洞利用", "", refs[0] if refs else "", ts),
        )

    existing_auth = source_authority_score(existing["official_url"] or "", existing["status"])
    incoming_auth = best_source_authority({"official_url": item.get("official_url", ""), "references": refs, "status": status})
    final_status = status
    if existing["status"] in ("ONGOING", "CONTAINED", "RESOLVED") and status == "INVESTIGATING" and not item.get("force_status"):
        final_status = existing["status"]
    elif existing["status"] != "DISPUTED" and status == "DISPUTED" and existing_auth >= incoming_auth:
        final_status = existing["status"]

    if final_status != existing["status"]:
        changes.append(f"状态变更: {existing['status']} → {final_status}")

    final_official_url = (
        item.get("official_url", "")
        if (
            item.get("official_url")
            and (
                not existing["official_url"]
                or existing_auth <= 10
                or (incoming_auth >= 30 and incoming_auth > existing_auth)
            )
        )
        else existing["official_url"]
    )
    if merged_refs != old_refs and not changes:
        changes.append("补充多源参考报道")

    if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(existing["severity"], 0):
        changes.append(f"严重度升级: {existing['severity']} → {severity}")
        conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, today, "UPDATE", f"严重度上调 ({existing['severity']} → {severity})", "", refs[0] if refs else "", ts),
        )
    final_severity = (
        severity
        if SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(existing["severity"], 0)
        else existing["severity"]
    )

    if has_substantive_iocs(item.get("iocs")) and not has_substantive_iocs(existing["iocs"]):
        changes.append("新增公开 IOC 失陷指标")
        has_ioc_tl_incoming = any(ev.get("event_type") == "IOC_PUBLISHED" for ev in (item.get("timeline") or []))
        has_ioc_tl_existing = conn.execute(
            "SELECT 1 FROM timeline WHERE incident_id = ? AND event_type = 'IOC_PUBLISHED' LIMIT 1",
            (incident_id,),
        ).fetchone() is not None
        if not has_ioc_tl_incoming and not has_ioc_tl_existing:
            conn.execute(
                "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, today, "IOC_PUBLISHED", "披露关联 IOC 失陷指标", "", refs[0] if refs else "", ts),
            )

    existing_is_zh = (
        _detect_text_lang(existing["title"]) == "zh-hans"
        or _detect_text_lang(existing["summary"]) == "zh-hans"
    )
    old_ref_set = {str(u).strip() for u in old_refs if str(u).strip()}
    for ev in item.get("timeline", []):
        ev_type = ev.get("event_type", "UPDATE")
        ev_title = str(ev.get("title", "进展更新"))
        ev_detail = str(ev.get("detail", "") or "").strip()
        ev_url = str(ev.get("source_url", refs[0] if refs else "") or "").strip()
        if ev_type == "STATUS_CHANGE" and ev_title.startswith("事态状态更新为 "):
            continue
        if ev_type == "DISCLOSED" and ev_title.endswith("公开披露安全事件"):
            if existing_is_zh and ev_detail and _detect_text_lang(ev_detail) != "zh-hans":
                continue
            if ev_url and ev_url in old_ref_set:
                continue
        cur_ev = conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                incident_id,
                ev.get("event_date", today),
                ev_type,
                ev_title,
                ev_detail,
                ev_url,
                ts,
            ),
        )
        if cur_ev.rowcount > 0:
            changes.append(ev_title)

    if changes:
        conn.execute(
            """
            UPDATE incidents SET
                title = ?,
                victim = COALESCE(NULLIF(?, ''), victim),
                industry = COALESCE(NULLIF(?, ''), industry),
                industry_category = COALESCE(NULLIF(?, 'OTHER'), industry_category),
                region = COALESCE(NULLIF(?, ''), region),
                country_codes = ?,
                region_group = ?,
                incident_type = COALESCE(NULLIF(?, 'OTHER'), incident_type),
                threat_actor = COALESCE(NULLIF(?, ''), threat_actor),
                severity = ?,
                status = ?,
                is_active_threat = MAX(is_active_threat, ?),
                data_leaked = MAX(data_leaked, ?),
                ransom_demanded = MAX(ransom_demanded, ?),
                supply_chain_impact = MAX(supply_chain_impact, ?),
                ai_used = ?,
                ai_usage_detail = ?,
                loss_level = ?,
                loss_estimate = ?,
                matched_subs = ?,
                related_cves = ?,
                attack_method = COALESCE(NULLIF(?, 'UNKNOWN'), attack_method),
                attack_vector = ?,
                mitre_ttps = COALESCE(NULLIF(?, ''), mitre_ttps),
                impact_scope = ?,
                iocs = ?,
                detection_and_hunting = ?,
                summary = ?,
                response_actions = ?,
                mitigation = ?,
                official_url = COALESCE(NULLIF(?, ''), official_url),
                agent_prompt = ?,
                references_json = ?,
                incident_date = COALESCE(NULLIF(?, ''), incident_date),
                disclosed_date = COALESCE(NULLIF(?, ''), disclosed_date),
                last_updated_at = ?,
                has_recent_update = 1
            WHERE incident_id = ?
            """,
            (
                _keep_zh_or_new(item.get("title", ""), existing["title"]),
                item.get("victim", ""),
                item.get("industry", ""),
                industry_category,
                item.get("region", ""),
                json.dumps(final_country_codes, ensure_ascii=False),
                final_region_group,
                incident_type,
                final_actor,
                final_severity,
                final_status,
                is_active_threat,
                data_leaked,
                ransom_demanded,
                supply_chain_impact,
                final_ai,
                _keep_zh_or_new(item.get("ai_usage_detail", ""), existing["ai_usage_detail"]),
                final_loss,
                _keep_zh_or_new(item.get("loss_estimate", ""), existing["loss_estimate"]),
                json.dumps(merged_subs, ensure_ascii=False),
                json.dumps(merged_cves, ensure_ascii=False),
                attack_method,
                _keep_zh_or_new(item.get("attack_vector", ""), existing["attack_vector"]),
                item.get("mitre_ttps", ""),
                normalize_numbered_list(_keep_zh_or_new(item.get("impact_scope", ""), existing["impact_scope"])),
                normalize_numbered_list(_merge_iocs_text(item.get("iocs", ""), existing["iocs"])),
                normalize_numbered_list(_keep_zh_or_new(item.get("detection_and_hunting", ""), existing["detection_and_hunting"])),
                _keep_zh_or_new(item.get("summary", ""), existing["summary"]),
                normalize_numbered_list(_keep_zh_or_new(item.get("response_actions", ""), existing["response_actions"])),
                normalize_numbered_list(_keep_zh_or_new(item.get("mitigation", ""), existing["mitigation"])),
                final_official_url,
                _keep_zh_or_new(item.get("agent_prompt", ""), existing["agent_prompt"]),
                json.dumps(merged_refs, ensure_ascii=False),
                item.get("incident_date", ""),
                item.get("disclosed_date", ""),
                ts,
                incident_id,
            ),
        )
        new_summary_val = _keep_zh_or_new(item.get("summary", ""), existing["summary"])
        if new_summary_val != (existing["summary"] or "") and _detect_text_lang(new_summary_val) == "zh-hans":
            sync_disclosed_timeline_zh(conn, incident_id, existing["summary"], new_summary_val)
        return "updated", changes

    return "unchanged", []


_IOC_NOISE_HOSTS = {
    "asp.net",
    "vb.net",
    "node.js",
    "next.js",
    "vue.js",
    "react.js",
    "example.com",
    "example.org",
    "example.net",
    "example.invalid",
    "example-c2.invalid",
    "localhost.localdomain",
    "jsdelivr.net",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "cloudflare.com",
    "github.com",
    "raw.githubusercontent.com",
    "cloudfront.net",
    "googleapis.com",
    "gstatic.com",
    "amazonaws.com",
    "s3.amazonaws.com",
}

_IOC_FILE_EXTS = {
    "html", "htm", "js", "mjs", "css", "php", "asp", "aspx", "jsp",
    "exe", "dll", "ps1", "bat", "cmd", "sh", "py", "rb", "pl",
    "zip", "rar", "7z", "tar", "gz", "pdf", "doc", "docx", "xls", "xlsx",
    "txt", "json", "xml", "csv", "log", "png", "jpg", "jpeg", "svg", "gif", "woff", "woff2",
}

_IOC_VALID_TLDS = {
    "com", "net", "org", "io", "info", "biz", "xyz", "top", "cc", "tv", "me", "co",
    "ai", "dev", "app", "cloud", "site", "online", "shop", "club", "pro", "tech",
    "icu", "vip", "store", "live", "space", "fun", "work", "click", "link", "pw",
    "ru", "cn", "us", "uk", "de", "fr", "jp", "kr", "tw", "hk", "sg", "au", "ca",
    "nl", "eu", "su", "tk", "ml", "ga", "cf", "gq", "to", "ly", "gg", "ws", "in",
    "br", "it", "es", "pl", "cz", "ch", "se", "no", "fi", "dk", "be", "at", "il",
    "ir", "ua", "gov", "edu", "mil", "onion", "arpa",
}


def _refang_iocs(text: str) -> str:
    s = str(text or "")
    s = re.sub(r"hxxps://", "https://", s, flags=re.I)
    s = re.sub(r"hxxp://", "http://", s, flags=re.I)
    s = s.replace("[:]", ":").replace("[.]", ".").replace("(.)", ".")
    s = re.sub(r"\[dot\]|\(dot\)", ".", s, flags=re.I)
    return s


def _merge_iocs_text(new_val: str, old_val: str) -> str:
    """Preserve previously recorded technical IOCs when incremental updates add new notes."""
    chosen = _keep_zh_or_new(new_val, old_val)
    old_s = (old_val or "").strip()
    new_s = (new_val or "").strip()
    if not old_s or not new_s or chosen == old_s:
        return chosen
    old_ext = extract_iocs(old_s)
    if old_ext["total"] == 0:
        return chosen
    new_ext = extract_iocs(chosen)
    old_tokens = set(old_ext["ips"] + old_ext["domains"] + old_ext["urls"] + old_ext["hashes"])
    new_tokens = set(new_ext["ips"] + new_ext["domains"] + new_ext["urls"] + new_ext["hashes"])
    if old_tokens.issubset(new_tokens):
        return chosen
    old_lines = [ln.strip() for ln in old_s.splitlines() if ln.strip()]
    new_lines = [ln.strip() for ln in chosen.splitlines() if ln.strip()]
    merged = list(old_lines)
    for ln in new_lines:
        if ln not in merged:
            merged.append(ln)
    return "\n".join(merged)


def extract_iocs(iocs_text: str) -> dict:
    """Extract normalized, refanged technical IOCs (IP, domain, URL/path, hash) from prose."""
    raw = str(iocs_text or "").strip()
    if not raw:
        return {"ips": [], "domains": [], "urls": [], "hashes": [], "total": 0}

    has_defang = bool(re.search(r"\[\.\]|\(\.\)|hxxps?://|\[dot\]|\(dot\)", raw, re.I))
    refanged = _refang_iocs(raw)

    urls: list[str] = []
    seen_urls: set[str] = set()
    for m in re.finditer(r"(?:https?://[^\s，。；、\"'<>()（）\[\]]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?/[^\s，。；、\"'<>()（）\[\]]+)", refanged, re.I):
        u = m.group(0).rstrip(".,;:!?)]}，。；、")
        if u and u not in seen_urls:
            seen_urls.add(u)
            urls.append(u)

    hashes: list[str] = []
    seen_hashes: set[str] = set()
    for pattern in (r"\b[a-f0-9]{64}\b", r"\b[a-f0-9]{40}\b", r"\b[a-f0-9]{32}\b"):
        for m in re.finditer(pattern, refanged, re.I):
            h = m.group(0).lower()
            if re.search(r"[0-9]", h) and re.search(r"[a-f]", h):
                if not any(h in existing for existing in seen_hashes):
                    seen_hashes.add(h)
                    hashes.append(h)

    ips: list[str] = []
    seen_ips: set[str] = set()
    for m in re.finditer(r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![0-9.])", refanged):
        ip_str = m.group(1)
        cidr = m.group(2)
        octets = ip_str.split(".")
        if not all(0 <= int(o) <= 255 for o in octets):
            continue
        if ip_str in ("0.0.0.0", "255.255.255.255") or ip_str.startswith("127."):
            continue
        if cidr is not None:
            if not (0 <= int(cidr) <= 32):
                continue
            val = f"{ip_str}/{cidr}"
        else:
            val = ip_str
        prefix_ctx = refanged[max(0, m.start() - 8) : m.start()].lower()
        if not has_defang and re.search(r"(?:v|ver|version)\s*$", prefix_ctx):
            continue
        if val not in seen_ips:
            seen_ips.add(val)
            ips.append(val)

    domains: list[str] = []
    seen_domains: set[str] = set()
    for m in re.finditer(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", refanged, re.I):
        raw_tok = m.group(1)
        dom = raw_tok.lower()
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", dom):
            continue
        if dom in _IOC_NOISE_HOSTS or raw_tok.isupper():
            continue
        tld = dom.rsplit(".", 1)[-1]
        if tld in _IOC_FILE_EXTS:
            continue
        if tld not in _IOC_VALID_TLDS:
            if not (has_defang and f"{dom.rsplit('.', 1)[0]}[.]{tld}" in raw.lower()):
                continue
        if dom not in seen_domains:
            seen_domains.add(dom)
            domains.append(dom)

    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
        "total": len(ips) + len(domains) + len(urls) + len(hashes),
    }


_IOC_PLACEHOLDER_RE = re.compile(
    r"(暂未公布|暂未公开|未对外公布|尚未公布|尚未公开|未公布具体|无公开|待披露|未披露技术|暂无技术)"
)


def has_substantive_iocs(raw_iocs: str | None) -> bool:
    """Return True if raw_iocs contains extractable IOCs or at least one non-placeholder clue line."""
    text = str(raw_iocs or "").strip()
    if not text:
        return False
    if extract_iocs(text)["total"] > 0:
        return True
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return any(not _IOC_PLACEHOLDER_RE.search(ln) for ln in lines)


_SHORT_BRAND_STOPWORDS = frozenset({
    "united", "national", "first", "global", "american", "pacific", "atlantic", "south", "north",
    "credit", "health", "cloud", "cyber", "smart", "digital", "delta", "alpha", "prime", "royal",
    "capital", "central", "common", "metro", "state", "federal", "general", "inter", "super",
    "group", "china", "japan", "korea", "india", "europe", "asian", "british", "french", "german",
    "city", "county", "mount", "saint", "great", "world", "union", "trust", "mutual", "liberty",
    "standard", "western", "eastern", "northern", "southern", "international", "regional",
})

_CLUE_UPD_PRIORITY_RE = re.compile(
    r"\b(?:confirms?|confirmed|admits?|admitted|indictment|indicted|lawsuit|class[- ]action|"
    r"settlement|arrest|arrested|charges|million|billion|thousand|iocs?|poc|ransom|paid|remediates?|patched)\b"
    r"|(?:确认|证实|承认|起诉|诉讼|赔款|赔偿|停服|正式|公告|公布|更新|官方|逮捕|披露|"
    r"提訴|発表|確認|漏えい|万円|億円|再開|停止|공식|확정|발표|고소|구속|유출)",
    re.I,
)


def _extract_short_brands(victim_aliases: list[str]) -> set[str]:
    """Derive distinctive leading ASCII brand token from multi-word aliases (e.g. 'rogers communications' -> 'rogers')."""
    out: set[str] = set()
    for al in victim_aliases:
        if not al.isascii():
            continue
        toks = al.split()
        if 2 <= len(toks) <= 3:
            first = toks[0]
            if len(first) >= 5 and first.isalpha() and first not in _SHORT_BRAND_STOPWORDS:
                out.add(first)
    return out


def prepare_clue_index(rows) -> list[dict]:
    """Precompute match keys for recent DB rows to route follow-up RSS clues without O(N*M) regex rebuilds."""
    index: list[dict] = []
    for r in rows:
        refs = json.loads(r["references_json"] or "[]") if r["references_json"] else []
        official_url = r["official_url"] or ""
        urls = {u for u in [official_url] + list(refs) if _is_specific_article_url(u)}
        cves = {str(c).strip().upper() for c in json.loads(r["related_cves"] or "[]") if str(c).strip()}
        ccs = {str(c).strip().upper() for c in json.loads(r["country_codes"] or "[]") if str(c).strip()}
        aliases = extract_victim_aliases(r["victim"] or "")
        title = r["title"] or ""
        index.append({
            "incident_id": r["incident_id"],
            "status": r["status"] or "",
            "victim": r["victim"] or "",
            "title": title,
            "disclosed_date": r["disclosed_date"] or "",
            "incident_date": r["incident_date"] or "",
            "country_codes": ccs,
            "related_cves": cves,
            "urls": urls,
            "aliases": aliases,
            "short_brands": _extract_short_brands(aliases),
            "title_tokens": extract_title_tokens(title),
        })
    return index


def is_high_priority_update_clue(title: str, candidate_status: str = "") -> bool:
    """Flag clues that carry concrete progress or confirmation signals."""
    _ = candidate_status
    return bool(_CLUE_UPD_PRIORITY_RE.search(title or ""))


def find_clue_candidate(clue_index: list[dict], rec: dict, day_window: int = 14) -> dict | None:
    """Return {'candidate': entry, 'reason': str, 'priority': 'UPD'|'NORMAL'} for follow-up RSS items, else None."""
    iid = str(rec.get("incident_id") or "").strip().upper()
    official_url = str(rec.get("official_url") or "").strip()
    if "sec.gov/archives/edgar/" in official_url.lower():
        return None
    if str(rec.get("status") or "").upper() == "DISPUTED":
        return None
    rec_urls = {u for u in [official_url] + list(rec.get("references") or []) if _is_specific_article_url(u)}
    rec_date = rec.get("disclosed_date") or rec.get("incident_date") or ""
    rec_title = str(rec.get("title") or "")
    rec_title_low = _strip_relational_parens(rec_title).lower()
    rec_victim = str(rec.get("victim") or "").strip()
    rec_cves = {str(c).strip().upper() for c in (rec.get("related_cves") or []) if str(c).strip()}
    rec_ccs = {str(c).strip().upper() for c in (rec.get("country_codes") or []) if str(c).strip()}
    rec_tokens = extract_title_tokens(rec_title)

    # Exact ID or URL already in DB: leave to upsert_incident() idempotent path
    for ex in clue_index:
        if iid and ex["incident_id"] == iid:
            return None
        if rec_urls and (rec_urls & ex["urls"]):
            return None

    best: tuple[int, dict, str] | None = None
    for ex in clue_index:
        ex_date = ex["disclosed_date"] or ex["incident_date"] or ""
        if not _dates_within_days(ex_date, rec_date, max_days=day_window):
            continue
        cc_conflict = (
            rec_ccs and ex["country_codes"]
            and "GLOBAL" not in rec_ccs and "GLOBAL" not in ex["country_codes"]
            and rec_ccs != ex["country_codes"]
        )
        # 1. Exact alias / records_match within 14d (rank 3)
        ex_rec_like = {
            "victim": ex["victim"],
            "title": ex["title"],
            "disclosed_date": ex["disclosed_date"],
            "incident_date": ex["incident_date"],
            "related_cves": list(ex["related_cves"]),
            "country_codes": list(ex["country_codes"]),
            "official_url": "",
            "references": [],
        }
        if records_match(ex_rec_like, rec, day_window=day_window):
            best = (3, ex, "alias_14d")
            break
        # 2. Leading distinctive ASCII brand word when RSS victim is blank (rank 2)
        if not rec_victim and not cc_conflict and ex["short_brands"]:
            if any(_alias_in_text(sb, rec_title_low) for sb in ex["short_brands"]):
                if best is None or best[0] < 2:
                    best = (2, ex, "short_brand")
                continue
        # 3. Shared CVE within 14d (rank 2)
        if rec_cves and ex["related_cves"] and (rec_cves & ex["related_cves"]) and not cc_conflict:
            if best is None or best[0] < 2:
                best = (2, ex, "shared_cve")
            continue
        # 4. Strong title token overlap (rank 1)
        if not cc_conflict and rec_tokens and ex["title_tokens"]:
            common = rec_tokens & ex["title_tokens"]
            if len(common) >= 3 and len(common) / min(len(rec_tokens), len(ex["title_tokens"])) >= 0.45:
                if best is None or best[0] < 1:
                    best = (1, ex, "title_overlap")

    if best is None:
        return None
    _, ex, reason = best
    prio = "UPD" if is_high_priority_update_clue(rec_title, ex["status"]) else "NORMAL"
    return {"candidate": ex, "reason": reason, "priority": prio}


if __name__ == "__main__":
    conn = get_conn()
    conn.close()
    print(f"Database initialized at {DB_PATH}")
