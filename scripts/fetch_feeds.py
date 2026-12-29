#!/usr/bin/env python3
"""
Standalone multi-source live feed fetcher for global security incidents (stock Python 3 only).

Reads enabled feed sources from `config/watchlist.json` (`feeds` array), supporting RSS 2.0 / Atom / JSON.
Extracts candidate global security incidents, infers incident_type, attack_method, AI usage signals,
financial loss level, and related CVEs, writes `data/raw/feeds_YYYY-MM-DD.json`, and invokes `ingest_intel.py`.
"""

from __future__ import annotations

import argparse
import email.utils
import hashlib
import json
import re
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from db import (
    BASE_DIR,
    LOSS_LEVEL_RANK,
    SEVERITY_RANK,
    find_clue_candidate,
    get_conn,
    infer_geo_tags,
    infer_industry_category,
    load_watchlist,
    match_subscriptions,
    merge_incident_pair,
    prepare_clue_index,
    records_match,
    upsert_incident,
)
from ingest_intel import ingest_file

PRIORITY_SECTOR_CATEGORIES = {
    "GOVERNMENT",
    "FINANCE_CRYPTO",
    "HEALTHCARE",
    "ENERGY_UTILITIES",
    "TELECOM_ISP",
    "TRANSPORT_AVIATION",
    "CRITICAL_INFRA",
}

RAW_DIR = BASE_DIR / "data" / "raw"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
HTML_TAG_RE = re.compile(r"<[^>]+>")
USD_RE = re.compile(r"\$\s*(\d+(?:\.\d+)?)\s*(billion|million|thousand|b|m|k)?\b", re.I)

INCIDENT_SIGNAL_KEYWORDS = (
    "ransomware", "breach", "data leak", "extortion", "cyberattack", "cyber attack",
    "cyber incident", "cybersecurity incident", "cybersecurity incidents", "unauthorized access", "unauthorized activity",
    "unauthorised access", "unauthorised transaction", "unauthorised transactions", "unauthorised trade", "unauthorised trades",
    "unauthorized trade", "unauthorized trades", "unauthorized transaction", "unauthorized transactions",
    "suspicious activity", "precautionary", "cloud infrastructure", "service disruption",
    "systems offline", "tech outage", "item 1.05", "form 8-k",
    "hacked", "compromised", "supply chain", "supply-chain", "backdoor", "webshell", "web shell", "wiper", "trojanized",
    "apt", "espionage", "zero-day", "0-day", "hijack", "outage", "ddos", "heist",
    "stolen", "exfiltrat", "intrusion", "campaign", "malware", "malspam", "deepfake",
    "compromesse", "compromissione", "violazione", "attacco", "campagna", "falsi solleciti",
    "資安事件", "駭客", "黑客入侵", "黑客攻擊", "黑客攻击", "勒索軟體", "資料外洩", "個資外洩", "數據外洩", "数据外泄", "信息泄露", "信息外泄",
    "網路攻擊", "網絡攻擊", "网络攻击", "網絡安全事故", "网络安全事故", "網路安全事故", "異常入侵", "未授權交易", "未授权交易", "未經授權", "未经授权",
    "不正アクセス", "情報漏洩", "情報漏えい", "漏えい", "流出の恐れ", "流出した", "ランサムウェア", "サイバー攻撃", "システム障害",
    "해킹", "랜섬웨어", "개인정보 유출", "침해사고", "침해 사고", "보안사고", "보안 사고", "정보유출", "정보 유출", "데이터 유출", "유출", "비인가 접근", "무단 접근", "계정 탈취", "악성코드", "하이퍼바이저", "서비스 장애",
    "cyberangriff", "sicherheitsvorfall", "datenleck", "erpressung",
    "cyberattaque", "rançongiciel", "fuite de données",
    "ciberataque", "brecha de datos", "vazamento de dados",
    "кібератака", "витік даних", "скомпрометованих", "кибератака", "утечка данных",
    "勒索", "数据泄露", "入侵", "供应链", "投毒", "攻击活动", "瘫痪", "窃取", "安全事件",
)

TYPE_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("SUPPLY_CHAIN", ("supply chain", "supply-chain", "npm", "pypi", "backdoor", "trojanized", "malicious package", "供应链", "供應鏈", "投毒", "サプライチェーン", "공급망")),
    ("RANSOMWARE", ("ransomware", "extortion", "lockbit", "cl0p", "clop", "blackcat", "akira", "play ransomware", "qilin", "勒索", "勒索軟體", "ランサムウェア", "랜섬웨어", "rançongiciel", "erpressung")),
    ("NDAY_EXPLOIT_CAMPAIGN", ("n-day", "cisa kev", "patch available", "patched flaw", "released a patch", "fixed in", "已发布补丁", "官方修复", "已披露漏洞")),
    ("ZERO_DAY_CAMPAIGN", ("zero-day", "0-day", "零日", "ゼロデイ", "제로데이")),
    ("NDAY_EXPLOIT_CAMPAIGN", ("exploited in the wild", "mass exploitation", "在野利用")),
    ("APT_ESPIONAGE", ("apt", "espionage", "nation-state", "state-sponsored", "lazarus", "volt typhoon", "salt typhoon", "间谍", "間諜", "uac-")),
    ("CLOUD_IDENTITY", ("oauth", "sso", "okta", "entra", "aws", "azure", "cloud", "credential", "token theft", "凭证", "憑證", "云账户", "caselle pec compromesse", "하이퍼바이저", "클라우드")),
    ("CRYPTO_HEIST", ("crypto", "blockchain", "exchange hack", "wallet drain", "defi", "加密资产", "交易所被盗")),
    ("DDOS_OUTAGE", ("ddos", "disruption", "service outage", "suspicious activity", "precautionary", "瘫痪", "癱瘓", "服务中断", "システム障害", "디도스", "서비스 장애")),
    ("DATA_BREACH", ("data breach", "data leak", "exposed records", "stolen data", "exfiltrat", "violazione", "数据泄露", "数据外泄", "信息泄露", "信息外泄", "拖库", "資料外洩", "個資外洩", "數據外洩", "情報漏洩", "情報漏えい", "漏えい", "流出の恐れ", "流出した", "個人情報を不正閲覧", "개인정보 유출", "정보유출", "정보 유출", "데이터 유출", "유출", "비인가 접근", "해킹", "침해사고", "datenleck", "fuite de données", "brecha de datos", "vazamento de dados", "витік даних", "утечка данных")),
    ("OTHER", ("malspam", "mintsloader")),
]

ATTACK_METHOD_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("SUPPLY_CHAIN", ("supply chain", "supply-chain", "malicious package", "trojanized", "dependency confusion", "供应链", "投毒", "공급망")),
    ("VULN_EXPLOIT", ("cve-", "zero-day", "0-day", "rce", "sql injection", "exploit", "漏洞利用", "远程代码执行", "제로데이", "취약점", "인젝션")),
    ("PHISHING_SOCIAL", ("phishing", "vishing", "smishing", "social engineering", "deepfake", "钓鱼", "社工", "深度伪造", "피싱", "스미싱", "보이스피싱")),
    ("CREDENTIAL_ABUSE", ("credential stuffing", "stolen credentials", "session hijack", "oauth token", "brute force", "凭证", "撞库", "会话劫持", "크리덴셜", "계정 탈취")),
    ("MISCONFIG", ("misconfigured", "unprotected database", "open s3", "publicly exposed", "错误配置", "未授权访问", "비인가 접근")),
    ("DDOS_FLOOD", ("ddos", "botnet flood", "distributed denial", "拒绝服务", "디도스")),
    ("INSIDER_ABUSE", ("insider", "rogue employee", "内部人员", "内鬼", "내부자")),
    ("MALWARE_LOADER", ("infostealer", "trojan", "loader", "backdoor", "rat ", "窃密木马", "后门", "악성코드", "백도어")),
]

AI_CONFIRMED_HINTS = (
    "deepfake", "voice cloning", "ai-generated", "ai-powered", "ai-driven",
    "artificial intelligence-driven", "agentic offensive", "llm-generated",
    "ai-assisted", "using ai", "used ai", "chatgpt", "claude", "ai agent",
    "深度伪造", "ai 换脸", "ai 生成", "ai 驱动", "大模型辅助", "使用 ai",
)

PURE_VULN_ADVISORY_HINTS = (
    "known exploited vulnerabilities catalog", "adds one known exploited", "adds two known exploited",
    "cisa adds", "patch tuesday", "security update", "security updates", "security advisory",
    "urges patching", "urges immediate patching", "should patch", "apply updates",
    "sollten dringend patchen", "behebt sicherheitslücken",
    "보안 업데이트 권고", "취약점 보안점검 권고", "exploit 정보공유",
    "修補紅線", "修复红线", "限期修补", "限期修复", "納入 kev", "列入 kev", "漏洞遭積極利用",
)

CONCRETE_ATTACK_EVIDENCE_HINTS = (
    "ransomware", "malware", "breach", "data leak", "extortion", "cyberattack", "cyber attack",
    "unauthorized access", "compromised", "hacked", "backdoor", "webshell", "web shell",
    "wiper", "worm", "trojan", "infostealer", "spyware", "botnet", "implant",
    "command and control", "command-and-control", "espionage", "hijack", "ddos", "heist",
    "exfiltrat", "stolen", "supply chain", "supply-chain", "malspam",
    "violazione", "compromesse", "cyberangriff", "datenleck", "erpressung",
    "cyberattaque", "rançongiciel", "fuite de données",
    "ciberataque", "brecha de datos", "vazamento de dados",
    "кібератака", "витік даних", "кибератака", "утечка данных",
    "恶意软件", "数据泄露", "勒索", "入侵", "后门", "蠕虫", "窃密木马", "被黑", "外泄",
    "惡意程式", "個資外洩", "資料外洩", "勒索軟體", "駭客",
    "不正アクセス", "情報漏洩", "ランサムウェア", "サイバー攻撃",
    "해킹", "랜섬웨어", "개인정보 유출", "침해사고", "악성코드",
)
CONCRETE_ATTACK_WORD_RE = re.compile(r"\b(?:apt(?:-?\d+)?|c2)\b", re.I)

HARD_NON_INCIDENT_TITLE_HINTS = (
    "mou 체결", "업무협약", "mou签署", "签署mou", "signs mou",
    "breach census", "year in review",
    "recap:", "threatsday", "weekly roundup", "week in security", "week in review",
    "資安週報", "资安周报", "安全周报", "本周安全",
    "register now", "live demo", "market size",
)

SOFT_NON_INCIDENT_TITLE_HINTS = (
    "annual report", "state of cybersecurity", "whitepaper", "white paper",
    "predictions for", "2026 predictions", "2027 predictions",
    "ends 2025 on", "ends 2026 on", "ends 2027 on", "survey finds",
    "top 10", "top 5", "partnership", "strategic alliance", "acquires", "acquisition", "merger",
    "names new ciso", "appointed as", "hires new", "webinar", "podcast",
    "annual conference", "security conference", "cyber conference", "join us at",
    "security summit", "cyber summit", "annual summit",
    "wins award", "award winner", "innovation award", "industry award", "receives award",
    "세미나", "컨퍼런스", "웨비나", "ウェビナー", "セミナー",
    "수상", "선정",
    "年度报告", "趋势预测", "白皮书", "市场报告", "战略合作", "业务合作", "签署合作",
)

SPECIFIC_INCIDENT_TITLE_GUARDS = (
    "confirms breach", "reports breach", "discloses breach", "reveals breach", "admits breach",
    "suffers breach", "data breach", "data-breach", "data leak", "security breach",
    "data theft", "credential theft", "credential dump", "identity theft", "account takeover",
    "crypto drain", "crypto heist", "supply-chain breach",
    "breached", "hit by ransomware", "ransomware", "cyberattack", "cyber attack", "cyber-attack",
    "supply chain attack", "supply-chain attack", "supply chain compromise",
    "cyber incident", "security incident", "attack surge", "ddos", "intrusion", "outage",
    "malware", "phishing", "hacked", "compromised", "stolen data", "extortion", "exposes", "exposed",
    "leaked", "unauthorized access", "settlement", "lawsuit", "zero-day", "zero day", "0-day",
    "exploit", "exploited", "exploitation", "vulnerability",
    "遭勒索", "勒索软件", "数据泄露", "网络攻击", "被黑", "漏洞利用",
    "資料外洩", "個資外洩", "不正アクセス", "情報漏洩", "ランサムウェア",
    "개인정보 유출", "정보유출", "침해사고", "랜섬웨어", "해킹", "사이버공격", "악성코드", "수상한", "과징금",
)
_SPECIFIC_INCIDENT_GUARD_RE = re.compile(
    r"\b(?:hack|hacks|hacked|hackers?|breached|cyber-?attack|data-?breach|unauthorized|stolen|steals?|stole|lawsuit|class[- ]action|flaw|heist|ransom|spyware|trojan|botnet|backdoor|wiper|infostealer)\b"
    r"|\bbreach\b(?!\s+(?:response|prevention|readiness|protection|defense|management|insurance|census|report|trends|statistics|cost))"
    r"|\b(?:data|credential|identity|crypto|funds?)\s+(?:theft|dump|drain|leak)\b"
    r"|\baccount\s+takeover\b"
    r"|\b(?:confirms?|reports?|discloses?|reveals?|admits?|suffers?|investigates?|probes?|hit by)"
    r"\s+(?:a\s+)?(?:major\s+|massive\s+|recent\s+)?(?:data\s+|security\s+|cyber\s+|network\s+|system\s+)?"
    r"(?:breach|hack|attack|leak|incident|intrusion)\b",
    re.I,
)


def strip_html(text: str) -> str:
    clean = HTML_TAG_RE.sub(" ", text or "")
    return re.sub(r"\s+", " ", clean).strip()


def _safe_http_url(url: str) -> str:
    s = str(url or "").strip()
    return s if re.match(r"^https?://", s, re.I) else ""


def fetch_bytes(url: str, headers: dict | None = None, timeout: int = 30) -> bytes:
    req_headers = {"User-Agent": "incident-tracker/1.1"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def parse_date_to_iso(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return datetime.now().strftime("%Y-%m-%d")
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", s)
    if m:
        return m.group(1)
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone().strftime("%Y-%m-%d")
    except Exception:
        return datetime.now().strftime("%Y-%m-%d")


def infer_incident_type(text: str, fallback: str = "OTHER") -> str:
    lower = text.lower()
    for itype, kws in TYPE_HINTS:
        if any(k in lower for k in kws):
            return itype
    return fallback


def infer_attack_method(text: str, cves: list[str], ai_used: str) -> str:
    lower = text.lower()
    if cves:
        return "VULN_EXPLOIT"
    for method, kws in ATTACK_METHOD_HINTS:
        if any(k in lower for k in kws):
            return method
    if ai_used != "NONE":
        return "AI_DRIVEN"
    return "UNKNOWN"


def infer_ai_usage(text: str) -> tuple[str, str]:
    lower = text.lower()
    hits = [k for k in AI_CONFIRMED_HINTS if k in lower]
    if hits:
        return "CONFIRMED", f"报道提及 AI 相关攻击手段（关键词：{', '.join(hits[:4])}），待进一步人工复核细节。"
    return "NONE", ""


def infer_loss_level(text: str) -> tuple[str, str]:
    max_usd = 0.0
    best_raw = ""
    for m in USD_RE.finditer(text):
        num = float(m.group(1))
        unit = (m.group(2) or "").lower()
        mult = 1.0
        if unit in ("billion", "b"):
            mult = 1e9
        elif unit in ("million", "m"):
            mult = 1e6
        elif unit in ("thousand", "k"):
            mult = 1e3
        val = num * mult
        if val > max_usd:
            max_usd = val
            best_raw = m.group(0).strip()
    if max_usd >= 10_000_000:
        return "CATASTROPHIC", f"报道涉及金额约 {best_raw}（特大资损）"
    if max_usd >= 1_000_000:
        return "MAJOR", f"报道涉及金额约 {best_raw}（重大资损）"
    if max_usd >= 100_000:
        return "MODERATE", f"报道涉及金额约 {best_raw}（中等资损）"
    if max_usd > 0:
        return "MINOR", f"报道涉及金额约 {best_raw}（轻度资损）"
    return "NONE_OR_UNKNOWN", ""


def make_incident_id(pub_date: str, title: str, link: str) -> str:
    day = pub_date.replace("-", "")[:8] or datetime.now().strftime("%Y%m%d")
    digest = hashlib.sha1(f"{title.strip().lower()}|{link.strip()}".encode("utf-8")).hexdigest()[:6].upper()
    return f"INC-{day}-{digest}"


def is_pure_vuln_advisory(title: str, summary: str, feed_id: str = "") -> bool:
    """Filter out pure KEV / patch advisories that lack concrete attack, malware, or victim-breach evidence."""
    t_lower = (title or "").lower()
    blob_lower = f"{title} {summary}".lower()
    is_advisory_notice = any(h in t_lower for h in PURE_VULN_ADVISORY_HINTS) or (
        feed_id in ("cisa-advisories", "krcert-kr")
        and any(k in blob_lower for k in ("kev", "known exploited", "보안 업데이트", "보안점검", "cisa adds"))
    )
    if not is_advisory_notice:
        return False
    return not (
        any(ev in blob_lower for ev in CONCRETE_ATTACK_EVIDENCE_HINTS)
        or CONCRETE_ATTACK_WORD_RE.search(blob_lower)
    )


def is_non_incident_news(title: str, summary: str = "") -> bool:
    """Filter out non-incident industry news (MOUs, annual censuses, roundups, webinars, awards)."""
    t_lower = (title or "").lower()
    if not t_lower:
        return False
    if any(h in t_lower for h in HARD_NON_INCIDENT_TITLE_HINTS):
        return True
    if any(h in t_lower for h in SOFT_NON_INCIDENT_TITLE_HINTS):
        if any(g in t_lower for g in SPECIFIC_INCIDENT_TITLE_GUARDS) or _SPECIFIC_INCIDENT_GUARD_RE.search(t_lower):
            return False
        return True
    return False


def classify_filter_reason(text: str, title: str = "", summary: str = "", feed_id: str = "") -> str | None:
    """Return filter reason if item matched incident keywords but should be excluded, else None."""
    if is_pure_vuln_advisory(title or text, summary, feed_id=feed_id):
        return "pure_vuln_advisory"
    if is_non_incident_news(title or text, summary):
        return "non_incident_news"
    return None


def is_incident_candidate(text: str, title: str = "", summary: str = "", feed_id: str = "") -> bool:
    lower = text.lower()
    if not any(k in lower for k in INCIDENT_SIGNAL_KEYWORDS):
        return False
    if classify_filter_reason(text, title=title, summary=summary, feed_id=feed_id):
        return False
    return True


def parse_rss_or_atom(
    xml_bytes: bytes,
    feed_cfg: dict,
    cutoff_date: str,
    filtered_log: list[dict] | None = None,
) -> list[dict]:
    items: list[dict] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        print(f"[WARN] XML parse failed for {feed_cfg.get('id')}: {exc}")
        return items

    entries = root.findall(".//item")
    feed_mode = "rss"
    if not entries:
        entries = root.findall(".//{http://www.w3.org/2005/Atom}entry")
        if entries:
            feed_mode = "atom"
    if not entries:
        entries = root.findall(".//{http://purl.org/rss/1.0/}item")
        if entries:
            feed_mode = "rdf"

    feed_name = feed_cfg.get("name") or feed_cfg.get("id") or "RSS"
    default_type = feed_cfg.get("default_incident_type") or "OTHER"
    default_sev = feed_cfg.get("default_severity") or "HIGH"
    max_items = int(feed_cfg.get("max_items") or 0)

    for node in entries:
        if feed_mode == "atom":
            title = (node.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
            summary = strip_html(
                node.findtext("{http://www.w3.org/2005/Atom}summary")
                or node.findtext("{http://www.w3.org/2005/Atom}content")
                or ""
            )
            pub_raw = (
                node.findtext("{http://www.w3.org/2005/Atom}published")
                or node.findtext("{http://www.w3.org/2005/Atom}updated")
                or ""
            )
            link_el = node.find("{http://www.w3.org/2005/Atom}link")
            link = _safe_http_url(link_el.attrib.get("href", "") if link_el is not None else "")
        elif feed_mode == "rdf":
            title = (node.findtext("{http://purl.org/rss/1.0/}title") or "").strip()
            summary = strip_html(node.findtext("{http://purl.org/rss/1.0/}description") or "")
            pub_raw = node.findtext("{http://purl.org/dc/elements/1.1/}date") or ""
            link = _safe_http_url(node.findtext("{http://purl.org/rss/1.0/}link") or "")
        else:
            title = (node.findtext("title") or "").strip()
            summary = strip_html(node.findtext("description") or "")
            pub_raw = node.findtext("pubDate") or node.findtext("{http://purl.org/dc/elements/1.1/}date") or ""
            link = _safe_http_url(node.findtext("link") or "")

        if not title:
            continue
        pub_date = parse_date_to_iso(pub_raw)
        if pub_date < cutoff_date:
            continue

        blob = f"{title} {summary}"
        if not any(k in blob.lower() for k in INCIDENT_SIGNAL_KEYWORDS):
            continue
        filter_reason = classify_filter_reason(
            blob, title=title, summary=summary, feed_id=str(feed_cfg.get("id") or "")
        )
        if filter_reason:
            if filtered_log is not None:
                filtered_log.append({
                    "feed_id": str(feed_cfg.get("id") or ""),
                    "disclosed_date": pub_date,
                    "title": title,
                    "link": link,
                    "reason": filter_reason,
                })
            continue

        itype = infer_incident_type(blob, fallback=default_type)
        cves = sorted(set(c.upper() for c in CVE_RE.findall(blob)))
        ai_used, ai_detail = infer_ai_usage(blob)
        attack_method = infer_attack_method(blob, cves, ai_used)
        loss_level, loss_est = infer_loss_level(blob)
        lower_blob = blob.lower()
        iid = make_incident_id(pub_date, title, link)

        items.append({
            "incident_id": iid,
            "title": title,
            "victim": "",
            "industry": "",
            "industry_category": infer_industry_category("", "", title, summary),
            "region": "",
            "incident_type": itype,
            "threat_actor": "",
            "severity": "CRITICAL" if loss_level == "CATASTROPHIC" else default_sev,
            "status": "INVESTIGATING",
            "is_active_threat": itype in ("SUPPLY_CHAIN", "ZERO_DAY_CAMPAIGN", "NDAY_EXPLOIT_CAMPAIGN"),
            "data_leaked": any(k in lower_blob for k in ("data breach", "data leak", "stolen data", "exfiltrat", "数据泄露", "数据外泄", "信息泄露", "信息外泄", "유출", "資料外洩", "個資外洩", "數據外洩", "情報漏洩", "情報漏えい", "漏えい", "流出の恐れ", "流出した")),
            "ransom_demanded": itype == "RANSOMWARE" or "ransom" in lower_blob or "勒索" in lower_blob or "랜섬웨어" in lower_blob,
            "supply_chain_impact": itype == "SUPPLY_CHAIN",
            "ai_used": ai_used,
            "ai_usage_detail": ai_detail,
            "loss_level": loss_level,
            "loss_estimate": loss_est,
            "attack_method": attack_method,
            "related_cves": cves,
            "summary": summary[:900],
            "official_url": link,
            "references": [link] if link else [],
            "disclosed_date": pub_date,
            "timeline": [
                {
                    "event_date": pub_date,
                    "event_type": "DISCLOSED",
                    "title": f"{feed_name} 公开披露安全事件",
                    "detail": summary[:220],
                    "source_url": link,
                }
            ],
        })
        if max_items > 0 and len(items) >= max_items:
            break
    return items


def parse_json_feed(raw_bytes: bytes, feed_cfg: dict, cutoff_date: str, watchlist: dict | None = None) -> list[dict]:
    items: list[dict] = []
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        print(f"[WARN] JSON parse failed for {feed_cfg.get('id')}: {exc}")
        return items

    rows = data if isinstance(data, list) else data.get("incidents") or data.get("items") or []
    feed_name = feed_cfg.get("name") or feed_cfg.get("id") or "JSON"
    default_type = feed_cfg.get("default_incident_type") or "RANSOMWARE"
    default_sev = feed_cfg.get("default_severity") or "HIGH"
    default_status = feed_cfg.get("default_status") or "ONGOING"
    priority_sectors_only = bool(feed_cfg.get("priority_sectors_only", False))
    max_items = int(feed_cfg.get("max_items") or 0)

    for row in rows:
        if not isinstance(row, dict):
            continue
        title = str(row.get("title") or row.get("post_title") or row.get("victim") or "").strip()
        if not title:
            continue
        pub_date = parse_date_to_iso(
            str(
                row.get("disclosed_date")
                or row.get("discovered")
                or row.get("published")
                or row.get("attackdate")
                or ""
            )
        )
        if pub_date < cutoff_date:
            continue
        link = _safe_http_url(row.get("official_url") or row.get("post_url") or row.get("url") or "")
        claim_url = _safe_http_url(row.get("claim_url") or "")
        summary = strip_html(str(row.get("summary") or row.get("description") or ""))
        actor = str(row.get("threat_actor") or row.get("group_name") or row.get("group") or "").strip()
        victim = str(row.get("victim") or row.get("post_title") or "").strip()
        if actor and victim and title == victim:
            title = f"{victim} 疑遭 {actor} 勒索组织宣称攻击"
        iid = str(row.get("incident_id") or "").strip().upper() or make_incident_id(pub_date, victim or title, link)
        blob = f"{title} {summary}"
        cves = row.get("related_cves") or sorted(set(c.upper() for c in CVE_RE.findall(blob)))
        ai_used, ai_detail = (row.get("ai_used"), row.get("ai_usage_detail", ""))
        if not ai_used:
            ai_used, ai_detail = infer_ai_usage(blob)
        loss_level, loss_est = (row.get("loss_level"), row.get("loss_estimate", ""))
        if not loss_level:
            loss_level, loss_est = infer_loss_level(blob)
        attack_method = row.get("attack_method") or infer_attack_method(blob, cves, str(ai_used))

        raw_ind = str(row.get("industry") or row.get("activity") or "").strip()
        ind_cat = str(row.get("industry_category") or "").strip().upper() or infer_industry_category(raw_ind, victim, title, summary)
        raw_region = str(row.get("region") or row.get("country") or "").strip()
        country_codes, region_group = infer_geo_tags(raw_region, victim, title, summary)
        status_val = str(row.get("status") or default_status).upper()
        itype_val = str(row.get("incident_type") or default_type).upper()
        refs = list(dict.fromkeys([u for u in (link, claim_url) if u]))

        final_summary = summary[:900]
        tl_title = f"{feed_name} 收录事件信号"
        tl_detail = summary[:220] or f"{actor or '勒索组织'} 宣称对 {victim} 发起攻击。"
        if status_val == "DISPUTED" and itype_val == "RANSOMWARE" and victim:
            title = f"{victim} 疑遭 {actor or '未知'} 勒索组织宣称攻击（单方宣称待核实）"
            clue_tail = f" 原始线索：{summary[:520]}" if summary else ""
            final_summary = (
                f"{feed_name} 于 {pub_date} 监测到 {actor or '未知'} 勒索组织在暗网单方宣称攻击 "
                f"{victim}（行业：{raw_ind or ind_cat}，地区：{raw_region or '待核实'}）。"
                f"目前尚无受害方官方确认或权威第三方佐证，状态标为 DISPUTED。{clue_tail}"
            )
            tl_title = f"{feed_name} 监测到 {actor or '未知'} 暗网单方宣称"
            tl_detail = f"受害方 {victim} 暂未见官方确认，维持 DISPUTED 状态待核实。"

        rec = {
            "incident_id": iid,
            "title": title,
            "victim": victim,
            "industry": raw_ind,
            "industry_category": ind_cat,
            "region": raw_region,
            "country_codes": country_codes,
            "region_group": region_group,
            "incident_type": itype_val,
            "threat_actor": actor,
            "severity": str(row.get("severity") or default_sev).upper(),
            "status": status_val,
            "is_active_threat": bool(row.get("is_active_threat", False)),
            "data_leaked": bool(row.get("data_leaked", False)),
            "ransom_demanded": bool(row.get("ransom_demanded", default_type == "RANSOMWARE")),
            "supply_chain_impact": bool(row.get("supply_chain_impact", False)),
            "ai_used": ai_used,
            "ai_usage_detail": ai_detail,
            "loss_level": loss_level,
            "loss_estimate": loss_est,
            "attack_method": attack_method,
            "related_cves": cves,
            "summary": final_summary,
            "official_url": link,
            "references": refs,
            "disclosed_date": pub_date,
            "timeline": [
                {
                    "event_date": pub_date,
                    "event_type": "DISCLOSED",
                    "title": tl_title,
                    "detail": tl_detail,
                    "source_url": link,
                }
            ],
        }
        if priority_sectors_only and ind_cat not in PRIORITY_SECTOR_CATEGORIES:
            if not (watchlist and match_subscriptions(rec, watchlist)):
                continue
        items.append(rec)
        if max_items > 0 and len(items) >= max_items:
            break
    return items


def parse_sec_edgar_feed(raw_bytes: bytes, feed_cfg: dict, cutoff_date: str) -> list[dict]:
    items: list[dict] = []
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        print(f"[WARN] SEC EDGAR JSON parse failed for {feed_cfg.get('id')}: {exc}")
        return items

    hits = data.get("hits", {}).get("hits", [])
    feed_name = feed_cfg.get("name") or "SEC EDGAR 8-K"
    default_type = feed_cfg.get("default_incident_type") or "DATA_BREACH"
    default_sev = feed_cfg.get("default_severity") or "HIGH"
    max_items = int(feed_cfg.get("max_items") or 15)
    seen_adsh: set[str] = set()

    for hit in hits:
        src = hit.get("_source") or {}
        file_date = parse_date_to_iso(str(src.get("file_date") or ""))
        if file_date < cutoff_date:
            continue
        raw_items = {str(x).strip() for x in (src.get("items") or [])}
        if not (raw_items & {"1.05", "8.01"}):
            continue

        raw_id = str(hit.get("_id") or "")
        if ":" not in raw_id:
            continue
        adsh, doc_name = raw_id.split(":", 1)
        if adsh in seen_adsh:
            continue
        doc_lower = doc_name.lower()
        if "1.05" not in raw_items and ("exhibit" in doc_lower or "riskfactor" in doc_lower or doc_lower.startswith("ex")):
            continue

        ciks = src.get("ciks") or []
        if not ciks:
            continue
        cik_num = str(int(str(ciks[0]).lstrip("0") or "0"))
        filing_url = _safe_http_url(
            f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{adsh.replace('-', '')}/{doc_name}"
        )
        if not filing_url:
            continue

        display_names = src.get("display_names") or []
        company = re.sub(r"\s*\([^)]*\)\s*", " ", str(display_names[0] if display_names else "SEC Filing Entity")).strip()
        company = re.sub(r"\s+", " ", company)
        form_name = str(src.get("form") or "8-K")
        item_label = ", ".join(sorted(raw_items))
        title = f"{company} 提交 SEC {form_name}（Item {item_label}）披露网络安全事件"
        iid = make_incident_id(file_date, company, filing_url)

        seen_adsh.add(adsh)
        items.append({
            "incident_id": iid,
            "title": title,
            "victim": company,
            "industry": "",
            "industry_category": infer_industry_category("", company, title, ""),
            "region": "北美（美国）",
            "country_codes": ["US"],
            "region_group": "NORTH_AMERICA",
            "incident_type": default_type,
            "threat_actor": "",
            "severity": "CRITICAL" if "1.05" in raw_items else default_sev,
            "status": "INVESTIGATING",
            "is_active_threat": False,
            "data_leaked": False,
            "ransom_demanded": False,
            "supply_chain_impact": False,
            "ai_used": "NONE",
            "ai_usage_detail": "",
            "loss_level": "NONE_OR_UNKNOWN",
            "loss_estimate": "",
            "attack_method": "UNKNOWN",
            "related_cves": [],
            "summary": f"{company} 于 {file_date} 向美国 SEC 提交 {form_name}（Item {item_label}），文件命中网络安全事件披露关键词，待进一步核验正文确认具体影响。",
            "official_url": filing_url,
            "references": [filing_url],
            "disclosed_date": file_date,
            "timeline": [
                {
                    "event_date": file_date,
                    "event_type": "DISCLOSED",
                    "title": f"{feed_name} 收录 SEC {form_name} 披露文件",
                    "detail": f"涉及披露条目 Item {item_label}，待 AI 核查正文细节。",
                    "source_url": filing_url,
                }
            ],
        })
        if max_items > 0 and len(items) >= max_items:
            break
    return items


_GNEWS_CJK_STOP_RE = re.compile(
    r"(?:サイバー攻撃|不正アクセス|情報漏えい|情報漏洩|セキュリティ|データ流出|個人情報|データ漏えい|"
    r"サイバー|ネットワーク|ランサムウェア|ネットワーク|黑客入侵|駭客入侵|網路攻擊|網絡攻擊|网络攻击|"
    r"黑客|駭客|入侵|洩露|泄露|資料外洩|個資外洩|個人資料|資安事件|安全事件|第三方|銀行|証券|銀行|"
    r"海客|海克|海科|사이버공격|개인정보|해킹|랜섬웨어|침해사고)"
)
_GNEWS_EN_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "after", "over", "into", "amid", "why",
    "are", "says", "said", "report", "reports", "warns", "confirms", "suspects", "suspends",
    "exposes", "exposed", "details", "information", "personal", "records", "accounts", "account",
    "card", "cards", "payment", "payments", "financial", "system", "systems", "server", "servers",
    "firm", "company", "group", "client", "clients", "people", "patients", "employees", "students",
    "staff", "alert", "warning", "major", "massive", "global", "critical", "possible", "potential",
    "confirmed", "alleged", "reported", "investigation", "outage", "offline", "down", "disrupted",
    "disruption", "incident", "vulnerability", "flaw", "zero", "day", "latest", "update", "updates",
    "hit", "hits", "new", "takes", "face", "rash", "explained", "online", "banking",
    "bank", "banks", "cyberattack", "cyberattacks", "cyber", "attack", "attacks", "data", "breach",
    "breaches", "security", "hack", "hacked", "hacker", "hackers", "ransomware", "leak", "leaked",
    "customer", "customers", "users", "service", "services", "news", "blog", "website", "form",
    "claims", "social", "numbers", "million", "thousand", "police", "arrest", "couple", "pllc",
})


def _gnews_cluster_sig(title: str) -> tuple[str, set[str]]:
    """Return ('cjk', char-bigrams) for CJK titles or ('en', entity-tokens) for Latin titles."""
    s = re.sub(r"\s*[-|｜–—]\s*[^-|｜–—]{1,24}$", "", str(title or "")).lower()
    cjk_chars = re.findall(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3]", s)
    if len(cjk_chars) >= 6:
        cleaned = _GNEWS_CJK_STOP_RE.sub("", s)
        cleaned = re.sub(r"[\s\W_]+", "", cleaned)
        grams = {cleaned[i : i + 2] for i in range(len(cleaned) - 1)} if len(cleaned) >= 4 else set()
        return "cjk", grams
    tokens = {
        tok for tok in re.findall(r"[a-z0-9]{3,}", s)
        if tok not in _GNEWS_EN_STOPWORDS and not tok.isdigit()
    }
    return "en", tokens


def _title_bigrams_for_cluster(title: str) -> set[str]:
    """Compatibility helper returning CJK bigrams or Latin entity tokens for a headline."""
    return _gnews_cluster_sig(title)[1]


def dedup_gnews_cluster(records: list[dict], filtered_log: list[dict] | None = None, threshold: float = 0.40) -> list[dict]:
    """Collapse near-duplicate syndicated Google News articles within the same fetch batch."""
    kept: list[dict] = []
    seen_sigs: list[tuple[dict, str, set[str]]] = []
    for rec in records:
        kind, sig = _gnews_cluster_sig(rec.get("title", ""))
        dup_of: dict | None = None
        min_size = 4 if kind == "cjk" else 3
        if len(sig) >= min_size:
            for prev, prev_kind, prev_sig in seen_sigs:
                if prev_kind != kind or not prev_sig:
                    continue
                inter = len(sig & prev_sig)
                min_inter = 4 if kind == "cjk" else 3
                if inter < min_inter:
                    continue
                sim = inter / min(len(sig), len(prev_sig))
                req = threshold if kind == "cjk" else 0.60
                if sim >= req:
                    dup_of = prev
                    break
        seen_sigs.append((dup_of or rec, kind, sig))
        if dup_of is not None:
            if filtered_log is not None:
                filtered_log.append({
                    "feed_id": "gnews-cluster",
                    "disclosed_date": rec.get("disclosed_date", ""),
                    "title": rec.get("title", ""),
                    "link": rec.get("official_url", ""),
                    "reason": "gnews_cluster_dup",
                    "matched_title": dup_of.get("title", ""),
                })
            continue
        kept.append(rec)
    return kept


def merge_records(records: list[dict]) -> list[dict]:
    merged: list[dict] = []
    by_id: dict[str, dict] = {}
    for rec in records:
        iid = rec["incident_id"]
        target = by_id.get(iid)
        if target is None:
            for existing in merged:
                if records_match(existing, rec, day_window=7):
                    target = existing
                    break
        if target is None:
            copy_rec = dict(rec)
            merged.append(copy_rec)
            by_id[iid] = copy_rec
            continue
        merge_incident_pair(target, rec)
        by_id[iid] = target
    return merged


def route_pending_clues(
    records: list[dict],
    clue_index: list[dict],
    day_window: int = 14,
) -> tuple[list[dict], list[dict]]:
    """Split follow-up RSS records matching recent DB incidents into a compact clue queue."""
    to_ingest: list[dict] = []
    clues: list[dict] = []
    for rec in records:
        hit = find_clue_candidate(clue_index, rec, day_window=day_window)
        if hit is None:
            to_ingest.append(rec)
            continue
        cand = hit["candidate"]
        clues.append({
            "disclosed_date": rec.get("disclosed_date", ""),
            "title": rec.get("title", ""),
            "official_url": rec.get("official_url", ""),
            "candidate_id": cand["incident_id"],
            "candidate_status": cand["status"],
            "candidate_title": cand["title"],
            "match_reason": hit["reason"],
            "priority": hit["priority"],
        })
    return to_ingest, clues


def _write_pending_clues(today_str: str, new_clues: list[dict]) -> int:
    """Merge new clues into data/raw/pending_clues_YYYY-MM-DD.json deduplicated by official_url."""
    if not new_clues:
        return 0
    clue_path = RAW_DIR / f"pending_clues_{today_str}.json"
    existing: list[dict] = []
    if clue_path.is_file():
        try:
            existing = json.loads(clue_path.read_text(encoding="utf-8")).get("clues") or []
        except Exception:
            existing = []
    by_url: dict[str, dict] = {}
    for c in existing + new_clues:
        key = str(c.get("official_url") or c.get("title") or "").strip()
        if not key:
            continue
        by_url[key] = c
    merged = list(by_url.values())
    clue_path.write_text(json.dumps({"clues": merged}, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(merged)


def main(days_back: int = 2, dry_run: bool = False) -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    watchlist = load_watchlist()
    feeds = watchlist.get("feeds") or []
    cutoff_date = (datetime.now() - timedelta(days=days_back)).strftime("%Y-%m-%d")

    all_records: list[dict] = []
    filtered_log: list[dict] = []
    enabled_feeds = [f for f in feeds if isinstance(f, dict) and f.get("enabled", True) and f.get("url")]
    if not enabled_feeds:
        print("[INFO] No enabled feeds configured in config/watchlist.json; writing empty raw batch.")

    for cfg in enabled_feeds:
        fid = cfg.get("id", "unknown")
        url = cfg["url"]
        ftype = str(cfg.get("type", "rss")).lower()
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else None
        try:
            if ftype == "sec_edgar":
                today_str = datetime.now().strftime("%Y-%m-%d")
                raw_queries = cfg.get("queries")
                if isinstance(raw_queries, list) and raw_queries:
                    queries = [str(q).strip() for q in raw_queries if str(q).strip()]
                else:
                    queries = [str(cfg.get("query") or "cybersecurity").strip()]
                parsed = []
                seen_sec_ids: set[str] = set()
                for q in queries:
                    params = urllib.parse.urlencode({
                        "q": q,
                        "forms": cfg.get("forms") or "8-K",
                        "dateRange": "custom",
                        "startdt": cutoff_date,
                        "enddt": today_str,
                    })
                    q_url = f"{url}?{params}"
                    try:
                        q_bytes = None
                        last_exc = None
                        for attempt in range(2):
                            try:
                                q_bytes = fetch_bytes(q_url, headers=headers)
                                break
                            except Exception as e:
                                last_exc = e
                                if attempt == 0:
                                    import time
                                    time.sleep(1.5)
                        if q_bytes is None:
                            raise last_exc or RuntimeError("Empty SEC EDGAR response")
                        for rec in parse_sec_edgar_feed(q_bytes, cfg, cutoff_date):
                            if rec["incident_id"] not in seen_sec_ids:
                                seen_sec_ids.add(rec["incident_id"])
                                parsed.append(rec)
                    except Exception as q_exc:
                        print(f"[WARN] Feed {fid} query '{q}' failed: {q_exc}")
                max_sec = int(cfg.get("max_items") or 0)
                if max_sec > 0:
                    parsed = parsed[:max_sec]
            elif ftype == "json":
                raw_bytes = fetch_bytes(url, headers=headers)
                parsed = parse_json_feed(raw_bytes, cfg, cutoff_date, watchlist=watchlist)
            else:
                raw_bytes = fetch_bytes(url, headers=headers)
                parsed = parse_rss_or_atom(raw_bytes, cfg, cutoff_date, filtered_log=filtered_log)
            if "news.google.com" in url.lower() or fid.startswith("gnews-"):
                parsed = dedup_gnews_cluster(parsed, filtered_log=filtered_log)
            print(f"[INFO] Feed {fid} ({ftype}) fetched {len(parsed)} candidate incidents")
            all_records.extend(parsed)
        except Exception as exc:
            print(f"[WARN] Feed {fid} fetch failed: {exc}")

    merged = merge_records(all_records)
    settings = watchlist.get("settings", {})
    if settings.get("always_include_all_global", True):
        filtered = merged
    else:
        filtered = [
            rec for rec in merged
            if (
                match_subscriptions(rec, watchlist)
                or (settings.get("always_include_critical", True) and rec.get("severity") == "CRITICAL")
                or (settings.get("always_include_supply_chain", True) and rec.get("supply_chain_impact"))
                or (settings.get("always_include_zero_day_campaign", True) and rec.get("incident_type") in ("ZERO_DAY_CAMPAIGN", "NDAY_EXPLOIT_CAMPAIGN"))
                or (settings.get("always_include_ransomware_major", True) and rec.get("incident_type") == "RANSOMWARE")
                or (settings.get("always_include_ai_incidents", True) and str(rec.get("ai_used", "NONE")).upper() != "NONE")
            )
        ]

    if dry_run:
        print(f"[DRY-RUN] Total merged candidate incidents: {len(filtered)}, pre-filtered: {len(filtered_log)} (not written to DB)")
        return

    today_str = datetime.now().strftime("%Y-%m-%d")
    if filtered_log:
        flt_path = RAW_DIR / f"filtered_{today_str}.json"
        flt_path.write_text(json.dumps({"filtered": filtered_log}, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[INFO] Logged {len(filtered_log)} pre-filtered items to {flt_path.name}")

    out_path = RAW_DIR / f"feeds_{today_str}.json"
    out_path.write_text(json.dumps({"incidents": filtered}, ensure_ascii=False, indent=2), encoding="utf-8")

    conn = get_conn()
    try:
        recent_rows = conn.execute(
            "SELECT incident_id, status, victim, title, disclosed_date, incident_date, "
            "country_codes, related_cves, official_url, references_json "
            "FROM incidents ORDER BY disclosed_date DESC, last_updated_at DESC LIMIT 250"
        ).fetchall()
        clue_index = prepare_clue_index(recent_rows)
        to_ingest, new_clues = route_pending_clues(filtered, clue_index, day_window=14)
        total_clues = _write_pending_clues(today_str, new_clues)
        if new_clues:
            print(f"[INFO] Routed {len(new_clues)} follow-up clues to pending_clues_{today_str}.json (total={total_clues})")

        counts = {"new": 0, "updated": 0, "skipped": 0}
        for rec in to_ingest:
            action, _ = upsert_incident(conn, rec, watchlist)
            if action == "new":
                counts["new"] += 1
            elif action == "updated":
                counts["updated"] += 1
            else:
                counts["skipped"] += 1
        conn.commit()
    finally:
        conn.close()

    print(json.dumps({
        "run_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "files": [out_path.name],
        "total": len(filtered),
        "routed_clues": len(new_clues),
        "new": counts["new"],
        "updated": counts["updated"],
        "skipped": counts["skipped"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch multi-source security incident feeds.")
    parser.add_argument("--days-back", type=int, default=2, help="Lookback window in days (default: 2)")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and parse feeds without writing raw JSON or DB")
    args = parser.parse_args()
    main(days_back=args.days_back, dry_run=args.dry_run)
