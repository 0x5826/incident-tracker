#!/usr/bin/env python3
"""
Lossless webpage purifier & UTF-8 evidence cache for incident-tracker.
Pure Python 3 stdlib; caches text to data/evidence/<YYYY-MM-DD>/<id>.txt
and extracts LINE-NUMBERED CANDIDATE anchors only (never auto-written to DB).

Usage:
  python3 scripts/fetch_evidence.py fetch <URL> [--date YYYY-MM-DD] [--force]
  python3 scripts/fetch_evidence.py read <cache_path> --lines 1-80
  python3 scripts/fetch_evidence.py read <cache_path> --grep "CVE-2026" [--context 2]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "data" / "evidence"
DEFAULT_UA = "incident-tracker/1.3 (evidence-cache; security-research@seckv.com)"

_BLOCK_TAGS = frozenset({
    "p", "div", "section", "article", "header", "footer", "li", "tr", "td", "th",
    "h1", "h2", "h3", "h4", "h5", "h6", "br", "pre", "blockquote", "dt", "dd",
})
_BASE_SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template"})
_SKIP_TAGS = _BASE_SKIP_TAGS | frozenset({
    "nav", "footer", "aside", "button", "select", "datalist",
})
_VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img",
    "input", "link", "meta", "param", "source", "track", "wbr",
})
_SKIP_ROLES = frozenset({
    "navigation", "banner", "contentinfo", "search", "complementary", "menu", "menubar", "dialog",
})
_SKIP_CLASS_TOKENS = frozenset({
    "nav", "navbar", "nav-menu", "site-nav", "topbar", "menubar", "breadcrumb", "breadcrumbs",
    "sidebar", "side-bar", "sidebar-widget", "footer", "site-footer", "cookie-banner",
    "cookie-notice", "consent-banner", "consent-modal", "newsletter", "subscribe",
    "social-share", "share-bar", "related-posts", "related-news", "comment-list", "comments",
    "login-box", "search-box", "gnb", "lnb", "snb", "quick-menu",
})
_KEEP_CONTENT_TOKENS = (
    "article-body", "article-content", "article-wrapper", "post-content", "post-body",
    "entry-content", "main-content", "main-wrapper", "primary-content", "page-content",
    "content-wrapper", "content-body", "site-content", "story-body", "news-body", "view-content",
)
_BLOCKED_REDIRECT_HOSTS = frozenset({
    "vertexaisearch.cloud.google.com",
    "r.search.yahoo.com",
})
_GOOGLE_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*google\.[a-z]{2,3}(?:\.[a-z]{2})?$", re.I)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TTP_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_SEC_ITEM_RE = re.compile(r"\bItem\s+(?:1\.05|8\.01|2\.02|4\.02)\b|\bForm\s+8-K\b", re.I)
_MONEY_RE = re.compile(
    r"(?:\$|€|£|USD\s*)\s?\d+(?:[.,]\d+)?\s*(?:billion|million|thousand|bn|m|k|万|亿)?\b"
    r"|\b\d+(?:[.,]\d+)?\s*(?:million|billion|亿元|亿美元|万美元|万欧元|亿欧元|万英镑|億日圓|億円|억원|억\s*원)\b",
    re.I,
)
_COUNT_RE = re.compile(
    r"\b\d{1,3}(?:,\d{3})+\s*(?:customers?|users?|records?|patients?|employees?|individuals?|accounts?|people|files?|人|名|条|件|筆|건)\b"
    r"|\b\d+(?:\.\d+)?\s*(?:million|thousand|万|萬|만)\s*(?:customers?|users?|records?|patients?|employees?|individuals?|accounts?|people|人|名|条|件|筆|명|건)?\b",
    re.I,
)
_DATE_RE = re.compile(r"\b202\d[-/.]\d{1,2}[-/.]\d{1,2}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DEFANG_DOM_RE = re.compile(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\[\.\][a-z0-9-]{1,63})+\b", re.I)
_DEFANG_URL_RE = re.compile(r"\bhxxps?://[^\s<>'\")\]]+", re.I)


def is_blocked_redirect_url(url: str) -> str | None:
    """Return a reason string if URL is a known search-redirect proxy, else None."""
    parsed = urllib.parse.urlparse((url or "").strip())
    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = (parsed.path or "").lower()
    if host in _BLOCKED_REDIRECT_HOSTS:
        return f"Blocked search-redirect proxy host: {host}"
    if _GOOGLE_HOST_RE.match(host) and (path == "/url" or path.startswith("/url/")):
        return "Blocked Google redirector (/url)"
    if host == "news.google.com" and (path.startswith("/rss/articles/") or path.startswith("/read/")):
        return "Blocked Google News wrapper URL (use publisher direct URL)"
    if (host == "bing.com" or host.endswith(".bing.com")) and path.startswith("/ck/"):
        return "Blocked Bing redirector (/ck/)"
    return None


def _should_skip_element(tag: str, attrs, *, strip_chrome: bool = True) -> bool:
    if not strip_chrome:
        return tag in _BASE_SKIP_TAGS
    if tag in _SKIP_TAGS:
        return True
    if tag in ("html", "body", "main", "article"):
        return False
    attr_tokens: list[str] = []
    skip_hit = False
    for k, v in attrs:
        if not k:
            continue
        kl = k.lower()
        vl = (v or "").strip().lower()
        if kl == "aria-hidden" and vl == "true":
            skip_hit = True
        elif kl == "role" and vl in _SKIP_ROLES:
            skip_hit = True
        elif kl in ("id", "class") and vl:
            tokens = [tok for tok in vl.split() if tok]
            attr_tokens.extend(tokens)
            if any(tok in _SKIP_CLASS_TOKENS for tok in tokens):
                skip_hit = True
    if not skip_hit:
        return False
    if any(keep in tok for tok in attr_tokens for keep in _KEEP_CONTENT_TOKENS):
        return False
    return True


class _TextExtractor(HTMLParser):
    def __init__(self, *, strip_chrome: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self._strip_chrome = strip_chrome
        self._skip_root_tag: str | None = None
        self._skip_same_tag_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if self._skip_root_tag is not None:
            # Break out of non-base chrome skip on <main>, or on <article> only when skipping generic containers (not aside/footer/nav)
            if self._skip_root_tag not in _BASE_SKIP_TAGS and (
                t == "main"
                or (t == "article" and self._skip_root_tag not in ("aside", "footer", "nav"))
            ):
                self._skip_root_tag = None
                self._skip_same_tag_depth = 0
            else:
                if t == self._skip_root_tag and t not in _VOID_TAGS:
                    self._skip_same_tag_depth += 1
                return
        if _should_skip_element(t, attrs, strip_chrome=self._strip_chrome):
            if t not in _VOID_TAGS:
                self._skip_root_tag = t
                self._skip_same_tag_depth = 1
            return
        if t == "title":
            self._in_title = True
        if t in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_root_tag is not None:
            if t == self._skip_root_tag:
                self._skip_same_tag_depth -= 1
                if self._skip_same_tag_depth <= 0:
                    self._skip_root_tag = None
                    self._skip_same_tag_depth = 0
            return
        if t == "title":
            self._in_title = False
        if t in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_root_tag is not None:
            return
        if self._in_title:
            self.title_parts.append(data)
        self.parts.append(data)


def _extract_html_lines(raw_text: str, *, strip_chrome: bool) -> tuple[str, list[str]]:
    parser = _TextExtractor(strip_chrome=strip_chrome)
    parser.feed(raw_text)
    parser.close()
    title = " ".join(" ".join(parser.title_parts).split())
    lines: list[str] = []
    for ln in "".join(parser.parts).splitlines():
        cleaned = " ".join(ln.split())
        if cleaned:
            lines.append(cleaned)
    return title, lines


def _body_char_len(title: str, lines: list[str]) -> int:
    t_norm = title.strip()
    return sum(len(ln) for ln in lines if not t_norm or ln.strip() != t_norm)


def html_to_clean_lines(raw_text: str) -> tuple[str, list[str]]:
    title, lines = _extract_html_lines(raw_text, strip_chrome=True)
    stripped_body_len = _body_char_len(title, lines)
    if stripped_body_len < 600:
        fb_title, fb_lines = _extract_html_lines(raw_text, strip_chrome=False)
        fb_body_len = _body_char_len(fb_title or title, fb_lines)
        ratio_cap = 0.35 if stripped_body_len < 400 else 0.25
        if (
            (stripped_body_len < 120 and fb_body_len >= max(stripped_body_len + 80, 160))
            or (fb_body_len >= max(stripped_body_len + 160, 320) and stripped_body_len < fb_body_len * ratio_cap)
        ):
            return fb_title or title, fb_lines
    return title, lines


def _decode_bytes(raw: bytes, content_type: str) -> str:
    m = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", re.I)
    candidates = ([m.group(1)] if m else []) + ["utf-8", "cp932", "shift_jis", "euc-jp", "euc-kr", "big5", "gb18030", "latin-1"]
    for enc in candidates:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def extract_candidate_anchors(lines: list[str], limit_per_kind: int = 8) -> dict:
    """Return candidate anchors with 1-indexed line numbers; for verification only, never blind DB writes."""
    specs = (
        ("sec_items", _SEC_ITEM_RE),
        ("cves", _CVE_RE),
        ("ttps", _TTP_RE),
        ("money_candidates", _MONEY_RE),
        ("affected_counts", _COUNT_RE),
        ("dates", _DATE_RE),
        ("ipv4_candidates", _IPV4_RE),
        ("defanged_domains", _DEFANG_DOM_RE),
        ("defanged_urls", _DEFANG_URL_RE),
        ("sha256_hashes", _SHA256_RE),
        ("md5_hashes", _MD5_RE),
    )
    out: dict[str, list[dict]] = {}
    for key, pat in specs:
        seen: set[str] = set()
        hits: list[dict] = []
        for idx, line in enumerate(lines, 1):
            for m in pat.finditer(line):
                val = m.group(0).strip()
                norm = val.upper() if key in ("cves", "ttps") else val.lower()
                if norm in seen:
                    continue
                seen.add(norm)
                hits.append({"line": idx, "value": val})
                if len(hits) >= limit_per_kind:
                    break
            if len(hits) >= limit_per_kind:
                break
        if hits:
            out[key] = hits
    return out


def fetch_url_bytes(url: str, timeout: int = 20) -> tuple[bytes, str, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read(), resp.headers.get("Content-Type", ""), resp.geturl()


def _safe_cache_paths(url: str, date_str: str) -> tuple[Path, Path]:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_str or ""):
        raise ValueError(f"Invalid cache date (expected YYYY-MM-DD): {date_str}")
    day_dir = (EVIDENCE_DIR / date_str).resolve()
    if not day_dir.is_relative_to(EVIDENCE_DIR.resolve()):
        raise ValueError(f"Cache date escapes evidence directory: {date_str}")
    day_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha1(url.encode("utf-8")).hexdigest()[:12]
    host = re.sub(r"[^a-z0-9]+", "-", (urllib.parse.urlparse(url).netloc or "page").lower()).strip("-")[:28]
    stem = f"{host}_{digest}"
    return day_dir / f"{stem}.txt", day_dir / f"{stem}.meta.json"


def _build_preview(lines: list[str], preview_lines: int) -> list[str]:
    if preview_lines <= 0:
        return []
    out: list[str] = []
    for ln in lines[:preview_lines]:
        out.append(ln if len(ln) <= 200 else ln[:199] + "…")
    return out


def _compact_stdout_meta(meta: dict, lines: list[str] | None, preview_lines: int) -> dict:
    out = dict(meta)
    if out.get("final_url") == out.get("url"):
        out.pop("final_url", None)
    if preview_lines > 0 and lines is not None:
        out["preview"] = _build_preview(lines, preview_lines)
    return out


def fetch_one_url(
    url: str,
    *,
    date_str: str,
    timeout: int = 20,
    force: bool = False,
    preview_lines: int = 15,
) -> tuple[int, dict]:
    clean_url = url.strip()
    block_reason = is_blocked_redirect_url(clean_url)
    if block_reason:
        return 2, {"error": "blocked_redirect_url", "reason": block_reason, "url": clean_url}

    try:
        txt_path, meta_path = _safe_cache_paths(clean_url, date_str)
    except ValueError as exc:
        return 2, {"error": str(exc), "url": clean_url}

    if txt_path.is_file() and meta_path.is_file() and not force:
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            cached_lines = txt_path.read_text(encoding="utf-8").splitlines() if preview_lines > 0 else None
            meta["cached"] = True
            return 0, _compact_stdout_meta(meta, cached_lines, preview_lines)
        except (json.JSONDecodeError, OSError):
            pass

    try:
        raw, content_type, final_url = fetch_url_bytes(clean_url, timeout=timeout)
    except Exception as exc:
        return 1, {"error": str(exc), "url": clean_url}

    final_block = is_blocked_redirect_url(final_url)
    if final_block:
        return 2, {"error": "blocked_redirect_url", "reason": final_block, "url": clean_url, "final_url": final_url}

    decoded = _decode_bytes(raw, content_type)
    if "html" in (content_type or "").lower() or "<html" in decoded[:500].lower():
        title, lines = html_to_clean_lines(decoded)
    else:
        title = ""
        lines = [" ".join(ln.split()) for ln in decoded.splitlines() if ln.strip()]

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    anchors = extract_candidate_anchors(lines)
    rel_cache = str(txt_path.relative_to(BASE_DIR)) if txt_path.is_relative_to(BASE_DIR) else str(txt_path)
    meta = {
        "cached": False,
        "url": clean_url,
        "final_url": final_url,
        "title": title[:180],
        "cache_path": rel_cache,
        "line_count": len(lines),
        "bytes": txt_path.stat().st_size,
        "fetched_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "candidate_anchors_verify_only": anchors,
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0, _compact_stdout_meta(meta, lines, preview_lines)


def cmd_fetch(args: argparse.Namespace) -> int:
    date_str = args.date or datetime.now().strftime("%Y-%m-%d")
    urls = [u.strip() for u in (args.urls or []) if u and u.strip()]
    if not urls:
        print(json.dumps({"error": "No URLs provided"}, ensure_ascii=False), file=sys.stderr)
        return 2

    if len(urls) == 1:
        rc, payload = fetch_one_url(
            urls[0],
            date_str=date_str,
            timeout=args.timeout,
            force=args.force,
            preview_lines=args.preview_lines,
        )
        stream = sys.stdout if rc == 0 else sys.stderr
        print(json.dumps(payload, ensure_ascii=False), file=stream)
        return rc

    results: list[dict] = []
    ok_cnt = 0
    for u in urls:
        rc, payload = fetch_one_url(
            u,
            date_str=date_str,
            timeout=args.timeout,
            force=args.force,
            preview_lines=args.preview_lines,
        )
        if rc == 0:
            ok_cnt += 1
        results.append(payload)

    summary = {
        "count": len(urls),
        "ok": ok_cnt,
        "failed": len(urls) - ok_cnt,
        "results": results,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if ok_cnt > 0 else 1


def cmd_read(args: argparse.Namespace) -> int:
    path = Path(args.cache_path)
    if not path.is_absolute():
        path = BASE_DIR / path
    if not path.is_file():
        print(f"[ERROR] Cache file not found: {args.cache_path}", file=sys.stderr)
        return 1
    lines = path.read_text(encoding="utf-8").splitlines()
    total = len(lines)

    if args.grep:
        flags = 0 if args.case_sensitive else re.I
        try:
            pat = re.compile(args.grep, flags)
        except re.error as exc:
            print(f"[ERROR] Invalid regex: {exc}", file=sys.stderr)
            return 2
        ctx = max(0, args.context)
        hit_indices: set[int] = set()
        for i, ln in enumerate(lines):
            if pat.search(ln):
                for j in range(max(0, i - ctx), min(total, i + ctx + 1)):
                    hit_indices.add(j)
        ordered = sorted(hit_indices)[: max(1, args.max_lines)]
        print(f"# FILE={args.cache_path} TOTAL_LINES={total} GREP_SHOWN={len(ordered)}")
        for i in ordered:
            print(f"{i + 1}: {lines[i]}")
        return 0

    m = re.match(r"^\s*(\d+)\s*-\s*(\d+)\s*$", args.lines or "1-80")
    if not m:
        print(f"[ERROR] Invalid --lines range (expected e.g. 1-80): {args.lines}", file=sys.stderr)
        return 2
    start = max(1, int(m.group(1)))
    end = min(total, int(m.group(2)))
    if start > end:
        print(f"# FILE={args.cache_path} TOTAL_LINES={total} SHOWN=0")
        return 0
    print(f"# FILE={args.cache_path} TOTAL_LINES={total} RANGE={start}-{end}")
    for i in range(start - 1, end):
        print(f"{i + 1}: {lines[i]}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Lossless UTF-8 webpage cache & candidate anchor extractor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_f = sub.add_parser("fetch", help="Download, purify, cache UTF-8 text, and return candidate anchors")
    p_f.add_argument("urls", nargs="+", help="One or more URLs to fetch (batch up to 4-6 URLs)")
    p_f.add_argument("--date", help="Cache partition date YYYY-MM-DD (defaults to today)")
    p_f.add_argument("--timeout", type=int, default=20)
    p_f.add_argument("--force", action="store_true", help="Bypass existing cache")
    p_f.add_argument("--preview-lines", type=int, default=15, help="Include first N clean lines in output (0 to disable)")
    p_f.set_defaults(func=cmd_fetch)

    p_r = sub.add_parser("read", help="Read cached text by line range or regex grep")
    p_r.add_argument("cache_path")
    grp = p_r.add_mutually_exclusive_group(required=True)
    grp.add_argument("--lines", help="1-indexed inclusive range, e.g. 1-80")
    grp.add_argument("--grep", help="Regex pattern to search")
    p_r.add_argument("--context", type=int, default=1)
    p_r.add_argument("--max-lines", type=int, default=80)
    p_r.add_argument("--case-sensitive", action="store_true")
    p_r.set_defaults(func=cmd_read)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
