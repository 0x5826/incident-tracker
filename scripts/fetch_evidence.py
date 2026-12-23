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
import html as html_lib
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
_SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template"})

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


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS:
            self._skip_depth += 1
            return
        if t == "title":
            self._in_title = True
        if t in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if t == "title":
            self._in_title = False
        if t in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
        self.parts.append(data)


def html_to_clean_lines(raw_text: str) -> tuple[str, list[str]]:
    parser = _TextExtractor()
    parser.feed(raw_text)
    parser.close()
    title = " ".join(" ".join(parser.title_parts).split())
    joined = html_lib.unescape("".join(parser.parts))
    lines: list[str] = []
    for ln in joined.splitlines():
        cleaned = " ".join(ln.split())
        if cleaned:
            lines.append(cleaned)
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


def cmd_fetch(args: argparse.Namespace) -> int:
    url = args.url.strip()
    date_str = args.date or datetime.now().strftime("%Y-%m-%d")
    try:
        txt_path, meta_path = _safe_cache_paths(url, date_str)
    except ValueError as exc:
        print(json.dumps({"error": str(exc), "url": url}, ensure_ascii=False), file=sys.stderr)
        return 2

    if txt_path.is_file() and meta_path.is_file() and not args.force:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["cached"] = True
        print(json.dumps(meta, ensure_ascii=False))
        return 0

    try:
        raw, content_type, final_url = fetch_url_bytes(url, timeout=args.timeout)
    except Exception as exc:
        print(json.dumps({"error": str(exc), "url": url}, ensure_ascii=False), file=sys.stderr)
        return 1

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
        "url": url,
        "final_url": final_url,
        "title": title[:180],
        "cache_path": rel_cache,
        "line_count": len(lines),
        "bytes": txt_path.stat().st_size,
        "fetched_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "candidate_anchors_verify_only": anchors,
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, ensure_ascii=False))
    return 0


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
    p_f.add_argument("url")
    p_f.add_argument("--date", help="Cache partition date YYYY-MM-DD (defaults to today)")
    p_f.add_argument("--timeout", type=int, default=20)
    p_f.add_argument("--force", action="store_true", help="Bypass existing cache")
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
