#!/usr/bin/env python3
"""Offline ingestion script: merges incident JSON into SQLite, writes daily report & Telegram outbox, rebuilds dashboard."""

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from db import BASE_DIR, get_conn, load_watchlist, now_iso, upsert_incident
from build_dashboard import STANDALONE_HTML_PATH, build_dashboard
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard
from publish_daily_data import publish_daily_data

REPORTS_DIR = BASE_DIR / "reports"
OUTBOX_DIR = BASE_DIR / "outbox"

TYPE_LABELS = {
    "RANSOMWARE": "勒索攻击",
    "DATA_BREACH": "数据泄露",
    "SUPPLY_CHAIN": "供应链攻击",
    "APT_ESPIONAGE": "APT/间谍",
    "ZERO_DAY_CAMPAIGN": "0-Day攻击活动",
    "NDAY_EXPLOIT_CAMPAIGN": "已披露漏洞利用",
    "CLOUD_IDENTITY": "云与身份劫持",
    "DDOS_OUTAGE": "DDoS/中断",
    "CRYPTO_HEIST": "金融/加密窃取",
    "OTHER": "其他事件",
}

LOSS_LABELS = {
    "CATASTROPHIC": "特大资损",
    "MAJOR": "重大资损",
    "MODERATE": "中等资损",
    "MINOR": "轻度资损",
}

INDUSTRY_LABELS = {
    "GOVERNMENT": "政府与公共部门",
    "FINANCE_CRYPTO": "金融与加密资产",
    "TECH_CLOUD": "科技/云与软件",
    "MANUFACTURING": "制造业与工业",
    "HEALTHCARE": "医疗健康",
    "ENERGY_UTILITIES": "能源与公用事业",
    "TELECOM_ISP": "电信与通信",
    "RETAIL_COMMERCE": "零售与电商",
    "TRANSPORT_AVIATION": "交通与航空物流",
    "EDUCATION": "教育与科研",
    "CRITICAL_INFRA": "关键基础设施",
    "CROSS_INDUSTRY": "跨行业",
}


def _load_items_from_file(path: Path) -> list[dict]:
    if path.suffix.lower() == ".jsonl":
        out: list[dict] = []
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if not isinstance(obj, dict):
                    raise ValueError(f"{path}:{lineno}: JSONL entry must be an object")
                out.append(obj)
        return out
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        items = payload.get("incidents", [])
        return [x for x in items if isinstance(x, dict)]
    raise ValueError(f"{path}: unsupported JSON payload type")


def _load_items_from_path(json_path: Path) -> tuple[list[dict], list[str]]:
    if json_path.is_dir():
        files = sorted(
            p for p in json_path.iterdir()
            if p.is_file()
            and p.suffix.lower() in (".json", ".jsonl")
            and not p.name.startswith("patches")
        )
        items: list[dict] = []
        loaded: list[str] = []
        for p in files:
            items.extend(_load_items_from_file(p))
            loaded.append(p.name)
        return items, loaded
    return _load_items_from_file(json_path), [json_path.name]


def _merge_daily_archive(today: str, items: list[dict]) -> Path | None:
    if not items:
        return None
    daily_path = BASE_DIR / "data" / f"daily_{today}.json"
    daily_path.parent.mkdir(parents=True, exist_ok=True)
    by_id: dict[str, dict] = {}
    order: list[str] = []
    if daily_path.is_file():
        existing_items = _load_items_from_file(daily_path)
        for ex in existing_items:
            iid = str(ex.get("incident_id") or "").strip().upper()
            if iid and iid not in by_id:
                order.append(iid)
            if iid:
                by_id[iid] = ex
    for item in items:
        iid = str(item.get("incident_id") or item.get("id") or "").strip().upper()
        if not iid:
            continue
        if iid not in by_id:
            order.append(iid)
        by_id[iid] = item
    merged = [by_id[k] for k in order]
    daily_path.write_text(json.dumps({"incidents": merged}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return daily_path


def ingest_file(
    json_path: Path,
    source_label: str = "intel-ingest",
    publish: bool = False,
    push_github: bool = False,
    no_build: bool = False,
    reset_recent: bool = False,
    merge_daily: bool = False,
) -> dict:
    items, loaded_files = _load_items_from_path(json_path)
    watchlist = load_watchlist()
    conn = get_conn()
    today = datetime.now().strftime("%Y-%m-%d")

    if reset_recent:
        conn.execute("UPDATE incidents SET has_recent_update = 0")
    else:
        conn.execute(
            "UPDATE incidents SET has_recent_update = 0 "
            "WHERE has_recent_update = 1 AND substr(COALESCE(last_updated_at, ''), 1, 10) < ?",
            (today,),
        )

    new_items = []
    updated_items = []
    skipped = 0

    for item in items:
        action, changes = upsert_incident(conn, item, watchlist)
        if action == "new":
            new_items.append((item, changes))
        elif action == "updated":
            updated_items.append((item, changes))
        elif action == "skipped":
            skipped += 1

    run_at = now_iso()
    conn.execute(
        "INSERT INTO daily_runs (run_at, source, total_processed, new_count, updated_count, notes) VALUES (?, ?, ?, ?, ?, ?)",
        (run_at, source_label, len(items), len(new_items), len(updated_items), f"skipped={skipped};files={len(loaded_files)}"),
    )
    conn.commit()
    conn.close()

    write_outputs(today, new_items, updated_items)
    archived_path = None
    if merge_daily or json_path.is_dir():
        archived_path = _merge_daily_archive(today, items)

    if not no_build:
        build_dashboard()
    if publish:
        deploy_standalone_dashboard(html_path=STANDALONE_HTML_PATH)
        target = f"https://{DEFAULT_DOMAIN}/" if DEFAULT_DOMAIN else "default workers.dev"
        print(f"Published standalone dashboard to {target}", file=sys.stderr)
    push_result = None
    if push_github:
        push_result = publish_daily_data()
        print(json.dumps(push_result, ensure_ascii=False), file=sys.stderr)

    summary = {
        "run_at": run_at,
        "files": loaded_files,
        "total": len(items),
        "new": len(new_items),
        "updated": len(updated_items),
        "skipped": skipped,
    }
    if archived_path is not None:
        summary["archived_daily"] = str(archived_path.relative_to(BASE_DIR))
    if no_build:
        summary["dashboard_built"] = False
    if push_result is not None:
        summary["github_push"] = push_result
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


_INC_ID_RE = re.compile(r"INC-[A-Z0-9-]+")


def _extract_section_bullets(text: str, new_hdr: str, upd_hdr: str, prefix: str) -> tuple[list[str], list[str]]:
    new_lines: list[str] = []
    upd_lines: list[str] = []
    mode = None
    for ln in text.splitlines():
        stripped = ln.strip()
        if stripped == new_hdr:
            mode = "new"
            continue
        if stripped == upd_hdr:
            mode = "upd"
            continue
        if mode == "new" and ln.startswith(prefix):
            new_lines.append(ln)
        elif mode == "upd" and ln.startswith(prefix):
            upd_lines.append(ln)
    return new_lines, upd_lines


def _merge_bullets(existing_new: list[str], existing_upd: list[str], incoming_new: list[str], incoming_upd: list[str]) -> tuple[list[str], list[str]]:
    merged_new = list(existing_new)
    seen_new = {(_INC_ID_RE.search(ln).group(0) if _INC_ID_RE.search(ln) else ln) for ln in merged_new}
    for ln in incoming_new:
        m = _INC_ID_RE.search(ln)
        key = m.group(0) if m else ln
        if key not in seen_new:
            seen_new.add(key)
            merged_new.append(ln)

    merged_upd = list(existing_upd)
    seen_upd = set(merged_upd)
    for ln in incoming_upd:
        if ln not in seen_upd:
            seen_upd.add(ln)
            merged_upd.append(ln)
    return merged_new, merged_upd


def write_outputs(today: str, new_items: list, updated_items: list) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

    md_new_hdr = "## 🆕 新增收录安全事件"
    md_upd_hdr = "## 🔄 已有事件最新进展"
    tg_new_hdr = "*🆕 新增收录*"
    tg_upd_hdr = "*🔄 已有事件新进展*"

    incoming_md_new: list[str] = []
    incoming_tg_new: list[str] = []
    for item, _ in new_items:
        iid = item.get("incident_id", "")
        title = item.get("title", "")
        sev = str(item.get("severity") or "HIGH").upper()
        itype = TYPE_LABELS.get(str(item.get("incident_type") or "").upper(), "安全事件")
        flags = [itype]
        ind_lbl = INDUSTRY_LABELS.get(str(item.get("industry_category") or "").upper()) or (item.get("industry") or "").strip()
        if ind_lbl:
            flags.append(f"行业:{ind_lbl}")
        actor = (item.get("threat_actor") or "").strip()
        if actor and actor not in ("未知", "待归因"):
            flags.append(f"组织:{actor}")
        if item.get("related_cves"):
            flags.append(f"漏洞:{','.join(item['related_cves'][:2])}")
        ai_val = str(item.get("ai_used") or "NONE").upper()
        if ai_val in ("CONFIRMED", "TRUE"):
            flags.append("使用AI")
        elif ai_val == "SUSPECTED":
            flags.append("疑似AI")
        loss_lbl = LOSS_LABELS.get(str(item.get("loss_level") or "").upper())
        if loss_lbl:
            flags.append(loss_lbl)
        if item.get("supply_chain_impact"):
            flags.append("供应链波及")
        flag_str = " / ".join(dict.fromkeys(flags))
        incoming_md_new.append(f"- **{iid}** ({sev} | {flag_str}): {title}")
        incoming_tg_new.append(f"• `{iid}` ({sev} | {flag_str}) {title}")

    incoming_md_upd: list[str] = []
    incoming_tg_upd: list[str] = []
    for item, changes in updated_items:
        iid = item.get("incident_id", "")
        change_text = "；".join(changes)
        incoming_md_upd.append(f"- **{iid}**: {change_text}")
        incoming_tg_upd.append(f"• `{iid}`: {change_text}")

    report_path = REPORTS_DIR / f"{today}.md"
    old_md_new: list[str] = []
    old_md_upd: list[str] = []
    if report_path.is_file():
        old_md_new, old_md_upd = _extract_section_bullets(
            report_path.read_text(encoding="utf-8"), md_new_hdr, md_upd_hdr, "- "
        )
    merged_md_new, merged_md_upd = _merge_bullets(old_md_new, old_md_upd, incoming_md_new, incoming_md_upd)

    md_lines = [f"# 全球安全事件情报日报 ({today})", ""]
    if merged_md_new:
        md_lines.extend([md_new_hdr, *merged_md_new, ""])
    if merged_md_upd:
        md_lines.extend([md_upd_hdr, *merged_md_upd, ""])
    if not merged_md_new and not merged_md_upd:
        md_lines.append("今日暂无新增安全事件或事态变更。")
    report_path.write_text("\n".join(md_lines).rstrip() + "\n", encoding="utf-8")

    tg_path = OUTBOX_DIR / "telegram_msg.txt"
    old_tg_new: list[str] = []
    old_tg_upd: list[str] = []
    if tg_path.is_file():
        prev_tg = tg_path.read_text(encoding="utf-8")
        if prev_tg.splitlines() and f"({today})" in prev_tg.splitlines()[0]:
            old_tg_new, old_tg_upd = _extract_section_bullets(prev_tg, tg_new_hdr, tg_upd_hdr, "• ")
    merged_tg_new, merged_tg_upd = _merge_bullets(old_tg_new, old_tg_upd, incoming_tg_new, incoming_tg_upd)

    tg_lines = [
        f"🚨 *全球安全事件情报日报 ({today})*",
        f"新增事件: {len(merged_tg_new)} | 进展更新: {len(merged_tg_upd)}",
        "",
    ]
    if merged_tg_new:
        tg_lines.extend([tg_new_hdr, *merged_tg_new, ""])
    if merged_tg_upd:
        tg_lines.extend([tg_upd_hdr, *merged_tg_upd, ""])
    if not merged_tg_new and not merged_tg_upd:
        tg_lines.append("今日暂无新增安全事件或事态变更。")
    tg_path.write_text("\n".join(tg_lines).rstrip() + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Merge incident JSON/JSONL or staging directory into SQLite, write daily report & Telegram outbox, and rebuild dashboard."
    )
    parser.add_argument("json_path", type=Path, help="Path to structured .json, .jsonl, or staging directory")
    parser.add_argument("source_label", nargs="?", default="manual-ingest", help="Source label recorded in daily_runs")
    parser.add_argument("--no-build", action="store_true", help="Skip rebuilding dashboard for intermediate micro-batches")
    parser.add_argument("--reset-recent", action="store_true", help="Explicitly clear has_recent_update for all existing records before ingest")
    parser.add_argument("--merge-daily", action="store_true", help="Merge ingested records by incident_id into data/daily_YYYY-MM-DD.json (auto-enabled for directories)")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after rebuild")
    parser.add_argument("--push-github", action="store_true", help="Validate QA gate and commit/push whitelisted data artifacts to GitHub")
    args = parser.parse_args()
    ingest_file(
        args.json_path,
        args.source_label,
        publish=args.publish,
        push_github=args.push_github,
        no_build=args.no_build,
        reset_recent=args.reset_recent,
        merge_daily=args.merge_daily,
    )
