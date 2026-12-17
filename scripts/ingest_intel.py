#!/usr/bin/env python3
"""Offline ingestion script: merges incident JSON into SQLite, writes daily report & Telegram outbox, rebuilds dashboard."""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from db import BASE_DIR, get_conn, load_watchlist, now_iso, upsert_incident
from build_dashboard import STANDALONE_HTML_PATH, build_dashboard
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard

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


def ingest_file(json_path: Path, source_label: str = "intel-ingest", publish: bool = False) -> dict:
    with open(json_path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    items = payload if isinstance(payload, list) else payload.get("incidents", [])
    watchlist = load_watchlist()
    conn = get_conn()

    conn.execute("UPDATE incidents SET has_recent_update = 0")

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
        (run_at, source_label, len(items), len(new_items), len(updated_items), f"skipped={skipped}"),
    )
    conn.commit()
    conn.close()

    today = datetime.now().strftime("%Y-%m-%d")
    write_outputs(today, new_items, updated_items)
    build_dashboard()
    if publish:
        deploy_standalone_dashboard(html_path=STANDALONE_HTML_PATH)
        target = f"https://{DEFAULT_DOMAIN}/" if DEFAULT_DOMAIN else "default workers.dev"
        print(f"Published standalone dashboard to {target}", file=sys.stderr)

    summary = {
        "run_at": run_at,
        "total": len(items),
        "new": len(new_items),
        "updated": len(updated_items),
        "skipped": skipped,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def write_outputs(today: str, new_items: list, updated_items: list) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    OUTBOX_DIR.mkdir(parents=True, exist_ok=True)

    md_lines = [f"# 全球安全事件情报日报 ({today})", ""]
    tg_lines = [f"🚨 *全球安全事件情报日报 ({today})*", f"新增事件: {len(new_items)} | 进展更新: {len(updated_items)}", ""]

    if new_items:
        md_lines.append("## 🆕 新增收录安全事件")
        tg_lines.append("*🆕 新增收录*")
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
            md_lines.append(f"- **{iid}** ({sev} | {flag_str}): {title}")
            tg_lines.append(f"• `{iid}` ({sev} | {flag_str}) {title}")
        md_lines.append("")
        tg_lines.append("")

    if updated_items:
        md_lines.append("## 🔄 已有事件最新进展")
        tg_lines.append("*🔄 已有事件新进展*")
        for item, changes in updated_items:
            iid = item.get("incident_id", "")
            change_text = "；".join(changes)
            md_lines.append(f"- **{iid}**: {change_text}")
            tg_lines.append(f"• `{iid}`: {change_text}")
        md_lines.append("")
        tg_lines.append("")

    if not new_items and not updated_items:
        md_lines.append("今日暂无新增安全事件或事态变更。")
        tg_lines.append("今日暂无新增安全事件或事态变更。")

    report_path = REPORTS_DIR / f"{today}.md"
    report_path.write_text("\n".join(md_lines), encoding="utf-8")

    tg_path = OUTBOX_DIR / "telegram_msg.txt"
    tg_path.write_text("\n".join(tg_lines), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Merge incident JSON into SQLite, write daily report & Telegram outbox, and rebuild dashboard."
    )
    parser.add_argument("json_path", type=Path, help="Path to structured incident JSON")
    parser.add_argument("source_label", nargs="?", default="manual-ingest", help="Source label recorded in daily_runs")
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after rebuild")
    args = parser.parse_args()
    ingest_file(args.json_path, args.source_label, publish=args.publish)
