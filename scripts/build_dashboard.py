#!/usr/bin/env python3
"""Exports SQLite incident data + watchlist to dashboard/data.js, incidents.json, archive shards & standalone HTML."""

import argparse
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from db import BASE_DIR, extract_iocs, get_conn, infer_geo_tags, load_watchlist, normalize_industry_category, now_iso
from deploy_cloudflare import DEFAULT_DOMAIN, deploy_standalone_dashboard

DASHBOARD_DIR = BASE_DIR / "dashboard"
DATA_JS_PATH = DASHBOARD_DIR / "data.js"
INCIDENTS_JSON_PATH = DASHBOARD_DIR / "incidents.json"
IOCS_JSON_PATH = DASHBOARD_DIR / "iocs.json"
INDEX_HTML_PATH = DASHBOARD_DIR / "index.html"
STANDALONE_HTML_PATH = DASHBOARD_DIR / "index_standalone.html"
OVERVIEW_HTML_PATH = DASHBOARD_DIR / "overview.html"
OVERVIEW_STANDALONE_PATH = DASHBOARD_DIR / "overview_standalone.html"
WORLD_MAP_JS_PATH = DASHBOARD_DIR / "world_map.js"
ARCHIVE_DIR = DASHBOARD_DIR / "archive"
DATA_SCRIPT_TAG = '<script src="./data.js"></script>'
WORLD_SCRIPT_TAG = '<script src="./world_map.js"></script>'
ACTIVE_WINDOW_DAYS = 30
TIMELINE_WINDOW_DAYS = 7
TIMELINE_MAX_EVENTS = 1000


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9@._-]+", "-", (text or "").strip().lower()).strip("-") or "unattributed"


def resolve_actor_identity(row: dict, aliases: dict | None = None) -> dict[str, str]:
    """Derive deterministic actor_key and display label for threat-actor aggregation."""
    raw_actor = (row.get("threat_actor") or "").strip()
    alias_map = aliases or {}
    lower = raw_actor.lower()
    if not raw_actor or lower in ("unknown", "n/a", "none", "未知", "待归因", "未归因"):
        return {
            "actor_key": "unattributed",
            "actor_label": "待归因 / 未知组织",
        }
    override = alias_map.get(lower) or alias_map.get(raw_actor)
    if isinstance(override, dict):
        label = override.get("label") or raw_actor
        key = override.get("key") or _slugify(label)
        return {"actor_key": key, "actor_label": label}
    if isinstance(override, str) and override.strip():
        return {"actor_key": _slugify(override), "actor_label": override.strip()}
    return {
        "actor_key": _slugify(raw_actor),
        "actor_label": raw_actor,
    }


def is_active_incident(inc: dict, cutoff_date: str) -> bool:
    """Keep recent (<=30d) incidents/updates and any ongoing/investigating active threats in hot dataset."""
    status = str(inc.get("status") or "").upper()
    if status in ("ONGOING", "INVESTIGATING") and (
        inc.get("is_active_threat") or str(inc.get("severity") or "").upper() == "CRITICAL"
    ):
        return True
    disc_date = str(inc.get("disclosed_date") or inc.get("incident_date") or "")[:10]
    if disc_date >= cutoff_date:
        return True
    latest_tl = max(
        (str(ev.get("event_date") or "")[:10] for ev in inc.get("timeline", [])),
        default="",
    )
    return latest_tl >= cutoff_date


def write_monthly_archives(archived_incidents: list[dict], cutoff_date: str, generated_at: str) -> dict:
    """Write 30d+ archived records into monthly JSON shards under dashboard/archive/."""
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    for old_file in ARCHIVE_DIR.glob("*.json"):
        old_file.unlink()

    buckets: dict[str, list[dict]] = defaultdict(list)
    for inc in archived_incidents:
        dt = str(inc.get("disclosed_date") or inc.get("incident_date") or "")
        month = dt[:7] if re.match(r"^\d{4}-\d{2}$", dt[:7]) else "unknown"
        buckets[month].append(inc)

    months_meta = []
    for month in sorted(buckets.keys(), reverse=True):
        items = buckets[month]
        filename = f"{month}.json"
        shard_payload = {
            "month": month,
            "generated_at": generated_at,
            "count": len(items),
            "incidents": items,
        }
        (ARCHIVE_DIR / filename).write_text(
            json.dumps(shard_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        months_meta.append({
            "month": month,
            "file": filename,
            "count": len(items),
            "critical_count": sum(1 for x in items if str(x.get("severity") or "").upper() == "CRITICAL"),
            "ai_count": sum(1 for x in items if str(x.get("ai_used") or "NONE").upper() != "NONE"),
            "major_loss_count": sum(1 for x in items if str(x.get("loss_level") or "").upper() in ("CATASTROPHIC", "MAJOR")),
        })

    archive_meta = {
        "generated_at": generated_at,
        "cutoff_date": cutoff_date,
        "window_days": ACTIVE_WINDOW_DAYS,
        "total_archived": len(archived_incidents),
        "months": months_meta,
    }
    (ARCHIVE_DIR / "index.json").write_text(
        json.dumps(archive_meta, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return archive_meta


def _write_standalone_html(
    src_path: Path,
    dst_path: Path,
    inline_data_js: str,
    inline_world_js: str | None,
) -> bool:
    """Inline data.js (and world_map.js when present) into a standalone single-file HTML."""
    if not src_path.exists():
        return False
    standalone_html = src_path.read_text(encoding="utf-8")
    if WORLD_SCRIPT_TAG in standalone_html and inline_world_js is not None:
        standalone_html = standalone_html.replace(
            WORLD_SCRIPT_TAG,
            f"<script>\n{inline_world_js}</script>",
            1,
        )
    if DATA_SCRIPT_TAG in standalone_html:
        standalone_html = standalone_html.replace(
            DATA_SCRIPT_TAG,
            f"<script>\n{inline_data_js}</script>",
            1,
        )
    dst_path.write_text(standalone_html, encoding="utf-8")
    return True


def build_dashboard() -> Path:
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_conn()
    watchlist = load_watchlist()
    aliases = watchlist.get("actor_aliases", {})
    generated_at = now_iso()
    cutoff_date = (datetime.now() - timedelta(days=ACTIVE_WINDOW_DAYS)).strftime("%Y-%m-%d")
    timeline_cutoff_date = (datetime.now() - timedelta(days=TIMELINE_WINDOW_DAYS)).strftime("%Y-%m-%d")

    active_incidents = []
    archived_incidents = []
    query = """
        SELECT * FROM incidents
        ORDER BY
            is_active_threat DESC,
            has_recent_update DESC,
            CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC,
            CASE loss_level WHEN 'CATASTROPHIC' THEN 4 WHEN 'MAJOR' THEN 3 WHEN 'MODERATE' THEN 2 WHEN 'MINOR' THEN 1 ELSE 0 END DESC,
            disclosed_date DESC,
            last_updated_at DESC
    """
    for row in conn.execute(query):
        inc = dict(row)
        inc["matched_subs"] = json.loads(inc.pop("matched_subs") or "[]")
        raw_cc = json.loads(inc.get("country_codes") or "[]") if isinstance(inc.get("country_codes"), str) else (inc.get("country_codes") or [])
        inf_cc, inf_rg = infer_geo_tags(inc.get("region", ""), inc.get("victim", ""), inc.get("title", ""), inc.get("summary", ""))
        inc["country_codes"] = raw_cc or inf_cc
        inc["region_group"] = str(inc.get("region_group") or "").strip().upper() or inf_rg
        inc["related_cves"] = json.loads(inc.pop("related_cves") or "[]")
        inc["references"] = json.loads(inc.pop("references_json") or "[]")
        inc["is_active_threat"] = bool(inc["is_active_threat"])
        inc["data_leaked"] = bool(inc["data_leaked"])
        inc["ransom_demanded"] = bool(inc["ransom_demanded"])
        inc["supply_chain_impact"] = bool(inc["supply_chain_impact"])
        inc["has_recent_update"] = bool(inc["has_recent_update"])
        inc["ai_used"] = str(inc.get("ai_used") or "NONE").upper()
        inc["loss_level"] = str(inc.get("loss_level") or "NONE_OR_UNKNOWN").upper()
        inc["attack_method"] = str(inc.get("attack_method") or "UNKNOWN").upper()
        inc["industry_category"] = normalize_industry_category(
            inc.get("industry_category"),
            inc.get("industry", ""),
            inc.get("victim", ""),
            inc.get("title", ""),
            inc.get("summary", ""),
        )
        inc.update(resolve_actor_identity(inc, aliases=aliases))

        events = [
            dict(ev)
            for ev in conn.execute(
                "SELECT event_date, event_type, title, detail, source_url FROM timeline WHERE incident_id = ? ORDER BY event_date DESC, id DESC",
                (inc["incident_id"],),
            )
        ]
        inc["timeline"] = events
        extracted = extract_iocs(inc.get("iocs", ""))
        inc["extracted_iocs"] = extracted
        inc["has_ioc"] = extracted["total"] > 0
        if is_active_incident(inc, cutoff_date):
            active_incidents.append(inc)
        else:
            archived_incidents.append(inc)

    recent_events = [
        dict(r)
        for r in conn.execute(
            """
            SELECT t.incident_id, t.event_date, t.event_type, t.title, t.detail, t.source_url,
                   i.victim, i.incident_type, i.severity, i.threat_actor
            FROM timeline t
            JOIN incidents i ON i.incident_id = t.incident_id
            WHERE t.event_date >= ?
            ORDER BY t.event_date DESC, t.id DESC
            LIMIT ?
            """,
            (timeline_cutoff_date, TIMELINE_MAX_EVENTS),
        )
    ]

    runs = [
        dict(r)
        for r in conn.execute(
            "SELECT run_at, source, total_processed, new_count, updated_count FROM daily_runs ORDER BY id DESC LIMIT 10"
        )
    ]
    conn.close()

    archive_meta = write_monthly_archives(
        archived_incidents, cutoff_date=cutoff_date, generated_at=generated_at
    )

    archived_summary = [
        {
            "incident_id": x["incident_id"],
            "title": x["title"],
            "disclosed_date": x.get("disclosed_date", ""),
            "incident_date": x.get("incident_date", ""),
            "severity": x.get("severity", "HIGH"),
            "status": x.get("status", "RESOLVED"),
            "is_active_threat": x.get("is_active_threat", False),
            "industry_category": x.get("industry_category", "OTHER"),
            "industry": x.get("industry", ""),
            "incident_type": x.get("incident_type", "OTHER"),
            "attack_method": x.get("attack_method", "UNKNOWN"),
            "ai_used": x.get("ai_used", "NONE"),
            "loss_level": x.get("loss_level", "NONE_OR_UNKNOWN"),
            "actor_key": x.get("actor_key", "unattributed"),
            "actor_label": x.get("actor_label", "待归因 / 未知组织"),
            "country_codes": x.get("country_codes", ["GLOBAL"]),
            "region_group": x.get("region_group", "GLOBAL"),
            "related_cves": x.get("related_cves", []),
            "has_ioc": x.get("has_ioc", False),
            "extracted_iocs": x.get("extracted_iocs", {"ips": [], "domains": [], "urls": [], "hashes": [], "total": 0}),
        }
        for x in archived_incidents
    ]

    all_incidents_for_ioc = [(inc, True) for inc in active_incidents] + [(inc, False) for inc in archived_incidents]
    ioc_items = []
    ioc_buckets: dict[str, list[str]] = {"ip": [], "domain": [], "url": [], "hash": []}
    seen_bucket_vals: dict[str, set[str]] = {k: set() for k in ioc_buckets}
    ioc_incident_ids: set[str] = set()
    for inc, in_active in all_incidents_for_ioc:
        ext = inc.get("extracted_iocs") or {}
        if not ext.get("total"):
            continue
        ioc_incident_ids.add(inc["incident_id"])
        for kind, field in (("ip", "ips"), ("domain", "domains"), ("url", "urls"), ("hash", "hashes")):
            for val in ext.get(field, []):
                if val not in seen_bucket_vals[kind]:
                    seen_bucket_vals[kind].add(val)
                    ioc_buckets[kind].append(val)
                ioc_items.append({
                    "type": kind,
                    "value": val,
                    "incident_id": inc["incident_id"],
                    "incident_title": inc["title"],
                    "severity": inc.get("severity", "HIGH"),
                    "status": inc.get("status", "ONGOING"),
                    "threat_actor": inc.get("actor_label") or inc.get("threat_actor") or "待归因",
                    "industry_category": inc.get("industry_category", "OTHER"),
                    "disclosed_date": inc.get("disclosed_date") or inc.get("incident_date") or "",
                    "is_active_window": in_active,
                    "official_url": inc.get("official_url") or "",
                })

    ioc_feed_payload = {
        "generated_at": generated_at,
        "incident_count": len(ioc_incident_ids),
        "indicator_count": sum(len(v) for v in ioc_buckets.values()),
        "summary": {k: len(v) for k, v in ioc_buckets.items()},
        "ips": ioc_buckets["ip"],
        "domains": ioc_buckets["domain"],
        "urls": ioc_buckets["url"],
        "hashes": ioc_buckets["hash"],
        "items": ioc_items,
    }
    IOCS_JSON_PATH.write_text(
        json.dumps(ioc_feed_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    payload = {
        "generated_at": generated_at,
        "count": len(active_incidents),
        "timeline_window_days": TIMELINE_WINDOW_DAYS,
        "timeline_cutoff_date": timeline_cutoff_date,
        "watchlist": watchlist,
        "incidents": active_incidents,
        "archived_summary": archived_summary,
        "archive_meta": archive_meta,
        "ioc_feed": ioc_feed_payload,
        "recent_events": recent_events,
        "runs": runs,
    }

    json_text = json.dumps(payload, ensure_ascii=False, indent=2)
    INCIDENTS_JSON_PATH.write_text(json_text + "\n", encoding="utf-8")

    js_content = f"window.INCIDENT_TRACKER_DATA = {json_text};\n"
    DATA_JS_PATH.write_text(js_content, encoding="utf-8")

    inline_world = (
        WORLD_MAP_JS_PATH.read_text(encoding="utf-8").replace("</", "<\\/")
        if WORLD_MAP_JS_PATH.exists()
        else None
    )
    inline_data = js_content.replace("</", "<\\/")
    _write_standalone_html(INDEX_HTML_PATH, STANDALONE_HTML_PATH, inline_data, inline_world)
    _write_standalone_html(OVERVIEW_HTML_PATH, OVERVIEW_STANDALONE_PATH, inline_data, inline_world)

    return DATA_JS_PATH


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rebuild dashboard/data.js, incidents.json, and standalone HTML dashboards."
    )
    parser.add_argument("--publish", action="store_true", help="Publish standalone HTML to Cloudflare after build")
    parser.add_argument("--dry-run", action="store_true", help="Validate Cloudflare publish without uploading")
    args = parser.parse_args()

    out = build_dashboard()
    print(f"Dashboard data exported to {out}")
    if INCIDENTS_JSON_PATH.exists():
        print(f"Active incidents JSON exported to {INCIDENTS_JSON_PATH}")
    if IOCS_JSON_PATH.exists():
        print(f"IOC prevention JSON exported to {IOCS_JSON_PATH}")
    if STANDALONE_HTML_PATH.exists():
        print(f"Standalone dashboard exported to {STANDALONE_HTML_PATH}")
    if OVERVIEW_STANDALONE_PATH.exists():
        print(f"Overview standalone dashboard exported to {OVERVIEW_STANDALONE_PATH}")
    if args.publish or args.dry_run:
        deploy_standalone_dashboard(html_path=STANDALONE_HTML_PATH, dry_run=args.dry_run)
        if not args.dry_run:
            target = f"https://{DEFAULT_DOMAIN}/" if DEFAULT_DOMAIN else "default workers.dev"
            print(f"Published standalone dashboard to {target}")


if __name__ == "__main__":
    main()
