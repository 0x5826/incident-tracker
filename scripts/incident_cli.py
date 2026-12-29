#!/usr/bin/env python3
"""
Lightweight progressive-lookup and incremental-patch CLI for incidents.db.
Pure Python 3 stdlib; reuses scripts/db.py normalization and language/geo guards.

Usage examples:
  python3 scripts/incident_cli.py summary
  python3 scripts/incident_cli.py index --since 2026-12-21 --limit 25 --offset 0
  python3 scripts/incident_cli.py index --watchlist-only --exclude-disputed
  python3 scripts/incident_cli.py index --q Konami
  python3 scripts/incident_cli.py index --missing iocs --status ONGOING
  python3 scripts/incident_cli.py index --non-zh
  python3 scripts/incident_cli.py show INC-20261219-58F8C1 --fields title,status,iocs,related_cves
  python3 scripts/incident_cli.py patch INC-20261219-58F8C1 --json '{"status":"CONTAINED","add_refs":["https://..."],"append_timeline":[{"event_date":"2026-12-22","event_type":"UPDATE","title":"...","detail":"..."}]}'
  python3 scripts/incident_cli.py patch-batch data/staging/2026-12-23/patches.jsonl
  python3 scripts/incident_cli.py delete INC-NOISE-1 INC-NOISE-2
  python3 scripts/incident_cli.py qa
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "scripts"))
import db  # noqa: E402

TEXT_LANG_GUARD_FIELDS = frozenset({
    "title", "summary", "ai_usage_detail", "loss_estimate",
    "attack_vector", "impact_scope", "detection_and_hunting",
    "response_actions", "mitigation",
})
NUMBERED_FIELDS = frozenset({
    "impact_scope", "iocs", "detection_and_hunting", "response_actions", "mitigation",
})
BOOL_FIELDS = frozenset({
    "is_active_threat", "data_leaked", "ransom_demanded", "supply_chain_impact", "has_recent_update",
})
PLAIN_FIELDS = frozenset({
    "victim", "industry", "region", "region_group", "threat_actor",
    "mitre_ttps", "official_url", "agent_prompt", "incident_date", "disclosed_date",
})
MISSING_COL_MAP = {
    "victim": "victim",
    "actor": "threat_actor",
    "iocs": "iocs",
    "loss": "loss_estimate",
    "vector": "attack_vector",
    "response": "response_actions",
    "mitigation": "mitigation",
    "hunting": "detection_and_hunting",
    "url": "official_url",
}
ALLOWED_SHOW_FIELDS = frozenset(
    TEXT_LANG_GUARD_FIELDS | NUMBERED_FIELDS | BOOL_FIELDS | PLAIN_FIELDS | {
        "incident_id", "industry_category", "country_codes", "incident_type",
        "severity", "status", "ai_used", "loss_level", "attack_method",
        "related_cves", "references", "matched_subs", "first_seen_at", "last_updated_at",
    }
)


def _open_conn(db_path: str | None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else db.DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _parse_json_col(raw: str | None) -> list:
    if not raw:
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except Exception:
        return []


def _short(text: str | None, limit: int) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _has_zh(text: str | None) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in (text or ""))


def _row_to_dict(row: sqlite3.Row, timeline: list[dict] | None = None) -> dict:
    d = dict(row)
    d["country_codes"] = _parse_json_col(d.pop("country_codes", "[]"))
    d["related_cves"] = _parse_json_col(d.pop("related_cves", "[]"))
    d["matched_subs"] = _parse_json_col(d.pop("matched_subs", "[]"))
    d["references"] = _parse_json_col(d.pop("references_json", "[]"))
    for f in BOOL_FIELDS:
        if f in d:
            d[f] = bool(d[f])
    if timeline is not None:
        d["timeline"] = timeline
    return d


def _missing_codes(row: sqlite3.Row) -> str:
    codes = []
    for short, col in (("V", "victim"), ("A", "threat_actor"), ("I", "iocs"), ("L", "loss_estimate"), ("R", "response_actions")):
        if not (row[col] or "").strip():
            codes.append(short)
    return ",".join(codes) or "-"


def cmd_summary(args: argparse.Namespace) -> int:
    conn = _open_conn(args.db)
    today = args.date or db.now_iso()[:10]
    rows = conn.execute(
        "SELECT incident_id, victim, incident_type, severity, status, title, summary, response_actions, "
        "iocs, matched_subs, country_codes, first_seen_at, last_updated_at, disclosed_date FROM incidents"
    ).fetchall()
    tl = conn.execute("SELECT id, title, detail FROM timeline").fetchall()
    conn.close()

    non_zh = sum(1 for r in rows if db._detect_text_lang(r["title"] or "") != "zh-hans")
    bad_meta = sum(1 for r in rows if not (r["victim"] or "").strip() or not (r["incident_type"] or "").strip())
    en_inc = sum(
        1 for r in rows for f in ("title", "summary", "response_actions")
        if (r[f] or "").strip() and not _has_zh(r[f])
    )
    en_tl = sum(
        1 for t in tl
        if ((t["title"] or "").strip() and not _has_zh(t["title"]))
        or ((t["detail"] or "").strip() and not _has_zh(t["detail"]))
    )
    multi_cc = sum(1 for r in rows if len(_parse_json_col(r["country_codes"])) != 1)
    clue_path = db.BASE_DIR / "data" / "raw" / f"pending_clues_{today}.json"
    pending_clues = 0
    if clue_path.is_file():
        try:
            pending_clues = len(json.loads(clue_path.read_text(encoding="utf-8")).get("clues") or [])
        except Exception:
            pending_clues = 0
    summary = {
        "date": today,
        "total_incidents": len(rows),
        "new_today": sum(1 for r in rows if (r["first_seen_at"] or "").startswith(today)),
        "updated_today": sum(1 for r in rows if (r["last_updated_at"] or "").startswith(today)),
        "ongoing_count": sum(1 for r in rows if r["status"] in ("ONGOING", "INVESTIGATING")),
        "watchlist_active": sum(1 for r in rows if r["status"] in ("ONGOING", "INVESTIGATING") and _parse_json_col(r["matched_subs"])),
        "disputed_today": sum(1 for r in rows if r["status"] == "DISPUTED" and (r["disclosed_date"] == today or (r["first_seen_at"] or "").startswith(today))),
        "disputed_total": sum(1 for r in rows if r["status"] == "DISPUTED"),
        "missing_iocs_critical": sum(1 for r in rows if r["severity"] == "CRITICAL" and not (r["iocs"] or "").strip()),
        "non_zh_count": non_zh,
        "pending_clues": pending_clues,
        "qa_issues": bad_meta + en_inc + en_tl + multi_cc,
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def cmd_clues(args: argparse.Namespace) -> int:
    raw_dir = db.BASE_DIR / "data" / "raw"
    if args.date:
        target = raw_dir / f"pending_clues_{args.date}.json"
        if not target.is_file():
            print(f"# CLUES=0 UPD=0 DATE={args.date}")
            return 0
    else:
        candidates = sorted(raw_dir.glob("pending_clues_*.json"), reverse=True)
        if not candidates:
            print("# CLUES=0 UPD=0 DATE=NONE")
            return 0
        target = candidates[0]
    date_label = target.stem.replace("pending_clues_", "")
    try:
        items = list(json.loads(target.read_text(encoding="utf-8")).get("clues") or [])
    except Exception as exc:
        print(f"[ERROR] Failed to read {target}: {exc}", file=sys.stderr)
        return 2
    upd_total = sum(1 for c in items if str(c.get("priority") or "").upper() == "UPD")
    if args.upd_only:
        items = [c for c in items if str(c.get("priority") or "").upper() == "UPD"]
    items.sort(key=lambda c: (0 if str(c.get("priority") or "").upper() == "UPD" else 1, c.get("disclosed_date") or ""), reverse=False)
    total = len(items)
    sliced = items[max(0, args.offset) : max(0, args.offset) + max(1, args.limit)]
    if args.json:
        print(json.dumps({"date": date_label, "total": total, "upd_total": upd_total, "clues": sliced}, ensure_ascii=False))
        return 0
    print(f"# CLUES={total} UPD={upd_total} DATE={date_label} OFFSET={args.offset} SHOWN={len(sliced)}")
    for c in sliced:
        print(
            f"{c.get('priority', 'NORMAL')} | {c.get('match_reason', '-')} | "
            f"{c.get('candidate_id', '-')} [{c.get('candidate_status', '-')}] | "
            f"{_short(str(c.get('title', '')), 48)} | {c.get('official_url', '')}"
        )
    return 0


def cmd_index(args: argparse.Namespace) -> int:
    conn = _open_conn(args.db)
    clauses: list[str] = []
    params: list = []

    if args.status:
        clauses.append("status = ?")
        params.append(args.status.strip().upper())
    if args.exclude_disputed:
        clauses.append("status != 'DISPUTED'")
    if args.incident_type:
        clauses.append("incident_type = ?")
        params.append(args.incident_type.strip().upper())
    if args.severity:
        clauses.append("severity = ?")
        params.append(args.severity.strip().upper())
    if args.country:
        clauses.append("country_codes LIKE ?")
        params.append(f'%"{args.country.strip().upper()}"%')
    if args.watchlist_only:
        clauses.append("matched_subs IS NOT NULL AND matched_subs != '' AND matched_subs != '[]'")
    if args.since:
        clauses.append("(disclosed_date >= ? OR last_updated_at >= ?)")
        params.extend([args.since, args.since])
    if args.new_since:
        clauses.append("first_seen_at >= ?")
        params.append(args.new_since)
    if args.missing:
        col = MISSING_COL_MAP.get(args.missing.lower())
        if not col:
            print(f"[ERROR] Unknown --missing field: {args.missing}", file=sys.stderr)
            return 2
        clauses.append(f"TRIM(COALESCE({col}, '')) = ''")
    if args.q:
        like = f"%{args.q.strip()}%"
        clauses.append("(incident_id LIKE ? OR title LIKE ? OR victim LIKE ? OR threat_actor LIKE ? OR related_cves LIKE ? OR summary LIKE ?)")
        params.extend([like] * 6)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        f"SELECT incident_id, disclosed_date, status, severity, country_codes, victim, title, related_cves, "
        f"matched_subs, threat_actor, iocs, loss_estimate, response_actions "
        f"FROM incidents {where_sql} ORDER BY disclosed_date DESC, last_updated_at DESC, incident_id ASC"
    )
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    if args.non_zh:
        rows = [r for r in rows if db._detect_text_lang(r["title"] or "") != "zh-hans"]

    total = len(rows)
    offset = max(0, args.offset)
    limit = max(1, args.limit)
    shown = rows[offset : offset + limit]
    print(f"# MATCH={total} OFFSET={offset} SHOWN={len(shown)}")
    for r in shown:
        cc = ",".join(_parse_json_col(r["country_codes"])) or "-"
        cves = ",".join(_parse_json_col(r["related_cves"])) or "-"
        wl = "WL" if _parse_json_col(r["matched_subs"]) else "-"
        miss = _missing_codes(r)
        print(
            f"{r['incident_id']} | {r['disclosed_date'] or '-'} | {r['status']} | {r['severity']} | "
            f"{cc} | {wl} | M:{miss} | {_short(r['victim'], 22) or '-'} | {_short(r['title'], 42)} | {cves}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    fields = [f.strip() for f in (args.fields or "").split(",") if f.strip()]
    bad = [f for f in fields if f not in ALLOWED_SHOW_FIELDS]
    if bad:
        print(f"[ERROR] Unknown field(s): {', '.join(bad)}", file=sys.stderr)
        return 2

    conn = _open_conn(args.db)

    results = []
    missing_ids = []
    for raw_id in args.ids:
        iid = raw_id.strip().upper()
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (iid,)).fetchone()
        if row is None:
            missing_ids.append(iid)
            continue
        tl_list = None
        if not args.no_timeline and (not fields or args.with_timeline):
            tl_rows = conn.execute(
                "SELECT event_date, event_type, title, detail, source_url FROM timeline "
                "WHERE incident_id = ? ORDER BY event_date DESC, id DESC LIMIT ?",
                (iid, max(1, args.timeline_limit)),
            ).fetchall()
            tl_list = [dict(t) for t in tl_rows]
        item = _row_to_dict(row, timeline=tl_list)
        if fields:
            item = {k: item.get(k) for k in ["incident_id"] + [f for f in fields if f != "incident_id"]}
            if tl_list is not None:
                item["timeline"] = tl_list
        results.append(item)
    conn.close()

    if missing_ids:
        print(f"[ERROR] Not found: {', '.join(missing_ids)}", file=sys.stderr)
        return 1
    out = results[0] if len(results) == 1 else results
    if args.pretty:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return 0


def _load_patch_payload(args: argparse.Namespace) -> dict:
    if args.json:
        return json.loads(args.json)
    if args.file == "-":
        return json.loads(sys.stdin.read())
    with open(args.file, encoding="utf-8") as fh:
        return json.load(fh)


def _apply_patch_item(
    conn: sqlite3.Connection,
    iid: str,
    payload: dict,
    *,
    force_text: bool = False,
    keep_updated_at: bool = False,
) -> tuple[int, dict]:
    existing = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (iid,)).fetchone()
    if existing is None:
        return 1, {"incident_id": iid, "error": f"Not found: {iid}"}

    updates: dict = {}
    guarded_fields: list[str] = []
    unchanged_fields: list[str] = []
    ts = db.now_iso()
    today = ts[:10]

    for k, v in payload.items():
        if k in ("incident_id", "append_timeline", "add_cves", "add_refs", "append_iocs"):
            continue
        if k == "severity":
            val = db.normalize_severity(v, existing["severity"])
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "incident_type":
            val = db.normalize_incident_type(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "attack_method":
            val = db.normalize_attack_method(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "ai_used":
            val = db.normalize_ai_used(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "loss_level":
            val = db.normalize_loss_level(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "industry_category":
            val = db.normalize_industry_category(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "status":
            val = db.normalize_status(v)
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "country_codes":
            codes = v if isinstance(v, list) else ([] if v is None else [v])
            val = json.dumps(db.normalize_single_country_codes(codes), ensure_ascii=False)
            if val != (existing[k] or "[]"):
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "related_cves":
            cves = list(dict.fromkeys(str(c).strip().upper() for c in (v or []) if str(c).strip()))
            val = json.dumps(cves, ensure_ascii=False)
            if val != (existing[k] or "[]"):
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "references":
            refs = list(dict.fromkeys(str(u).strip() for u in (v or []) if str(u).strip()))
            val = json.dumps(refs, ensure_ascii=False)
            if val != (existing["references_json"] or "[]"):
                updates["references_json"] = val
            else:
                unchanged_fields.append("references_json")
        elif k in BOOL_FIELDS:
            val = 1 if v else 0
            if val != existing[k]:
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k == "iocs":
            val = db.normalize_numbered_list(str(v or "").strip())
            if val != (existing[k] or ""):
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k in TEXT_LANG_GUARD_FIELDS:
            new_text = str(v or "")
            guarded = new_text if force_text else db._keep_zh_or_new(new_text, existing[k])
            val = db.normalize_numbered_list(guarded) if k in NUMBERED_FIELDS else guarded.strip()
            if not force_text and new_text.strip() and guarded == (existing[k] or "").strip() and new_text.strip() != (existing[k] or "").strip():
                guarded_fields.append(k)
            elif val != (existing[k] or ""):
                updates[k] = val
            else:
                unchanged_fields.append(k)
        elif k in PLAIN_FIELDS:
            val = str(v or "").strip()
            if val != (existing[k] or ""):
                updates[k] = val
            else:
                unchanged_fields.append(k)
        else:
            return 2, {"incident_id": iid, "error": f"Unsupported patch key: {k}"}

    if "add_cves" in payload:
        base_raw = updates.get("related_cves", existing["related_cves"])
        merged = list(dict.fromkeys(
            _parse_json_col(base_raw)
            + [str(c).strip().upper() for c in (payload["add_cves"] or []) if str(c).strip()]
        ))
        val = json.dumps(merged, ensure_ascii=False)
        if val != (existing["related_cves"] or "[]"):
            updates["related_cves"] = val
        elif "related_cves" not in unchanged_fields:
            unchanged_fields.append("related_cves")

    if "add_refs" in payload:
        base_raw = updates.get("references_json", existing["references_json"])
        merged_refs = list(dict.fromkeys(
            _parse_json_col(base_raw)
            + [str(u).strip() for u in (payload["add_refs"] or []) if str(u).strip()]
        ))
        val = json.dumps(merged_refs, ensure_ascii=False)
        if val != (existing["references_json"] or "[]"):
            updates["references_json"] = val
        elif "references_json" not in unchanged_fields:
            unchanged_fields.append("references_json")

    if "append_iocs" in payload and str(payload["append_iocs"] or "").strip():
        base_iocs = updates.get("iocs", existing["iocs"] or "")
        val = db.normalize_numbered_list(db._merge_iocs_text(str(payload["append_iocs"]), base_iocs))
        if val != (existing["iocs"] or ""):
            updates["iocs"] = val
        elif "iocs" not in unchanged_fields:
            unchanged_fields.append("iocs")

    added_tl = 0
    tl_entries = payload.get("append_timeline") or []
    if not isinstance(tl_entries, list):
        return 2, {"incident_id": iid, "error": "append_timeline must be a list"}
    for ev in tl_entries:
        if not isinstance(ev, dict):
            return 2, {"incident_id": iid, "error": "append_timeline entries must be objects"}
        cur = conn.execute(
            "INSERT OR IGNORE INTO timeline (incident_id, event_date, event_type, title, detail, source_url, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                iid,
                ev.get("event_date") or today,
                ev.get("event_type") or "UPDATE",
                ev.get("title") or "进展更新",
                ev.get("detail") or "",
                ev.get("source_url") or "",
                ts,
            ),
        )
        added_tl += cur.rowcount

    synced_tl = 0
    if "summary" in updates and db._detect_text_lang(updates["summary"]) == "zh-hans":
        synced_tl = db.sync_disclosed_timeline_zh(conn, iid, existing["summary"], updates["summary"])

    if (updates or added_tl or synced_tl) and not keep_updated_at:
        updates["last_updated_at"] = ts
        updates.setdefault("has_recent_update", 1)

    if updates:
        set_sql = ", ".join(f"{col} = ?" for col in updates)
        conn.execute(f"UPDATE incidents SET {set_sql} WHERE incident_id = ?", list(updates.values()) + [iid])

    result = {"incident_id": iid, "updated_fields": sorted(updates.keys()), "added_timeline": added_tl}
    if synced_tl:
        result["synced_timeline"] = synced_tl
    if guarded_fields:
        result["guarded_fields"] = sorted(guarded_fields)
    if unchanged_fields:
        result["unchanged_fields"] = sorted(unchanged_fields)
    return 0, result


def cmd_patch(args: argparse.Namespace) -> int:
    iid = args.id.strip().upper()
    try:
        payload = _load_patch_payload(args)
    except (json.JSONDecodeError, OSError) as exc:
        print(f"[ERROR] Failed to load patch payload: {exc}", file=sys.stderr)
        return 2
    if not isinstance(payload, dict) or not payload:
        print("[ERROR] Patch payload must be a non-empty JSON object", file=sys.stderr)
        return 2

    conn = _open_conn(args.db)
    rc, result = _apply_patch_item(
        conn, iid, payload, force_text=args.force_text, keep_updated_at=args.keep_updated_at
    )
    if rc == 0:
        conn.commit()
    else:
        conn.rollback()
        print(f"[ERROR] {result.get('error', 'Patch failed')}", file=sys.stderr)
    conn.close()
    if rc == 0:
        print(json.dumps(result, ensure_ascii=False))
    return rc


def _load_batch_items(file_arg: str) -> list[dict]:
    if file_arg == "-":
        raw = sys.stdin.read()
        is_jsonl = True
    else:
        path = Path(file_arg)
        raw = path.read_text(encoding="utf-8")
        is_jsonl = path.suffix.lower() == ".jsonl"
    stripped = raw.strip()
    if not stripped:
        return []
    if not is_jsonl or stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list) or not all(isinstance(x, dict) for x in data):
            raise ValueError("Batch JSON file must be a JSON array of objects")
        return data
    out: list[dict] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        obj = json.loads(s)
        if not isinstance(obj, dict):
            raise ValueError(f"Line {lineno}: JSONL entry must be an object")
        out.append(obj)
    return out


def cmd_patch_batch(args: argparse.Namespace) -> int:
    file_list = args.files if isinstance(getattr(args, "files", None), list) else [args.file]
    items: list[dict] = []
    try:
        for farg in file_list:
            items.extend(_load_batch_items(farg))
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        print(f"[ERROR] Failed to load batch file: {exc}", file=sys.stderr)
        return 2
    if not items:
        print(json.dumps({"total": 0, "patched": 0, "errors": []}, ensure_ascii=False))
        return 0

    conn = _open_conn(args.db)
    results = []
    errors = []
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    try:
        conn.execute("BEGIN")
        for idx, item in enumerate(items, 1):
            iid = str(item.get("incident_id") or "").strip().upper()
            if not iid:
                errors.append({"line": idx, "error": "Missing incident_id"})
                continue
            if iid in seen_ids:
                dup_ids.add(iid)
            else:
                seen_ids.add(iid)
            rc, res = _apply_patch_item(
                conn, iid, item, force_text=args.force_text, keep_updated_at=args.keep_updated_at
            )
            if rc != 0:
                errors.append({"line": idx, **res})
            else:
                results.append(res)
        if errors or args.dry_run:
            conn.rollback()
        else:
            conn.commit()
    except Exception as exc:
        conn.rollback()
        conn.close()
        print(f"[ERROR] Transaction failed: {exc}", file=sys.stderr)
        return 1
    conn.close()

    summary = {
        "dry_run": bool(args.dry_run),
        "total": len(items),
        "patched": len(results),
        "timeline_added": sum(r["added_timeline"] for r in results),
        "timeline_synced": sum(r.get("synced_timeline", 0) for r in results),
        "guarded_count": sum(1 for r in results if r.get("guarded_fields")),
        "errors": errors,
    }
    if dup_ids:
        summary["duplicate_ids"] = sorted(dup_ids)
    print(json.dumps(summary, ensure_ascii=False))
    return 1 if errors else 0


def cmd_delete(args: argparse.Namespace) -> int:
    ids = [i.strip().upper() for i in args.ids if i.strip()]
    if not ids:
        print("[ERROR] No incident IDs provided", file=sys.stderr)
        return 2
    conn = _open_conn(args.db)
    ph = ",".join("?" * len(ids))
    if args.dry_run:
        inc_cnt = conn.execute(f"SELECT COUNT(*) FROM incidents WHERE incident_id IN ({ph})", ids).fetchone()[0]
        tl_cnt = conn.execute(f"SELECT COUNT(*) FROM timeline WHERE incident_id IN ({ph})", ids).fetchone()[0]
        conn.close()
        print(f"DRY_RUN DELETE incidents={inc_cnt} timeline={tl_cnt}")
        return 0 if inc_cnt > 0 else 1
    tl_cnt = conn.execute(f"DELETE FROM timeline WHERE incident_id IN ({ph})", ids).rowcount
    inc_cnt = conn.execute(f"DELETE FROM incidents WHERE incident_id IN ({ph})", ids).rowcount
    conn.commit()
    conn.close()
    print(f"DELETED incidents={inc_cnt} timeline={tl_cnt}")
    return 0 if inc_cnt > 0 else 1


def cmd_delete_timeline(args: argparse.Namespace) -> int:
    tl_ids: list[int] = []
    for raw in args.ids:
        try:
            val = int(str(raw).strip())
        except ValueError:
            print(f"[ERROR] Invalid timeline ID: {raw}", file=sys.stderr)
            return 2
        if val <= 0:
            print(f"[ERROR] Timeline ID must be positive: {val}", file=sys.stderr)
            return 2
        tl_ids.append(val)
    if not tl_ids:
        print("[ERROR] No timeline IDs provided", file=sys.stderr)
        return 2
    conn = _open_conn(args.db)
    ph = ",".join("?" * len(tl_ids))
    rows = conn.execute(
        f"SELECT id, incident_id FROM timeline WHERE id IN ({ph})", tl_ids
    ).fetchall()
    affected = len({r["incident_id"] for r in rows})
    if args.dry_run:
        conn.close()
        print(f"DRY_RUN DELETE_TIMELINE count={len(rows)} affected_incidents={affected}")
        return 0 if rows else 1
    tl_cnt = conn.execute(f"DELETE FROM timeline WHERE id IN ({ph})", tl_ids).rowcount
    conn.commit()
    conn.close()
    print(f"DELETED_TIMELINE count={tl_cnt} affected_incidents={affected}")
    return 0 if tl_cnt > 0 else 1


def cmd_qa(args: argparse.Namespace) -> int:
    conn = _open_conn(args.db)
    rows = conn.execute("SELECT * FROM incidents").fetchall()
    tl = conn.execute("SELECT id, incident_id, title, detail FROM timeline").fetchall()
    conn.close()

    bad_meta = [r["incident_id"] for r in rows if not (r["victim"] or "").strip() or not (r["incident_type"] or "").strip()]
    en_inc = [
        f"{r['incident_id']}:{f}"
        for r in rows
        for f in ("title", "summary", "response_actions")
        if (r[f] or "").strip() and not _has_zh(r[f])
    ]
    en_tl = [
        f"{t['id']}:{t['incident_id']}"
        for t in tl
        if ((t["title"] or "").strip() and not _has_zh(t["title"]))
        or ((t["detail"] or "").strip() and not _has_zh(t["detail"]))
    ]
    multi_cc = [r["incident_id"] for r in rows if len(_parse_json_col(r["country_codes"])) != 1]

    if args.json:
        print(json.dumps({
            "total": len(rows),
            "timeline": len(tl),
            "bad_meta_count": len(bad_meta),
            "en_inc_count": len(en_inc),
            "en_tl_count": len(en_tl),
            "multi_cc_count": len(multi_cc),
            "bad_meta": bad_meta[:20],
            "en_inc": en_inc[:20],
            "en_tl": en_tl[:20],
            "multi_cc": multi_cc[:20],
        }, ensure_ascii=False))
    else:
        print(
            f"TOTAL={len(rows)} TIMELINE={len(tl)} BAD_META={len(bad_meta)} "
            f"EN_INC={len(en_inc)} EN_TL={len(en_tl)} MULTI_CC={len(multi_cc)}"
        )
        for label, items in (("BAD_META", bad_meta), ("EN_INC", en_inc), ("EN_TL", en_tl), ("MULTI_CC", multi_cc)):
            if items:
                print(f"{label}_SAMPLES={','.join(items[:10])}")
    return 0 if not (bad_meta or en_inc or en_tl or multi_cc) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Progressive lookup and incremental patch CLI for incidents.db")
    parser.add_argument("--db", help="Optional path to SQLite DB (defaults to data/incidents.db)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sum = sub.add_parser("summary", help="L0 compact situational overview counts")
    p_sum.add_argument("--date", help="Reference date YYYY-MM-DD (defaults to today)")
    p_sum.set_defaults(func=cmd_summary)

    p_cl = sub.add_parser("clues", help="List routed follow-up RSS clues without creating duplicate INC rows")
    p_cl.add_argument("--date", help="Clue file date YYYY-MM-DD (defaults to latest pending_clues_*.json)")
    p_cl.add_argument("--upd-only", action="store_true", help="Show only high-priority UPD clues")
    p_cl.add_argument("--offset", type=int, default=0)
    p_cl.add_argument("--limit", type=int, default=40)
    p_cl.add_argument("--json", action="store_true")
    p_cl.set_defaults(func=cmd_clues)

    p_idx = sub.add_parser("index", help="Compact single-line incident index")
    p_idx.add_argument("--q", help="Search keyword across id/title/victim/actor/cves/summary")
    p_idx.add_argument("--status", help="Filter by status")
    p_idx.add_argument("--exclude-disputed", action="store_true", help="Skip DISPUTED unilateral claims")
    p_idx.add_argument("--type", dest="incident_type", help="Filter by incident_type enum")
    p_idx.add_argument("--severity", help="Filter by severity")
    p_idx.add_argument("--country", help="Filter by ISO-2 country code or GLOBAL")
    p_idx.add_argument("--watchlist-only", action="store_true", help="Only records hitting watchlist subscriptions")
    p_idx.add_argument("--since", help="Filter disclosed_date or last_updated_at >= value")
    p_idx.add_argument("--new-since", dest="new_since", help="Filter first_seen_at >= value (may include backfilled older disclosures)")
    p_idx.add_argument("--missing", choices=sorted(MISSING_COL_MAP.keys()), help="Filter rows where target column is empty string")
    p_idx.add_argument("--non-zh", action="store_true", help="Filter titles not detected as Simplified Chinese (may flag retained brand names)")
    p_idx.add_argument("--offset", type=int, default=0, help="Pagination offset")
    p_idx.add_argument("--limit", type=int, default=30)
    p_idx.set_defaults(func=cmd_index)

    p_show = sub.add_parser("show", help="Fetch full or selected fields for specific incident ID(s)")
    p_show.add_argument("ids", nargs="+")
    p_show.add_argument("--fields", help="Comma-separated fields to return")
    p_show.add_argument("--with-timeline", action="store_true", help="Include timeline even when --fields is set")
    p_show.add_argument("--no-timeline", action="store_true")
    p_show.add_argument("--timeline-limit", type=int, default=10)
    p_show.add_argument("--pretty", action="store_true", help="Pretty-print JSON (default compact)")
    p_show.set_defaults(func=cmd_show)

    p_patch = sub.add_parser(
        "patch",
        help="Incrementally update one incident (supports add_cves, add_refs, append_iocs, append_timeline)",
    )
    p_patch.add_argument("id")
    src = p_patch.add_mutually_exclusive_group(required=True)
    src.add_argument("--json", help="Inline JSON patch object")
    src.add_argument("--file", help="Path to JSON patch file ('-' for stdin)")
    p_patch.add_argument("--force-text", action="store_true", help="Bypass Simplified Chinese overwrite guard")
    p_patch.add_argument("--keep-updated-at", action="store_true", help="Do not touch last_updated_at/has_recent_update")
    p_patch.set_defaults(func=cmd_patch)

    p_pb = sub.add_parser(
        "patch-batch",
        help="Atomic batch patches from one or more JSONL/JSON array files (keys: incident_id, add_cves[], add_refs[], append_iocs str, append_timeline[{}])",
    )
    p_pb.add_argument("files", nargs="+", help="Path(s) to .jsonl / .json array file(s) ('-' for stdin)")
    p_pb.add_argument("--dry-run", action="store_true", help="Validate in transaction and roll back")
    p_pb.add_argument("--force-text", action="store_true", help="Bypass Simplified Chinese overwrite guard")
    p_pb.add_argument("--keep-updated-at", action="store_true", help="Do not touch last_updated_at/has_recent_update")
    p_pb.set_defaults(func=cmd_patch_batch)

    p_del = sub.add_parser("delete", help="Delete noise incident(s) and linked timeline rows")
    p_del.add_argument("ids", nargs="+")
    p_del.add_argument("--dry-run", action="store_true")
    p_del.set_defaults(func=cmd_delete)

    p_dtl = sub.add_parser("delete-timeline", help="Delete specific timeline row(s) by numeric ID")
    p_dtl.add_argument("ids", nargs="+")
    p_dtl.add_argument("--dry-run", action="store_true")
    p_dtl.set_defaults(func=cmd_delete_timeline)

    p_qa = sub.add_parser("qa", help="Run full DB quality checks and emit compact summary")
    p_qa.add_argument("--json", action="store_true")
    p_qa.set_defaults(func=cmd_qa)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
