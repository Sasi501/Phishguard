#!/usr/bin/env python3
"""M38 — MongoDB index manager with mandatory duplicate audit.

Safety rules enforced by this script:
  * UNIQUE indexes are only created when the pre-check finds ZERO duplicate
    groups for the indexed key(s).  Duplicates are reported, never deleted.
  * Non-unique indexes are always safe and created unconditionally.
  * The script is idempotent (existing indexes are skipped).
  * Nothing is deleted; ``--apply`` is required to write anything.

Usage
-----
    # Audit only (default) — prints duplicate report + planned indexes
    python scripts/create_indexes.py

    # Apply non-unique indexes + unique indexes that pass the audit
    python scripts/create_indexes.py --apply

    # Apply only non-unique indexes (safe subset)
    python scripts/create_indexes.py --apply --non-unique-only

Environment
-----------
    MONGODB_URI   — defaults to mongodb://localhost:27017
    DB_NAME       — defaults to "phishguard"
"""

import argparse
import asyncio
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MONGO_URI = os.environ.get("MONGODB_URI", "mongodb://localhost:27017")
DB_NAME = os.environ.get("DB_NAME", "phishguard")

# ---------------------------------------------------------------------------
# Unique index candidates — each entry:
#   (collection, name, keys, partial_filter or None, dedup_query_fields)
# dedup_query_fields are used to count duplicate groups BEFORE creating.
# ---------------------------------------------------------------------------
UNIQUE_INDEXES = [
    {
        "collection": "users",
        "name": "uq_users_username",
        "keys": [("username", 1)],
        "partial": None,
        "dup_fields": ["username"],
        "note": "login identity — one account per username",
    },
    {
        "collection": "org_members",
        "name": "uq_org_members_username",
        "keys": [("username", 1)],
        "partial": None,
        "dup_fields": ["username"],
        "note": "one-org-per-user membership (app logic assumes single record)",
    },
    {
        "collection": "orgs",
        "name": "uq_orgs_org_id",
        "keys": [("org_id", 1)],
        "partial": None,
        "dup_fields": ["org_id"],
        "note": "tenant identifier",
    },
    {
        "collection": "orgs",
        "name": "uq_orgs_name",
        "keys": [("name", 1)],
        "partial": None,
        "dup_fields": ["name"],
        "note": "create_org rejects duplicate names",
    },
    {
        "collection": "investigations",
        "name": "uq_investigations_idem",
        "keys": [("org_id", 1), ("creator", 1), ("client_request_id", 1)],
        "partial": {"client_request_id": {"$type": "string"}},
        "dup_fields": ["org_id", "creator", "client_request_id"],
        "dup_match": {"client_request_id": {"$type": "string"}},
        "note": "idempotent investigation submission (find-then-act -> atomic)",
    },
    {
        "collection": "soc_incidents",
        "name": "uq_soc_incidents_idem",
        "keys": [("org_id", 1), ("creator", 1), ("client_request_id", 1)],
        "partial": {"client_request_id": {"$type": "string"}},
        "dup_fields": ["org_id", "creator", "client_request_id"],
        "dup_match": {"client_request_id": {"$type": "string"}},
        "note": "idempotent incident creation",
    },
    {
        "collection": "webhook_deliveries",
        "name": "uq_webhook_deliveries_id",
        "keys": [("delivery_id", 1), ("hook_id", 1)],
        "partial": None,
        "dup_fields": ["delivery_id", "hook_id"],
        "note": "deterministic delivery id — prevents double-send races",
    },
    {
        "collection": "api_keys",
        "name": "uq_api_keys_hash",
        "keys": [("key_hash", 1)],
        "partial": None,
        "dup_fields": ["key_hash"],
        "note": "key verification lookup integrity",
    },
    {
        "collection": "api_keys",
        "name": "uq_api_keys_id",
        "keys": [("key_id", 1)],
        "partial": None,
        "dup_fields": ["key_id"],
        "note": "public key identifier",
    },
    {
        "collection": "investigations",
        "name": "uq_investigations_public_id",
        "keys": [("investigation_id", 1)],
        "partial": None,
        "dup_fields": ["investigation_id"],
        "note": "public identifier used by get_investigation",
    },
    {
        "collection": "soc_incidents",
        "name": "uq_soc_incidents_public_id",
        "keys": [("incident_id", 1)],
        "partial": None,
        "dup_fields": ["incident_id"],
        "note": "public identifier used by all SOC endpoints",
    },
    {
        "collection": "siem_configs",
        "name": "uq_siem_configs_org",
        "keys": [("org_id", 1)],
        "partial": None,
        "dup_fields": ["org_id"],
        "note": "one SIEM config per org (configure() deletes-then-inserts)",
    },
    {
        "collection": "platform_events",
        "name": "uq_platform_events_dedup",
        "keys": [("dedup_key", 1)],
        "partial": {"dedup_key": {"$type": "string"}},
        "dup_fields": ["dedup_key"],
        "dup_match": {"dedup_key": {"$type": "string"}},
        "note": "event-bus dedup must be atomic, not find-then-insert",
    },
    {
        "collection": "rt_deliveries",
        "name": "uq_rt_deliveries_id",
        "keys": [("delivery_id", 1)],
        "partial": {"delivery_id": {"$type": "string"}},
        "dup_fields": ["delivery_id"],
        "dup_match": {"delivery_id": {"$type": "string"}},
        "note": "deterministic delivery id prevents duplicate fan-out",
    },
    {
        "collection": "rt_subscriptions",
        "name": "uq_rt_subscriptions_id",
        "keys": [("sub_id", 1)],
        "partial": {"sub_id": {"$type": "string"}},
        "dup_fields": ["sub_id"],
        "dup_match": {"sub_id": {"$type": "string"}},
        "note": "public subscription identifier",
    },
    {
        "collection": "soc_notes",
        "name": "uq_soc_notes_id",
        "keys": [("note_id", 1)],
        "partial": {"note_id": {"$type": "string"}},
        "dup_fields": ["note_id"],
        "dup_match": {"note_id": {"$type": "string"}},
        "note": "public note identifier used by edit_note",
    },
    {
        "collection": "soc_reports",
        "name": "uq_soc_reports_id",
        "keys": [("report_id", 1)],
        "partial": {"report_id": {"$type": "string"}},
        "dup_fields": ["report_id"],
        "dup_match": {"report_id": {"$type": "string"}},
        "note": "immutable report identifier",
    },
    {
        "collection": "analyst_feedback",
        "name": "uq_analyst_feedback_scan_analyst",
        "keys": [("scan_id", 1), ("analyst", 1)],
        "partial": {"scan_id": {"$type": "string"},
                    "analyst": {"$type": "string"}},
        "dup_fields": ["scan_id", "analyst"],
        "dup_match": {"scan_id": {"$type": "string"},
                      "analyst": {"$type": "string"}},
        "note": "one verdict per scan/analyst (submit_feedback dedup)",
    },
    {
        "collection": "compliance_exports",
        "name": "uq_compliance_exports_id",
        "keys": [("export_id", 1)],
        "partial": {"export_id": {"$type": "string"}},
        "dup_fields": ["export_id"],
        "dup_match": {"export_id": {"$type": "string"}},
        "note": "export manifest identifier used by verify/get",
    },
    {
        "collection": "hunt_searches",
        "name": "uq_hunt_searches_id",
        "keys": [("search_id", 1)],
        "partial": {"search_id": {"$type": "string"}},
        "dup_fields": ["search_id"],
        "dup_match": {"search_id": {"$type": "string"}},
        "note": "saved-search identifier used by run/archive",
    },
    {
        "collection": "forensic_reports",
        "name": "uq_forensic_reports_id",
        "keys": [("report_id", 1)],
        "partial": {"report_id": {"$type": "string"}},
        "dup_fields": ["report_id"],
        "dup_match": {"report_id": {"$type": "string"}},
        "note": "report identifier shared by legacy and org-scoped reports",
    },
    {
        "collection": "webhook_subscriptions",
        "name": "uq_webhook_subscriptions_id",
        "keys": [("hook_id", 1)],
        "partial": {"hook_id": {"$type": "string"}},
        "dup_fields": ["hook_id"],
        "dup_match": {"hook_id": {"$type": "string"}},
        "note": "public hook identifier used by delivery records",
    },
]


def _dup_groups_sync(collection, fields, match=None):
    """Return list of {key:..., count:...} duplicate groups (sync pymongo)."""
    pipeline = []
    if match:
        pipeline.append({"$match": match})
    pipeline += [
        {"$group": {"_id": {f: f"${f}" for f in fields}, "n": {"$sum": 1}}},
        {"$match": {"n": {"$gt": 1}}},
        {"$sort": {"n": -1}},
        {"$limit": 50},
    ]
    groups = []
    for g in collection.aggregate(pipeline):
        key = {k: v for k, v in (g.get("_id") or {}).items()}
        groups.append({"key": key, "count": g["n"]})
    return groups


async def amain(apply: bool, non_unique_only: bool) -> int:
    try:
        from pymongo import MongoClient
    except ImportError:
        print("ERROR: pymongo not installed", file=sys.stderr)
        return 2

    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    try:
        client.admin.command("ping")
    except Exception as exc:
        print(f"ERROR: cannot reach MongoDB at {MONGO_URI.split('@')[-1]}: {exc}")
        return 2

    db = client[DB_NAME]
    report = {"database": DB_NAME, "apply": apply, "indexes": [],
              "duplicates": [], "errors": []}

    # ── Phase 1: duplicate audit for every unique candidate ──────────────
    print("=== Duplicate audit (unique-index pre-check) ===")
    audit_results = {}
    for spec in UNIQUE_INDEXES:
        coll = db[spec["collection"]]
        try:
            exists = coll.estimated_document_count() > 0 or True
            groups = await asyncio.to_thread(
                _dup_groups_sync, coll, spec["dup_fields"],
                spec.get("dup_match"))
            audit_results[spec["name"]] = groups
            status = "CLEAN" if not groups else f"{len(groups)} dup group(s)"
            print(f"  {spec['collection']}.{spec['name']}: {status}")
            for g in groups[:5]:
                print(f"      key={g['key']} count={g['count']}")
            if groups:
                report["duplicates"].append({
                    "index": spec["name"], "collection": spec["collection"],
                    "groups": groups})
        except Exception as exc:
            audit_results[spec["name"]] = f"ERROR: {exc}"
            report["errors"].append({"index": spec["name"], "error": str(exc)})
            print(f"  {spec['collection']}.{spec['name']}: AUDIT ERROR {exc}")

    # ── Phase 2: non-unique indexes (always safe) ────────────────────────
    try:
        from db import NON_UNIQUE_INDEXES
    except ImportError:
        NON_UNIQUE_INDEXES = []
        print("WARN: could not import NON_UNIQUE_INDEXES from db.py", file=sys.stderr)

    print("\n=== Non-unique index plan ===")
    for coll_name, keys, opts in NON_UNIQUE_INDEXES:
        entry = {"collection": coll_name, "keys": keys, "unique": False,
                 "action": "planned"}
        if apply:
            try:
                await asyncio.to_thread(
                    lambda c=coll_name, k=keys, o=opts: db[c].create_index(k, **o))
                entry["action"] = "created"
            except Exception as exc:
                if "already exists" in str(exc).lower() or "IndexOptionsConflict" in str(exc) or "IndexKeySpecsConflict" in str(exc):
                    entry["action"] = "exists"
                else:
                    entry["action"] = f"error: {exc}"
                    report["errors"].append(entry)
        report["indexes"].append(entry)
        print(f"  {coll_name}: {keys} -> {entry['action']}")

    # ── Phase 3: unique indexes (only when audit is clean + --apply) ─────
    print("\n=== Unique index plan ===")
    for spec in UNIQUE_INDEXES:
        groups = audit_results.get(spec["name"])
        entry = {"collection": spec["collection"], "name": spec["name"],
                 "keys": spec["keys"], "unique": True,
                 "partial": spec.get("partial"), "note": spec["note"],
                 "action": "planned"}
        if non_unique_only:
            entry["action"] = "skipped (--non-unique-only)"
        elif isinstance(groups, list) and groups:
            entry["action"] = ("BLOCKED — duplicates exist; remediate data "
                               "first (see duplicate_audit.md). NOT created.")
        elif isinstance(groups, str):
            entry["action"] = f"BLOCKED — audit error: {groups}"
        elif apply:
            try:
                kwargs = {"unique": True, "name": spec["name"]}
                if spec.get("partial"):
                    kwargs["partialFilterExpression"] = spec["partial"]
                await asyncio.to_thread(
                    lambda c=spec["collection"], k=spec["keys"],
                           kw=kwargs: db[c].create_index(k, **kw))
                entry["action"] = "created"
            except Exception as exc:
                entry["action"] = f"error: {exc}"
                report["errors"].append(entry)
        else:
            entry["action"] = ("audit clean — run with --apply to create" if
                               not groups else "planned")
        report["indexes"].append(entry)
        print(f"  {spec['collection']}.{spec['name']}: {entry['action']}")

    client.close()
    print("\n=== Summary ===")
    print(f"  apply={apply} non_unique_only={non_unique_only}")
    print(f"  duplicate groups found: "
          f"{sum(len(d['groups']) for d in report['duplicates'])}")
    print(f"  errors: {len(report['errors'])}")
    if report["duplicates"]:
        print("\nNON-DESTRUCTIVE REMEDIATION REQUIRED:")
        print("  Duplicate groups were reported above. Resolve them manually;")
        print("  this script never deletes records. See reports/m38_mongodb/")
        print("  duplicate_audit.md for the procedure.")
    return 0 if not report["errors"] else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true",
                    help="actually create indexes (default: audit only)")
    ap.add_argument("--non-unique-only", action="store_true",
                    help="skip all unique-index creation")
    args = ap.parse_args()
    return asyncio.run(amain(args.apply, args.non_unique_only))


if __name__ == "__main__":
    sys.exit(main())
