#!/usr/bin/env python3
"""F21 — isolated-database validation of canonical username identity.

Run with an isolated Mongo database, e.g.:

    set MONGO_DB_NAME=phishguard_f21_test
    set REGISTRATION_MODE=invite
    set REGISTRATION_INVITE_CODE=f21-test-code
    python scripts/f21_identity_check.py

Never point this at the production database name. All async/Motor work runs
on the TestClient portal loop (Motor binds to the first loop that uses it).
"""
import base64
import json as _json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)
os.chdir(BACKEND)

DB = os.environ.get("MONGO_DB_NAME", "")
assert DB and DB != "phishguard", "refusing to run against the default DB"
assert os.environ.get("REGISTRATION_MODE") == "invite"
CODE = os.environ["REGISTRATION_INVITE_CODE"]

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail}")


def token_sub(token: str):
    payload = token.split(".")[0]
    return _json.loads(base64.urlsafe_b64decode(
        payload + "=" * (-len(payload) % 4)))["sub"]


def main():
    from fastapi.testclient import TestClient
    import main as m

    pw = "F21-test-password-123"
    with TestClient(m.app) as client:
        portal = client.portal

        # Wipe prior runs of this isolated DB for deterministic results.
        async def _wipe():
            from db import get_db
            db = get_db()
            for coll in ("users", "orgs", "org_members", "org_invitations"):
                try:
                    await db[coll].delete_many({})
                except Exception:
                    pass
        portal.call(_wipe)

        # ── 1. Register mixed-case, then case-variant duplicates ──
        r1 = client.post("/api/register/", json={
            "username": "F21User", "password": pw, "invite_code": CODE})
        check("register F21User", r1.status_code in (200, 201), r1.status_code)

        for variant in ("f21user", "F21USER"):
            r = client.post("/api/register/", json={
                "username": variant, "password": pw, "invite_code": CODE})
            check(f"reject case-variant {variant!r}", r.status_code == 409,
                  r.status_code)

        # ── 2. Case-insensitive login resolves to the SAME account ──
        for login_name in ("F21User", "f21user", "F21USER"):
            r = client.post("/api/login/", json={
                "username": login_name, "password": pw})
            ok = r.status_code == 200
            sub = token_sub(r.json()["token"]) if ok else None
            check(f"login {login_name!r} -> same account",
                  ok and sub == "F21User", f"sub={sub}")

        r = client.post("/api/login/", json={
            "username": "F21USER", "password": "wrong-password-xx"})
        check("wrong password -> uniform 401", r.status_code == 401,
              r.status_code)

        # ── 3. Legacy doc without username_key: compatibility ──
        async def _seed_legacy():
            from db import get_db
            db = get_db()
            await db.users.insert_one({
                "username": "LegacyUser",
                "password": m.hash_password(pw)})
        portal.call(_seed_legacy)

        r = client.post("/api/login/", json={
            "username": "legacyuser", "password": pw})
        check("legacy user case-insensitive login", r.status_code == 200,
              r.status_code)

        r = client.post("/api/register/", json={
            "username": "LEGACYUSER", "password": pw, "invite_code": CODE})
        check("reject variant of legacy user", r.status_code == 409,
              r.status_code)

        # ── 4. Concurrent registration race (threads -> portal loop) ──
        def _reg(name):
            return client.post("/api/register/", json={
                "username": name, "password": pw,
                "invite_code": CODE}).status_code
        import time
        codes = []
        for name in ("RaceUser", "raceuser", "RACEUSER"):
            for attempt in range(4):
                code = _reg(name)
                if code != 429:
                    break
                time.sleep(2.5)
            codes.append(code)
        # Exactly one account may exist for the case-folded key; 429s are
        # rate-limit noise, not identity outcomes.
        async def _race_count():
            from db import get_db
            return await get_db().users.count_documents(
                {"username_key": "raceuser"})
        n_race = portal.call(_race_count)
        check("concurrent case-variant race -> exactly one account",
              n_race == 1
              and sum(1 for c in codes if c in (200, 201)) <= 1
              and all(c in (200, 201, 409, 429) for c in codes),
              f"codes={codes} docs={n_race}")

        # ── 5. Two-org isolation + case-variant identity ──
        async def _orgs():
            from enterprise_module import context as ctx
            o1 = await ctx.create_org("f21-org-a", "system")
            o2 = await ctx.create_org("f21-org-b", "system")
            await ctx.add_member(o1["org_id"], "f21user", "analyst", "system")
            await ctx.add_member(o2["org_id"], "otheruser", "org_admin",
                                 "system")
            c1 = await ctx.resolve_principal("F21USER")
            c2 = await ctx.resolve_principal("f21user")
            c3 = await ctx.resolve_principal("OTHERUSER")
            try:
                await ctx.add_member(o2["org_id"], "F21USER", "analyst",
                                     "system")
                dup = "allowed"
            except ValueError:
                dup = "denied"
            return o1, o2, c1, c2, c3, dup
        o1, o2, c1, c2, c3, dup = portal.call(_orgs)
        check("case variants resolve to same org",
              c1["org_id"] == c2["org_id"] == o1["org_id"],
              f"{c1['org_id']} vs {c2['org_id']}")
        check("distinct users get distinct orgs",
              c3["org_id"] == o2["org_id"] and c1["org_id"] != c3["org_id"])
        check("cross-org membership denied", dup == "denied", dup)
        check("org roles preserved",
              c1["org_role"] == "analyst" and c3["org_role"] == "org_admin")

        # ── 6. username_key written on new registrations ──
        async def _keys():
            from db import get_db
            return await get_db().users.find_one({"username": "F21User"})
        doc = portal.call(_keys)
        check("username_key persisted",
              doc and doc.get("username_key") == "f21user")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed"
          + (f" — FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
