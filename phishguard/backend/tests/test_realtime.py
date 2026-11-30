"""M53 — Real-time threat monitoring & alert correlation tests.

Covers durable emission, deduplication, tenant-scoped replay/cursor
recovery, subscriptions, delivery lifecycle (pending→delivered→dead),
metrics, SSE frame generation and producer integration.  In-memory store.
"""

import asyncio
import time

import pytest

import phase2_store
from realtime_module import bus
from soc_module import service as soc
from investigation_module import service as inv


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr("db.get_db", lambda: None)
    phase2_store.reset_memory()
    yield
    phase2_store.reset_memory()


ALICE = {"username": "alice", "org_id": "orgA", "org_role": "analyst"}
BOB = {"username": "bob", "org_id": "orgB", "org_role": "analyst"}


# ── Emit & dedup ────────────────────────────────────────────────────────────

class TestEmit:
    @pytest.mark.asyncio
    async def test_emit_durable_and_deduplicated(self):
        r1 = await bus.emit("orgA", "soc.state_changed", "inc-1",
                            {"state": "triaged"}, source="test")
        assert r1["deduplicated"] is False
        r2 = await bus.emit("orgA", "soc.state_changed", "inc-1",
                            {"state": "triaged"}, source="test")
        assert r2["deduplicated"] is True
        assert r2["event"]["event_id"] == r1["event"]["event_id"]
        # Different subject → new event.
        r3 = await bus.emit("orgA", "soc.state_changed", "inc-2",
                            {"state": "triaged"}, source="test")
        assert r3["deduplicated"] is False

    @pytest.mark.asyncio
    async def test_dedup_disabled_with_zero_window(self):
        for _ in range(2):
            r = await bus.emit("orgA", "feed.synced", "feeds",
                               {}, source="t", dedup_window_s=0)
            assert r["deduplicated"] is False

    @pytest.mark.asyncio
    async def test_payload_bounded(self):
        r = await bus.emit("orgA", "x.y", "s", {"blob": "z" * 50000},
                           source="t")
        assert r["event"]["payload"].get("_truncated") is True

    @pytest.mark.asyncio
    async def test_emit_requires_type(self):
        with pytest.raises(ValueError):
            await bus.emit("orgA", "", "s")


# ── Poll / replay ───────────────────────────────────────────────────────────

class TestPoll:
    @pytest.mark.asyncio
    async def test_org_isolation_and_broadcast(self):
        await bus.emit("orgA", "soc.state_changed", "i1", {}, source="t")
        await bus.emit("orgB", "soc.state_changed", "i2", {}, source="t")
        await bus.emit("*", "feed.synced", "feeds", {}, source="t")
        ra = await bus.poll_events(ALICE)
        types_subj = {(e["org_id"], e["subject_id"]) for e in ra["events"]}
        assert ("orgA", "i1") in types_subj
        assert ("*", "feeds") in types_subj
        assert not any(e["org_id"] == "orgB" for e in ra["events"])
        rb = await bus.poll_events(BOB)
        assert any(e["org_id"] == "orgB" for e in rb["events"])
        assert not any(e["subject_id"] == "i1" for e in rb["events"])

    @pytest.mark.asyncio
    async def test_cursor_recovery_missed_events(self):
        await bus.emit("orgA", "a.b", "s1", {}, source="t",
                       dedup_window_s=0)
        first = await bus.poll_events(ALICE, limit=1)
        cur = first["next_cursor"]
        # "Disconnect": emit more events while away.
        await bus.emit("orgA", "a.b", "s2", {}, source="t",
                       dedup_window_s=0)
        await bus.emit("orgA", "a.b", "s3", {}, source="t",
                       dedup_window_s=0)
        # Reconnect with cursor → only missed events returned.
        second = await bus.poll_events(ALICE, cur["ts"], cur["event_id"])
        assert second["count"] == 2
        assert {e["subject_id"] for e in second["events"]} == {"s2", "s3"}
        # And nothing after that.
        third = await bus.poll_events(
            ALICE, second["next_cursor"]["ts"],
            second["next_cursor"]["event_id"])
        assert third["count"] == 0

    @pytest.mark.asyncio
    async def test_types_filter(self):
        await bus.emit("orgA", "soc.state_changed", "i1", {}, source="t")
        await bus.emit("orgA", "hunt.search_executed", "h1", {}, source="t")
        r = await bus.poll_events(ALICE, types=["hunt.search_executed"])
        assert r["count"] == 1
        assert r["events"][0]["type"] == "hunt.search_executed"


# ── Subscriptions & deliveries ──────────────────────────────────────────────

class TestSubscriptions:
    @pytest.mark.asyncio
    async def test_subscribe_list_unsubscribe(self):
        s = await bus.subscribe(ALICE, ["soc.state_changed"], "my feed")
        sid = s["subscription"]["sub_id"]
        lst = await bus.list_subscriptions(ALICE)
        assert lst["count"] == 1
        assert lst["subscriptions"][0]["types"] == ["soc.state_changed"]
        # orgB cannot see or delete it.
        assert (await bus.list_subscriptions(BOB))["count"] == 0
        with pytest.raises(LookupError):
            await bus.unsubscribe(BOB, sid)
        await bus.unsubscribe(ALICE, sid)
        assert (await bus.list_subscriptions(ALICE))["count"] == 0

    @pytest.mark.asyncio
    async def test_delivery_fanout_and_dispatch(self):
        await bus.subscribe(ALICE, ["soc.state_changed"])
        await bus.subscribe(BOB, ["*"])
        r = await bus.emit("orgA", "soc.state_changed", "i9", {},
                           source="t", dedup_window_s=0)
        # orgA sub gets a delivery; orgB sub does not (org-scoped event).
        assert r["deliveries"] == 1
        sub = (await bus.list_subscriptions(ALICE))["subscriptions"][0]
        st = await bus.delivery_status(ALICE, sub["sub_id"])
        assert st["by_status"] == {"pending": 1}
        # Subscriber live → dispatch delivers.
        await phase2_store.update_one(
            bus.SUBSCRIPTIONS, {"sub_id": sub["sub_id"]},
            {"$set": {"last_seen_at": time.time()}})
        d = await bus.dispatch_pending(sub["sub_id"], "orgA")
        assert d["delivered"] == 1
        st2 = await bus.delivery_status(ALICE, sub["sub_id"])
        assert st2["by_status"] == {"delivered": 1}

    @pytest.mark.asyncio
    async def test_dead_letter_after_attempts(self):
        s = await bus.subscribe(ALICE, ["*"])
        sid = s["subscription"]["sub_id"]
        await bus.emit("orgA", "x.y", "s", {}, source="t",
                       dedup_window_s=0)
        # Subscriber never seen → pending ages to dead.
        for _ in range(bus.MAX_DELIVERY_ATTEMPTS):
            # backdate created_at so TTL triggers on last attempt
            docs = await phase2_store.find_many(bus.DELIVERIES,
                                                {"sub_id": sid}, limit=5)
            for d in docs:
                await phase2_store.update_one(
                    bus.DELIVERIES, {"delivery_id": d["delivery_id"]},
                    {"$set": {"created_at": time.time() - 4000}})
            await bus.dispatch_pending(sid, "orgA")
        st = await bus.delivery_status(ALICE, sid)
        assert st["by_status"].get("dead", 0) >= 1

    @pytest.mark.asyncio
    async def test_broadcast_reaches_all_orgs(self):
        await bus.subscribe(ALICE, ["feed.synced"])
        await bus.subscribe(BOB, ["feed.synced"])
        r = await bus.emit("*", "feed.synced", "feeds", {}, source="t",
                           dedup_window_s=0)
        assert r["deliveries"] == 2


# ── Metrics ─────────────────────────────────────────────────────────────────

class TestMetrics:
    @pytest.mark.asyncio
    async def test_metrics_counters_and_latency(self):
        await bus.emit("orgA", "a.b", "s1", {}, source="t",
                       dedup_window_s=0)
        await bus.emit("orgA", "a.b", "s1", {}, source="t",
                       dedup_window_s=0)  # not deduped (window 0)
        m = await bus.metrics()
        assert m["counters"]["emitted"] >= 2
        assert "latency" in m
        assert m["latency"]["samples"] >= 1


# ── SSE stream ──────────────────────────────────────────────────────────────

class TestStream:
    @pytest.mark.asyncio
    async def test_stream_replay_then_tail(self, monkeypatch):
        monkeypatch.setattr(bus, "STREAM_POLL_INTERVAL", 0.05)
        monkeypatch.setattr(bus, "STREAM_HEARTBEAT", 0.2)
        await bus.emit("orgA", "soc.state_changed", "i1",
                       {"x": 1}, source="t", dedup_window_s=0)
        await bus.emit("orgA", "soc.state_changed", "i2",
                       {"x": 2}, source="t", dedup_window_s=0)
        agen = bus.stream_events(ALICE, types=["soc.state_changed"])
        frames = []
        # Pull frames until both replayed events arrive, then stop.
        for _ in range(10):
            frame = await agen.__anext__()
            frames.append(frame)
            if sum("event_id" in f for f in frames) >= 2:
                break
        await agen.aclose()
        assert len(frames) >= 2
        assert all(f.startswith("id: evt-") for f in frames[:2])
        assert "soc.state_changed" in frames[0]
        # Reconnect from cursor → no duplicates.
        last = frames[-1]
        eid = last.split("\n")[0].split(": ", 1)[1]
        # find the event's ts
        ev = await phase2_store.find_one(
            bus.EVENTS, {"event_id": eid})
        agen2 = bus.stream_events(ALICE, types=["soc.state_changed"],
                                  since_ts=ev["ts"], since_id=eid)
        # First yielded item should be heartbeat or nothing new — collect
        # briefly then close; assert no frame repeats eid.
        got = []
        try:
            for _ in range(3):
                got.append(await agen2.__anext__())
        except StopAsyncIteration:
            pass
        await agen2.aclose()
        assert all(eid not in g for g in got)


# ── Producer integration ────────────────────────────────────────────────────

class TestProducers:
    @pytest.mark.asyncio
    async def test_soc_incident_emits_platform_events(self):
        r = await soc.create_incident(
            {"username": "alice", "role": "analyst", "org_id": "orgA"},
            "Test incident", severity="high")
        iid = r["incident"]["incident_id"]
        await soc.transition(
            {"username": "alice", "role": "analyst", "org_id": "orgA"},
            iid, "triaged")
        events = await bus.poll_events(ALICE)
        types = {e["type"] for e in events["events"]}
        assert "soc.created" in types
        assert "soc.transition" in types
        assert all(e["org_id"] == "orgA" for e in events["events"])

    @pytest.mark.asyncio
    async def test_investigation_emits_created_and_high_risk(self):
        ctx = {"username": "alice", "org_id": "orgA"}
        await inv.record_investigation(
            ctx, "url", {"ensemble_score_percent": 92,
                         "ensemble_risk_level": "critical"},
            target="https://evil.example")
        events = await bus.poll_events(ALICE)
        types = {e["type"] for e in events["events"]}
        assert "investigation.created" in types
        assert "investigation.high_risk" in types

    @pytest.mark.asyncio
    async def test_investigation_low_risk_no_high_risk_event(self):
        ctx = {"username": "alice", "org_id": "orgA"}
        await inv.record_investigation(
            ctx, "url", {"ensemble_score_percent": 10,
                         "ensemble_risk_level": "low"},
            target="https://ok.example")
        events = await bus.poll_events(ALICE)
        types = {e["type"] for e in events["events"]}
        assert "investigation.created" in types
        assert "investigation.high_risk" not in types
