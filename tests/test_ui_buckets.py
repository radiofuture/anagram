"""Local UI bucket, source preset, and re-index routes (Plan 2).

Covers `GET /api/buckets`, `GET /api/items?bucket=...`, `GET /api/items/{ref}`,
`PUT /api/items/{ref}/bucket` (sticky override + TrustPolicy sync + `item.bucket`),
`POST/PATCH /api/sources` `bucket_preset` (including Gmail protection and enrich
re-queuing), and `POST /api/sources/reindex`. Fake models only; no network.
"""

from __future__ import annotations

import json

import pytest
from conftest import make_net
from sourcekit import browse, loopback_only  # noqa: F401 - fixture
from test_ui_api import ORIGIN as API_ORIGIN
from test_ui_api import join_via_ui, launched, ui_client
from test_ui_models_api import ORIGIN, UI

from anagram.local.api import BUCKET_IDS, TrustStore
from anagram.local.sources import FolderConnector
from anagram.local.sources import http as http_mod
from anagram.local.sources.fake_google import FakeGoogle
from anagram.local.trust.policy import PRIVATE as TRUST_PRIVATE


def _events(ui: UI, topic: str) -> list[dict]:
    return [d for t, d in ui.bus.seen if t == topic]


def _seed_mixed_folder(ui: UI, tmp_path, *, checkpoint: bool = False) -> tuple[str, object]:
    """Create a folder containing one item in each of the 4 buckets."""
    root = tmp_path / "workspace"
    files = {
        "notes/gel-results.md": "# Band shift of NbT7\n\nWe observed a shift in 3 runs.\n",
        "papers/2401.12345.md": "# Published study\n\narXiv:2401.12345\n\nAbstract: Prior work.\n",
        "interviews/participant-01.md": "# Interview notes\n\nPrivate interview transcript.\n",
        "admin/invoice.md": "# Lab supply invoice\n\nOrder 42 for pipettes.\n",
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    with ui.svc.session(index=True) as (client, idx):
        sid = idx.add_source(FolderConnector(root), label="workspace")
        idx.scan()
        if checkpoint:
            idx.streams.checkpoint(client, sid)
    return sid, root


@pytest.fixture
def ui(tmp_path, no_network):
    return UI(tmp_path).launch()


def test_buckets_overview_and_items_filtering_and_checkpoint_date(ui, tmp_path):
    _, root = _seed_mixed_folder(ui, tmp_path, checkpoint=True)

    overview = ui.call("GET", "/api/buckets")
    assert set(overview) == {"buckets", "reindex"}
    assert [b["id"] for b in overview["buckets"]] == list(BUCKET_IDS)
    counts = {b["id"]: b["count"] for b in overview["buckets"]}
    assert counts == {"own_work": 1, "reading": 1, "confidential": 1, "clutter": 1}
    for b in overview["buckets"]:
        assert b["label"] and b["description"]
    assert overview["reindex"]["pending"]["convert"] == 0
    assert overview["reindex"]["pending"]["enrich"] == 0
    assert overview["reindex"]["current_version"]
    assert str(root) not in json.dumps(overview)

    assert ui.call("GET", "/api/buckets?space=elsewhere", status=400)["error"]

    all_items = ui.call("GET", "/api/items")["items"]
    assert len(all_items) == 4
    for row in all_items:
        assert row["bucket"] in BUCKET_IDS
        assert row["bucket_by"] == "auto"
        assert row["bucket_reason"]
        if row["bucket"] == "own_work":
            assert row["checkpointed_at"] is not None
        else:
            assert row["checkpointed_at"] is None
        assert str(root) not in json.dumps(row)

    for bid in BUCKET_IDS:
        filtered = ui.call("GET", f"/api/items?bucket={bid}")["items"]
        assert len(filtered) == 1
        assert filtered[0]["bucket"] == bid
        detail = ui.call("GET", f"/api/items/{filtered[0]['ref']}")
        assert detail["bucket"] == bid
        assert detail["bucket_by"] == "auto"
        assert detail["bucket_reason"] == filtered[0]["bucket_reason"]
        assert detail["checkpointed_at"] == filtered[0]["checkpointed_at"]

    assert ui.call("GET", "/api/items?bucket=unknown", status=400)["error"]


def test_checkpointed_at_is_none_before_checkpoint(ui, tmp_path):
    _seed_mixed_folder(ui, tmp_path, checkpoint=False)
    items = ui.call("GET", "/api/items")["items"]
    assert len(items) == 4
    assert all(row["checkpointed_at"] is None for row in items)


def test_put_bucket_is_sticky_publishes_event_and_syncs_trust_policy(ui, tmp_path):
    sid, root = _seed_mixed_folder(ui, tmp_path, checkpoint=False)
    own_item = ui.call("GET", "/api/items?bucket=own_work")["items"][0]
    ref = own_item["ref"]

    # Move own_work -> confidential: sticky override + event + signed TrustPolicy item mark.
    updated = ui.call("PUT", f"/api/items/{ref}/bucket", {"bucket": "confidential"})
    assert updated["bucket"] == "confidential"
    assert updated["bucket_by"] == "person"
    assert updated["bucket_reason"] == "set by user"

    (ev,) = _events(ui, "item.bucket")
    assert ev["ref"] == ref and ev["bucket"] == "confidential" and ev["by"] == "person"

    with ui.svc.session(index=True) as (client, idx):
        row = idx.store.one(
            "SELECT source_id, key FROM item WHERE id = ?", (int(ref.split(":")[1]),)
        )
        trust = TrustStore(
            idx.store, client.device.subject, [client.device.device_key().public_bytes()]
        )
        pol = trust.current()
        assert pol.rev == 1
        assert pol.items[row["source_id"]][row["key"]] == TRUST_PRIVATE
        assert pol.item_tier(row["source_id"], row["key"], third_party=False) == TRUST_PRIVATE

    # A new version of the file + manual reindex must preserve the sticky override.
    (root / "notes/gel-results.md").write_text("# Band shift of NbT7\n\nSecond run confirmed.\n")
    with ui.svc.session(index=True) as (_, idx):
        idx.scan()
        idx.reindex(stage="enrich", source_id=sid)
        idx.jobs.run()
    after_scan = ui.call("GET", f"/api/items/{ref}")
    assert after_scan["bucket"] == "confidential" and after_scan["bucket_by"] == "person"

    # Move back to own_work: clears the TrustPolicy private mark and advances rev.
    restored = ui.call("PUT", f"/api/items/{ref}/bucket", {"bucket": "own_work"})
    assert restored["bucket"] == "own_work" and restored["bucket_by"] == "person"
    with ui.svc.session(index=True) as (client, idx):
        trust = TrustStore(
            idx.store, client.device.subject, [client.device.device_key().public_bytes()]
        )
        pol = trust.current()
        assert pol.rev == 2
        assert pol.items == {}

    # Error cases: invalid/missing bucket -> 400; unknown item -> 404.
    assert ui.call("PUT", f"/api/items/{ref}/bucket", {"bucket": "archive"}, status=400)["error"]
    assert ui.call("PUT", f"/api/items/{ref}/bucket", {}, status=400)["error"]
    assert ui.call("PUT", "/api/items/item:999999/bucket", {"bucket": "reading"}, status=404)[
        "error"
    ]


def test_put_bucket_still_succeeds_when_device_key_unavailable(ui, tmp_path, monkeypatch):
    _seed_mixed_folder(ui, tmp_path, checkpoint=False)
    own_item = ui.call("GET", "/api/items?bucket=own_work")["items"][0]

    def fail_key(self):
        raise KeyError("locked")

    from anagram.identity.app.device import Device

    monkeypatch.setattr(Device, "device_key", fail_key)
    got = ui.call("PUT", f"/api/items/{own_item['ref']}/bucket", {"bucket": "confidential"})
    assert got["bucket"] == "confidential" and got["bucket_by"] == "person"


def test_source_bucket_preset_add_patch_and_enrich_requeue(ui, tmp_path):
    notes = tmp_path / "reading-notes"
    notes.mkdir()
    (notes / "summary.md").write_text("# Summary\n\nNotes on a paper.\n")

    # Invalid preset on POST is rejected.
    bad = ui.call(
        "POST",
        "/api/sources",
        {"kind": "folder", "path": str(notes), "bucket_preset": "clutter"},
        status=400,
    )
    assert bad["code"] == "bad_bucket_preset"

    # Valid preset on POST applies immediately and shows in source row.
    added = ui.call(
        "POST",
        "/api/sources",
        {"kind": "folder", "path": str(notes), "bucket_preset": "reading"},
    )
    sid = added["sources"][0]

    listing = ui.call("GET", "/api/sources")
    assert set(listing) == {"helper", "last_refresh", "sources"}
    src_row = next(s for s in listing["sources"] if s["id"] == sid)
    assert src_row["bucket_preset"] == "reading"
    assert ui.call("GET", f"/api/sources/{sid}")["bucket_preset"] == "reading"

    items = ui.call("GET", "/api/items?bucket=reading")["items"]
    assert len(items) == 1 and items[0]["bucket_reason"] == "source preset: reading"

    # PATCH to confidential updates preset, reclassifies immediately, and queues fast enrich.
    patched = ui.call("PATCH", f"/api/sources/{sid}", {"bucket_preset": "confidential"})
    assert patched["bucket_preset"] == "confidential"

    overview = ui.call("GET", "/api/buckets")
    assert {b["id"]: b["count"] for b in overview["buckets"]}["confidential"] == 1
    assert overview["reindex"]["active"] is True
    assert overview["reindex"]["pending"]["enrich"] >= 1

    # Invalid preset on PATCH is rejected without changing stored preset.
    bad_patch = ui.call("PATCH", f"/api/sources/{sid}", {"bucket_preset": "bogus"}, status=400)
    assert bad_patch["code"] == "bad_bucket_preset"
    assert ui.call("GET", f"/api/sources/{sid}")["bucket_preset"] == "confidential"


def test_gmail_bucket_preset_cannot_force_out_of_confidential(tmp_path, monkeypatch, loopback_only):  # noqa: F811
    from anagram.local.sources.gmail import GmailConnector

    monkeypatch.setattr(GmailConnector, "rate", 1e9)
    net = make_net(tmp_path)
    svc, tc = ui_client(net, tmp_path / "me")
    launched(tc)
    join_via_ui(net, svc, tc, "0000-0002-1825-0097", "Test Member")

    fake = FakeGoogle()
    monkeypatch.setattr(http_mod, "default_http", lambda: fake)
    (svc.home / "oauth-clients.json").write_text(
        json.dumps({"google": {"client_id": fake.client_id, "client_secret": fake.client_secret}})
    )
    opened: list[str] = []
    svc.connections.open_browser = opened.append
    fake.gmail.add_message("Hello", "From a colleague.", sent=False)

    flow = tc.post("/api/accounts/connect", json={"kind": "gmail"}, headers=API_ORIGIN).json()
    browse(fake.authorize(flow["url"]))
    acct = None
    for _ in range(100):
        st = tc.get(f"/api/accounts/connect/{flow['flow']}").json()
        if st["state"] == "done":
            acct = st["account"]["id"]
            break
    assert acct is not None

    # POST with own_work or reading on Gmail is refused.
    for bad_preset in ("own_work", "reading"):
        r = tc.post(
            "/api/sources",
            json={
                "account": acct,
                "bucket_preset": bad_preset,
                "filter": {"mode": "all"},
                "kind": "gmail",
            },
            headers=API_ORIGIN,
        )
        assert r.status_code == 400 and r.json()["code"] == "bucket_preset_refused"

    # Adding Gmail with default or confidential succeeds, and PATCH refuses own_work/reading.
    r = tc.post(
        "/api/sources",
        json={"account": acct, "filter": {"mode": "all"}, "kind": "gmail"},
        headers=API_ORIGIN,
    )
    assert r.status_code == 200, r.text
    sid = r.json()["sources"][0]

    for bad_preset in ("own_work", "reading"):
        r = tc.patch(f"/api/sources/{sid}", json={"bucket_preset": bad_preset}, headers=API_ORIGIN)
        assert r.status_code == 400 and r.json()["code"] == "bucket_preset_refused"

    ok = tc.patch(f"/api/sources/{sid}", json={"bucket_preset": "confidential"}, headers=API_ORIGIN)
    assert ok.status_code == 200 and ok.json()["bucket_preset"] == "confidential"


def test_reindex_endpoint_and_boundary(tmp_path, no_network):
    ui = UI(tmp_path)
    # Boundary checks before launch (401) and after launch (403/421).
    assert ui.tc.request("POST", "/api/sources/reindex", json={}, headers=ORIGIN).status_code == 401
    ui.launch()
    assert (
        ui.tc.request(
            "POST", "/api/sources/reindex", json={}, headers={"Origin": "http://evil.example"}
        ).status_code
        == 403
    )
    assert (
        ui.tc.request(
            "POST",
            "/api/sources/reindex",
            json={},
            headers={**ORIGIN, "Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )
    assert (
        ui.tc.request(
            "POST", "/api/sources/reindex", json={}, headers={**ORIGIN, "Host": "evil.example"}
        ).status_code
        == 421
    )
    assert ui.tc.request("POST", "/api/sources/reindex", json={}).status_code == 403

    sid, _ = _seed_mixed_folder(ui, tmp_path, checkpoint=True)

    # Default stage is "enrich".
    out = ui.call("POST", "/api/sources/reindex", {})
    assert set(out) == {"queued", "stage", "status"}
    assert out["stage"] == "enrich"
    assert out["queued"] >= 1
    assert out["status"]["active"] is True
    assert out["status"]["pending"]["enrich"] >= 1

    # Stage "all" scoped to one source queues convert jobs without losing checkpoints.
    out_all = ui.call("POST", "/api/sources/reindex", {"stage": "all", "source_id": sid})
    assert out_all["stage"] == "all"
    assert out_all["queued"] == 4
    assert out_all["status"]["active"] is True

    # Invalid stage -> 400; unknown source -> 404.
    assert ui.call("POST", "/api/sources/reindex", {"stage": "drop"}, status=400)["code"] == (
        "bad_stage"
    )
    assert (
        ui.call("POST", "/api/sources/reindex", {"source_id": "f" * 32}, status=404)["code"]
        == "not_found"
    )
