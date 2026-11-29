"""Versioned auto-reindex, targeted convert upgrades, manual reindex, and CLI rebuild."""

from __future__ import annotations

import io
import zipfile

import pytest
from indexkit import KEY

from anagram.core.version import VERSION
from anagram.local.index import jobs, versioning
from anagram.local.index.local import LocalIndex
from anagram.local.index.media import PPTX
from anagram.local.sources import FolderConnector
from anagram.local.sources import source_state as ss
from anagram.local.understanding import buckets, kinds, understand
from anagram.shell.cli import index as cli_index
from anagram.shell.client import Client

pytestmark = pytest.mark.usefixtures("no_network")


def _make_pptx(title: str, body: str) -> bytes:
    from pptx import Presentation

    prs = Presentation()
    s = prs.slides.add_slide(prs.slide_layouts[1])
    s.shapes.title.text = title
    s.placeholders[1].text = body
    buf = io.BytesIO()
    prs.save(buf)
    return buf.getvalue()


def test_empty_db_fast_stamps_with_zero_jobs_and_no_reindex_status(tmp_path):
    db = tmp_path / "i.sqlite"
    idx = LocalIndex(db, KEY)
    try:
        assert idx.store.get_meta(versioning.META_APP_VERSION) == VERSION
        assert idx.store.get_meta(versioning.META_CONVERT_EPOCH) == versioning.CONVERT_EPOCH
        assert idx.store.get_meta(versioning.META_ENRICH_EPOCH) == versioning.ENRICH_EPOCH
        assert idx.store.get_meta(versioning.META_UNDERSTAND_EPOCH) == versioning.UNDERSTAND_EPOCH
        assert jobs.counts(idx.store) == {}
        assert idx.get_status(versioning.STATUS_KEY) is None
        st = idx.reindex_status()
        assert st["app_version"] == VERSION
        assert st["active"] is False
        assert st["last"] is None
    finally:
        idx.close()

    # Reopening an already-current DB is a read-only no-op.
    idx2 = LocalIndex(db, KEY)
    try:
        assert jobs.counts(idx2.store) == {}
        assert idx2.get_status(versioning.STATUS_KEY) is None
    finally:
        idx2.close()


def test_enrich_epoch_upgrade_requeues_enrich_only_and_preserves_evidence_and_overrides(
    tmp_path, monkeypatch
):
    client = Client.init(tmp_path / "home")
    root = tmp_path / "lab"
    root.mkdir()
    (root / "notes.md").write_text("# Lab note\n\nWe measured binding affinity at 12 nM.\n")
    idx = LocalIndex.for_client(client)
    sid = idx.add_source(FolderConnector(root))
    idx.scan()

    # Create checkpoint, finding_ref, kind_override, bucket_override, and record opening.
    ckpt = idx.streams.checkpoint(client, sid)
    assert ckpt is not None
    opening_before = idx.store.one("SELECT opening FROM version")[0]
    ckpt_before = idx.store.one("SELECT bundle FROM checkpoint")[0]
    idx.record_finding("ff" * 32, [(sid, "notes.md")])
    item_id = int(idx.item_ref(sid, "notes.md")[5:])
    kinds.set_override(idx, item_id, "finding")
    buckets.set_bucket_override(idx, item_id, "confidential")
    idx.close()

    # Simulate an app upgrade that bumps ENRICH_EPOCH only.
    monkeypatch.setattr(versioning, "ENRICH_EPOCH", versioning.ENRICH_EPOCH + 1)
    idx2 = LocalIndex.for_client(client)
    try:
        c = jobs.counts(idx2.store)
        assert c.get(jobs.ENRICH) == {jobs.QUEUED: 1}
        assert c.get(jobs.CONVERT) == {jobs.DONE: 1}  # convert NOT re-queued
        assert idx2.store.get_meta(versioning.META_ENRICH_EPOCH) == versioning.ENRICH_EPOCH
        st = idx2.reindex_status()
        assert st["active"] is True
        assert st["last"]["reason"] == "upgrade"
        assert st["last"]["queued"] == {"convert": 0, "enrich": 1, "understand": 0}

        # Evidence openings, checkpoints, finding_ref, and overrides are untouched.
        assert idx2.store.one("SELECT opening FROM version")[0] == opening_before
        assert idx2.store.one("SELECT bundle FROM checkpoint")[0] == ckpt_before
        assert idx2.store.one("SELECT count(*) FROM finding_ref")[0] == 1
        vid = idx2.current_version(sid, "notes.md")["id"]
        assert kinds.kind_of(idx2, vid).kind == "finding"
        assert kinds.kind_of(idx2, vid).by == "person"
        assert buckets.bucket_of(idx2, vid).bucket == "confidential"
        assert buckets.bucket_of(idx2, vid).by == "person"

        # Running jobs completes enrich; reopening again is idempotent (no new jobs).
        assert idx2.jobs.run().done == 1
    finally:
        idx2.close()

    idx3 = LocalIndex.for_client(client)
    try:
        assert jobs.counts(idx3.store).get(jobs.ENRICH) == {jobs.DONE: 1}
    finally:
        idx3.close()


def test_convert_epoch_targeted_media_types_and_cloud_blob_guard(tmp_path, monkeypatch):
    root = tmp_path / "lab"
    root.mkdir()
    (root / "deck.pptx").write_bytes(_make_pptx("Title", "Slide body"))
    (root / "notes.md").write_text("# Notes\n\nRegular markdown note.\n")
    (root / "cloud.pptx").write_bytes(_make_pptx("Cloud", "Refetchable slide"))
    db = tmp_path / "i.sqlite"
    idx = LocalIndex(db, KEY)
    sid = idx.add_source(FolderConnector(root))
    idx.scan()
    # Simulate a cloud-refetchable version whose blob was evicted (`blob IS NULL AND path IS NULL`).
    cloud_vid = idx.current_version(sid, "cloud.pptx")["id"]
    cloud_item = idx.store.one("SELECT item_id FROM version WHERE id = ?", (cloud_vid,))[0]
    idx.store.x("UPDATE version SET blob = NULL WHERE id = ?", (cloud_vid,))
    idx.store.x("UPDATE item SET path = NULL WHERE id = ?", (cloud_item,))
    idx.close()

    # Bump CONVERT_EPOCH targeted strictly to PPTX.
    target_epoch = versioning.CONVERT_EPOCH + 1
    monkeypatch.setattr(versioning, "CONVERT_EPOCH", target_epoch)
    monkeypatch.setattr(versioning, "CONVERT_EPOCH_MEDIA_TYPES", {target_epoch: frozenset({PPTX})})

    idx2 = LocalIndex(db, KEY)
    try:
        queued_keys = {
            r[0]
            for r in idx2.store.q(
                "SELECT i.key FROM job j JOIN version v ON v.id = j.version_id"
                " JOIN item i ON i.id = v.item_id"
                " WHERE j.stage = 'convert' AND j.state = 'queued'"
            )
        }
        # Only local deck.pptx queued: notes.md filtered out by media_type,
        # cloud.pptx skipped by cloud-blob guard during auto-upgrade.
        assert queued_keys == {"deck.pptx"}

        # Manual `reindex(stage="convert")` DOES include cloud-refetchable versions.
        res = idx2.reindex(stage="convert", media_types=[PPTX])
        assert res["queued"]["convert"] == 2
        queued_manual = {
            r[0]
            for r in idx2.store.q(
                "SELECT i.key FROM job j JOIN version v ON v.id = j.version_id"
                " JOIN item i ON i.id = v.item_id"
                " WHERE j.stage = 'convert' AND j.state = 'queued'"
            )
        }
        assert queued_manual == {"deck.pptx", "cloud.pptx"}
    finally:
        idx2.close()


def test_understand_epoch_upgrade_and_skips_removing_or_overridden(tmp_path, monkeypatch):
    root = tmp_path / "lab"
    root.mkdir()
    prose = "# Result\n\n" + "Detailed experiment prose for understanding stage. " * 8
    (root / "a.md").write_text(prose)
    (root / "b.md").write_text(prose)
    root2 = tmp_path / "removing"
    root2.mkdir()
    (root2 / "c.md").write_text(prose)

    db = tmp_path / "i.sqlite"
    idx = LocalIndex(db, KEY)
    sid1 = idx.add_source(FolderConnector(root))
    sid2 = idx.add_source(FolderConnector(root2))
    idx.scan()
    # Mark existing understand jobs done, override b.md, mark sid2 removing.
    idx.store.x("UPDATE job SET state = 'done' WHERE stage = 'understand'")
    b_item = int(idx.item_ref(sid1, "b.md")[5:])
    kinds.set_override(idx, b_item, "note")
    ss.set_status(idx.store, sid2, ss.REMOVING, now=1.0)
    idx.close()

    monkeypatch.setattr(versioning, "UNDERSTAND_EPOCH", versioning.UNDERSTAND_EPOCH + 1)
    idx2 = LocalIndex(db, KEY)
    try:
        queued_u = {
            r[0]
            for r in idx2.store.q(
                "SELECT i.key FROM job j JOIN version v ON v.id = j.version_id"
                " JOIN item i ON i.id = v.item_id"
                " WHERE j.stage = 'understand' AND j.state = 'queued'"
            )
        }
        assert queued_u == {"a.md"}
    finally:
        idx2.close()


def test_manual_reindex_validation_and_cli_rebuild(tmp_path, capsys):
    home = tmp_path / "home"
    Client.init(home)
    root = tmp_path / "lab"
    root.mkdir()
    (root / "note.md").write_text("# Note\n\n" + "Detailed lab note prose. " * 12)

    assert cli_index.main(["--home", str(home), "add-folder", str(root)]) == 0
    assert cli_index.main(["--home", str(home), "scan"]) == 0
    capsys.readouterr()

    assert cli_index.main(["--home", str(home), "rebuild", "--stage", "enrich", "--run"]) == 0
    out = capsys.readouterr().out
    assert "queued 1 jobs" in out and "enrich=1" in out and "done=1" in out

    # Validation errors on LocalIndex.reindex
    client = Client(home)
    idx = LocalIndex.for_client(client)
    try:
        with pytest.raises(ValueError, match="unknown stage"):
            idx.reindex(stage="bogus")
        with pytest.raises(KeyError):
            idx.reindex(source_id="0" * 32)
        assert understand.counts(idx)["waiting"] >= 1
    finally:
        idx.close()


def test_make_pptx_helper_is_valid_zip():
    raw = _make_pptx("T", "B")
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        assert "ppt/presentation.xml" in zf.namelist()
