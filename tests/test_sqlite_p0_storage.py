"""Tests for SQLite / SQLCipher P0 storage fixes:

1. Atomic encrypted SQLCipher `.backup()` snapshots under concurrent writers
   with zero plaintext temp files, plus `SourcesUI.refresh()` running
   `auto_sync()` outside `UIService.lock`.
2. SQLCipher WAL mode with zero plaintext in `.sqlite`/`-wal`/`-shm`,
   concurrent readers + writers, clean single-file close, `temp_store = MEMORY`
   parity in `localdb.py`, and `PRAGMA user_version` read-open fast paths that
   take zero write locks.
3. Role-based `cache_mb` sizing, persistent warm `UIService` / `anagram mcp`
   index connections, and lightweight persistent `SourceEventBridge` reads.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
import sqlcipher3
from conftest import make_net
from indexkit import KEY
from test_ui_api import join_via_ui, launched, ui_client

from anagram.core.errors import ClientError
from anagram.gateway import access
from anagram.identity.app.personal import (
    INDEX_DB_KEY_INFO,
    _sqlcipher_db_key,
    snapshot_file,
    snapshot_sqlcipher,
)
from anagram.local.index.local import LocalIndex
from anagram.local.index.store import USER_VERSION, IndexStore, IndexStoreError, db_key
from anagram.local.sources import FolderConnector, source_state
from anagram.local.vault import Vault
from anagram.network.groups.app.labcache import LabCache
from anagram.shell.cli import mcp as mcp_cli
from anagram.shell.client import Client
from anagram.shell.ui.bridge import BRIDGE_CACHE_MB, SourceEventBridge
from anagram.shell.ui.events import EventBus
from anagram.shell.ui.service import BACKGROUND_INDEX_CACHE_MB, UI_INDEX_CACHE_MB
from anagram.sim.plaintext_scan import FdWatch, scan, text_needles

pytestmark = pytest.mark.usefixtures("no_network")

CANARY = "qxcanarywalp0storage9917"


def _make_notes(folder: Path, text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "note.md").write_text(f"# Note\n\n{text}\n", encoding="utf-8")
    return folder


# ------------------------------------------------ P0 #2: WAL + zero write locks


def test_wal_mode_encrypts_wal_and_shm_and_closes_cleanly(tmp_path):
    notes = _make_notes(tmp_path / "notes", f"Secret finding {CANARY} at 2.4 A.")
    db = tmp_path / "store" / "index.sqlite"
    idx = LocalIndex(db, KEY)
    try:
        assert str(idx.store.one("PRAGMA journal_mode")[0]).lower() == "wal"
        assert idx.store.one("PRAGMA temp_store")[0] == 2
        assert idx.store.one("PRAGMA user_version")[0] == USER_VERSION
        idx.add_source(FolderConnector(notes))
        idx.scan()
        # Write inside an active WAL state so `-wal` holds live frames on disk.
        idx.store.set_meta("canary_probe", CANARY)
        wal = db.with_name(db.name + "-wal")
        shm = db.with_name(db.name + "-shm")
        assert wal.exists() and wal.stat().st_size > 0
        for sidecar in (db, wal, shm):
            if not sidecar.exists():
                continue
            raw = sidecar.read_bytes()
            assert CANARY.encode() not in raw, sidecar.name
            assert b"CREATE TABLE" not in raw, sidecar.name
            assert not raw.startswith(b"SQLite format 3"), sidecar.name
    finally:
        idx.close()

    # Closing the last connection checkpoints WAL and leaves a single file.
    assert sorted(p.name for p in db.parent.iterdir()) == ["index.sqlite"]
    assert scan([db.parent], text_needles([CANARY])) == []


def test_localdb_wal_and_temp_store_memory_parity(tmp_path):
    vault_path = tmp_path / "vault.sqlite"
    v = Vault(vault_path, KEY)
    try:
        assert str(v.db.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
        assert v.db.execute("PRAGMA temp_store").fetchone()[0] == 2
        assert v.db.execute("PRAGMA user_version").fetchone()[0] > 0
        v.create_ring(CANARY)
        wal = vault_path.with_name(vault_path.name + "-wal")
        if wal.exists():
            assert CANARY.encode() not in wal.read_bytes()
    finally:
        v.close()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vault.sqlite"]


def test_read_open_takes_zero_write_locks_while_writer_holds_begin_immediate(tmp_path):
    """Initialized IndexStore, LocalIndex, Vault, and LabCache must open and
    read without acquiring a write lock, even while another connection holds
    `BEGIN IMMEDIATE`."""
    # 1. IndexStore & LocalIndex
    db = tmp_path / "index.sqlite"
    s1 = IndexStore(db, KEY)
    s1.set_meta("hello", "world")
    uv_before = s1.one("PRAGMA user_version")[0]
    assert uv_before == USER_VERSION

    s1.x("BEGIN IMMEDIATE")
    try:
        s1.set_meta("in_flight", "uncommitted")
        # Opening a second IndexStore must NOT block or fail on a write lock.
        s2 = IndexStore(db, KEY, cache_mb=16)
        try:
            assert s2.one("PRAGMA user_version")[0] == uv_before
            assert s2.get_meta("hello") == "world"
            assert s2.get_meta("in_flight") is None  # snapshot isolation
        finally:
            s2.close()
    finally:
        s1.x("COMMIT")
        s1.close()

    # LocalIndex open after init also takes zero write locks.
    idx1 = LocalIndex(db, KEY)
    idx1.store.x("BEGIN IMMEDIATE")
    try:
        idx2 = LocalIndex(db, KEY, cache_mb=16)
        try:
            assert idx2.store.get_meta("in_flight") == "uncommitted"
        finally:
            idx2.close()
    finally:
        idx1.store.x("COMMIT")
        idx1.close()

    # 2. Vault
    vpath = tmp_path / "vault.sqlite"
    v1 = Vault(vpath, KEY)
    v1.kv_set("k", "v")
    v1.db.execute("BEGIN IMMEDIATE")
    try:
        v2 = Vault(vpath, KEY)
        try:
            assert v2.kv_get("k") == "v"
        finally:
            v2.close()
    finally:
        v1.db.execute("COMMIT")
        v1.close()

    # 3. LabCache
    from anagram.identity.app.keystore import MemoryKeystore

    ks = MemoryKeystore()
    lc1 = LabCache(tmp_path, ks, admission_check=None)
    lc1._db.execute("BEGIN IMMEDIATE")
    try:
        lc2 = LabCache(tmp_path, ks, admission_check=None)
        try:
            assert lc2.labs() == []
        finally:
            lc2.close()
    finally:
        lc1._db.execute("COMMIT")
        lc1.close()


def test_wal_concurrent_readers_and_writer_without_lock_errors(tmp_path):
    db = tmp_path / "concurrent.sqlite"
    init = IndexStore(db, KEY)
    init.set_meta("counter", 0)
    init.close()

    stop = threading.Event()
    errors: list[BaseException] = []
    reads_done = 0

    def writer() -> None:
        s = IndexStore(db, KEY, cache_mb=16)
        try:
            for i in range(1, 61):
                with s.transaction():
                    s.set_meta("counter", i)
                time.sleep(0.001)
        except BaseException as exc:
            errors.append(exc)
        finally:
            s.close()
            stop.set()

    def reader() -> None:
        nonlocal reads_done
        s = IndexStore(db, KEY, cache_mb=8, load_vec=False)
        try:
            last = 0
            while not stop.is_set():
                val = int(s.get_meta("counter") or 0)
                assert val >= last
                last = val
                reads_done += 1
        except BaseException as exc:
            errors.append(exc)
        finally:
            s.close()

    threads = [threading.Thread(target=writer)] + [
        threading.Thread(target=reader) for _ in range(3)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert errors == []
    assert reads_done > 0


# -------------------------------------------- P0 #1: Atomic encrypted snapshot


def test_snapshot_sqlcipher_under_concurrent_writer_and_zero_plaintext(tmp_path):
    assert _sqlcipher_db_key(KEY, INDEX_DB_KEY_INFO) == db_key(KEY)

    notes = _make_notes(tmp_path / "notes", f"Live snapshot {CANARY} assay.")
    store_dir = tmp_path / "store"
    db = store_dir / "index.sqlite"
    idx = LocalIndex(db, KEY)
    idx.add_source(FolderConnector(notes))
    idx.scan()
    idx.store.ensure_vec("test-vec", 4)
    idx.retrieval.upsert(1, [0.25, 0.5, 0.5, 0.66])
    idx.store.set_meta("seq", 0)

    stop = threading.Event()
    writer_errors: list[BaseException] = []

    def writer() -> None:
        w = IndexStore(db, KEY, cache_mb=16)
        try:
            n = 0
            while not stop.is_set() and n < 80:
                n += 1
                with w.transaction():
                    w.set_meta("seq", n)
                    w.set_meta(f"k_{n}", f"{CANARY}_{n}")
                time.sleep(0.002)
        except BaseException as exc:
            writer_errors.append(exc)
        finally:
            w.close()

    wt = threading.Thread(target=writer)
    wt.start()
    needles = text_needles([CANARY])
    snapshots: list[bytes] = []
    try:
        with FdWatch(needles, allowed=[store_dir, tmp_path / "notes"]) as watch:
            for _ in range(5):
                snap = snapshot_sqlcipher(db, KEY)
                assert snap is not None
                snapshots.append(snap)
                time.sleep(0.005)
        assert watch.plaintext() == []
    finally:
        stop.set()
        wt.join(timeout=20)
        idx.close()

    assert writer_errors == []
    # No leftover `.snapshot-*` directories or temp files.
    assert sorted(p.name for p in store_dir.iterdir()) == ["index.sqlite"]

    for i, snap in enumerate(snapshots):
        assert not snap.startswith(b"SQLite format 3")
        assert CANARY.encode() not in snap
        restored = tmp_path / f"restored_{i}.sqlite"
        restored.write_bytes(snap)
        check = LocalIndex(restored, KEY, cache_mb=16)
        try:
            assert check.store.one("PRAGMA integrity_check")[0] == "ok"
            assert check.search(CANARY)
            assert check.retrieval.count() == 1
            assert isinstance(check.store.get_meta("seq"), int)
        finally:
            check.close()
        with pytest.raises(IndexStoreError):
            IndexStore(restored, b"\x99" * 32)

    # Wrong key or corrupt DB raises ClientError; never falls back to raw read_bytes().
    with pytest.raises(ClientError, match="cannot snapshot"):
        snapshot_file(db, key=b"\x99" * 32)
    with pytest.raises(ClientError, match="32 bytes"):
        snapshot_file(db, key=b"short")
    assert snapshot_file(tmp_path / "absent.sqlite", key=KEY) is None


def test_sources_refresh_runs_auto_sync_outside_ui_lock(tmp_path, monkeypatch):
    net = make_net(tmp_path)
    svc, tc = ui_client(net, tmp_path / "me")
    launched(tc)
    join_via_ui(net, svc, tc, "0000-0002-1825-0097", "Lock Tester")
    notes = _make_notes(tmp_path / "lab", "Data for checkpoint sync.")

    from anagram.identity.app.personal import PersonalStore

    lock_was_free: list[bool] = []
    real_auto_sync = PersonalStore.auto_sync

    def spy_auto_sync(self_ps):
        # Probe from another thread: if the calling thread held svc.lock,
        # acquiring svc.lock(blocking=False) from a second thread fails.
        acquired = []

        def probe():
            got = svc.lock.acquire(blocking=False)
            if got:
                svc.lock.release()
            acquired.append(got)

        t = threading.Thread(target=probe)
        t.start()
        t.join(timeout=5)
        lock_was_free.append(bool(acquired and acquired[0]))
        return real_auto_sync(self_ps)

    monkeypatch.setattr(PersonalStore, "auto_sync", spy_auto_sync)
    try:
        out = svc.sources.add({"kind": "folder", "path": str(notes)}, refresh=True)
        assert out["refresh"]["stamped"] == 1
        assert lock_was_free == [True]
    finally:
        svc.close()


# ----------------------------------------- P0 #2 & #3: cache_mb & warm sessions


def test_role_based_cache_mb_sizing(tmp_path):
    db = tmp_path / "cache.sqlite"
    with pytest.raises(IndexStoreError):
        IndexStore(db, KEY, cache_mb=0)

    s16 = IndexStore(db, KEY, cache_mb=16)
    try:
        assert s16.one("PRAGMA cache_size")[0] == -16 * 1024
    finally:
        s16.close()

    s8 = IndexStore(db, KEY, cache_mb=8, load_vec=False)
    try:
        assert s8.one("PRAGMA cache_size")[0] == -8 * 1024
        assert s8.vec is False
    finally:
        s8.close()

    idx256 = LocalIndex(db, KEY, cache_mb=256)
    try:
        assert idx256.store.one("PRAGMA cache_size")[0] == -256 * 1024
    finally:
        idx256.close()


def test_ui_service_warm_index_reuse_invalidation_and_close(tmp_path):
    net = make_net(tmp_path)
    svc, tc = ui_client(net, tmp_path / "me")
    launched(tc)
    join_via_ui(net, svc, tc, "0000-0002-1825-0097", "Warm Tester")

    # Consecutive sessions reuse the same warm LocalIndex + IndexStore with UI cache size.
    with svc.session(index=True) as (_, idx1):
        store1 = idx1.store
        assert store1.one("PRAGMA cache_size")[0] == -UI_INDEX_CACHE_MB * 1024
        store1.set_meta("warm_check", 1)

    with svc.session(index=True) as (_, idx2):
        assert idx2 is idx1
        assert idx2.store is store1
        assert idx2.store.get_meta("warm_check") == 1

    # Serialized cross-thread reuse works without ProgrammingError.
    cross_same: list[bool] = []

    def other_thread() -> None:
        with svc.session(index=True) as (_, idx3):
            cross_same.append(idx3 is idx1 and idx3.store.get_meta("warm_check") == 1)

    t = threading.Thread(target=other_thread)
    t.start()
    t.join(timeout=5)
    assert cross_same == [True]

    # Background open_client uses BACKGROUND_INDEX_CACHE_MB and its writes are
    # visible immediately to the warm UI connection via WAL.
    with svc.open_client(index=True) as (_, bg_idx):
        assert bg_idx is not idx1
        assert bg_idx.store.one("PRAGMA cache_size")[0] == -BACKGROUND_INDEX_CACHE_MB * 1024
        bg_idx.store.set_meta("from_bg", "yes")

    with svc.session(index=True) as (_, idx4):
        assert idx4 is idx1
        assert idx4.store.get_meta("from_bg") == "yes"

    # Changing svc.embedder invalidates and opens a fresh LocalIndex.
    svc.embedder = object()  # type: ignore[assignment]
    with svc.session(index=True) as (_, idx5):
        assert idx5 is not idx1
        assert idx5.store.get_meta("from_bg") == "yes"

    # Closing UIService closes the warm index and cleans up WAL sidecars.
    svc.close()
    assert not (svc.home / "index.sqlite-wal").exists()
    assert not (svc.home / "index.sqlite-shm").exists()
    with pytest.raises(sqlcipher3.ProgrammingError):
        idx5.store.one("SELECT 1")

    # Subsequent session cleanly opens a fresh warm connection.
    with svc.session(index=True) as (_, idx6):
        assert idx6 is not idx5
        assert idx6.store.get_meta("from_bg") == "yes"
    svc.close()


def test_source_event_bridge_reuses_lightweight_store_and_closes_when_idle(tmp_path):
    net = make_net(tmp_path)
    svc, tc = ui_client(net, tmp_path / "me")
    launched(tc)
    join_via_ui(net, svc, tc, "0000-0002-1825-0097", "Bridge Tester")
    try:
        # Ensure index.sqlite exists.
        with svc.session(index=True) as (_, idx):
            pub = source_state.publisher(idx.store)
            pub("source.added", {"source": {"id": "src-1"}})

        bus = EventBus()
        bridge = SourceEventBridge(svc, bus)
        bridge.tick()
        assert bridge._store is None  # no subscriber: no open connection

        sub = bus.subscribe()
        bridge.tick()
        first_store = bridge._store
        assert first_store is not None
        assert first_store.one("PRAGMA cache_size")[0] == -BRIDGE_CACHE_MB * 1024
        assert first_store.vec is False

        with svc.session(index=True) as (_, idx):
            source_state.publisher(idx.store)("source.progress", {"id": "src-1", "done": 1})

        bridge.tick()
        assert bridge._store is first_store  # reused same lightweight connection!

        # Closing all subscribers releases the bridge connection on next tick.
        sub.close()
        bridge.tick()
        assert bridge._store is None
    finally:
        svc.close()


def test_mcp_warm_session_reuses_index_and_sees_external_consent_revocation(tmp_path):
    net = make_net(tmp_path)
    home = tmp_path / "mcp-home"
    r = net.join(home, "fake-mcp", "MCP Person")
    c = r.client
    notes = _make_notes(tmp_path / "notes", f"Protocol {CANARY} details.")
    idx = LocalIndex.for_client(c)
    idx.add_source(FolderConnector(notes))
    idx.scan()
    grant = access.add(idx, "Claude Desktop", ["private"], "2026-11-16T10:00:00Z")
    idx.close()
    c.close()

    sess = mcp_cli._session(home)
    try:
        with sess() as (_, m1):
            assert m1.store.one("PRAGMA cache_size")[0] == -mcp_cli.MCP_INDEX_CACHE_MB * 1024
            assert access.find(m1, grant.id).revoked_at is None
        with sess() as (_, m2):
            assert m2 is m1  # warm connection reused!

        # Revoke externally (simulating the UI process) while MCP session stays warm.
        ext_client = Client(home)
        ext_idx = LocalIndex.for_client(ext_client)
        try:
            access.revoke(ext_idx, grant.id, "2026-11-16T11:00:00Z")
        finally:
            ext_idx.close()
            ext_client.close()

        # Next MCP call immediately sees revocation on the warm WAL connection.
        with sess() as (_, m3):
            assert m3 is m1
            assert access.find(m3, grant.id).revoked_at == "2026-11-16T11:00:00Z"
    finally:
        sess.close()

    assert not (home / "index.sqlite-wal").exists()
    assert not (home / "index.sqlite-shm").exists()
