"""One enclave instance as a process (`anagram enclave serve --profile simulated|gcp-cs`).

    POST /v1/relay/{uploads,known,answers}, GET /v1/relay/receipts/{d},
    GET  /v1/relay/slots/{day}, GET /v1/attestation     the relay API (node -> enclave)
    POST /v1/handoff/standby        {"document"} -> {"message"}      a standby asks the writer (5.3)
    POST /v1/handoff/finish         {"ready"}                        the writer adds the holder
    POST /v1/handoff/upgrade        {"document", "release"} -> {"message"}  successor asks writer
    POST /v1/handoff/upgrade/ready  {"ready"} -> {"retired", "next_writer"} writer hands off & retires
    GET  /healthz                   {"status", "role", "instance_id", "line_id", "counter", "cosigned"}

`EnclaveHost` is the untrusted operator code around one `EnclaveInstance`:
the disk for sealed snapshots (`DiskSnapshots`), the log and the control
feed over HTTP, the timer, and the sealed record of the instance
(`sealed_record`, sealed with the host's platform key) so that a restart
of the process goes on from the latest cosigned epoch (spec/enclave-trust.md
6.2). The relay API is the front end of 3.7 for this instance: when this
instance is not the writer it answers `503` (or `404` for a receipt), and
the node tries its next enclave URL.

A standby (`--standby-of URL`) logs its instance key, then asks the writer
for the state key: the writer checks the standby's attestation document
(same release, logged, rules 1 to 9) and seals the key to its intake key.
After a failover entry names it, the standby loads the latest epoch and
writes.

Every call into the instance holds one lock: the instance is not thread
safe, and the tick and the requests share it. No route runs on the event
loop with that lock or with I/O: the relay routes and the handoff routes
run in worker threads, and `/healthz` reads a copy of the health that the
host makes under the lock, so a slow log does not stop `/healthz`. The
tick reads the new log entries before it takes the lock, and a standby
asks the writer over HTTP without the lock.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import AsyncIterator, Callable, Iterator, MutableMapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx
from fastapi import Body, FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import aead
from anagram.core.crypto.signing import SigningKey
from anagram.core.files import atomic_write
from anagram.network.formats.strict import Refused
from anagram.network.matching.enclave.archive import BLOB_KEY
from anagram.network.matching.enclave.funnel import ComputedSweep, EngineFactory, SweepPlan
from anagram.network.matching.enclave.http import FrontEnd, relay_router
from anagram.network.matching.enclave.instance import RENEW_COOLDOWN, EnclaveInstance
from anagram.network.matching.enclave.ledger import cut
from anagram.network.matching.enclave.real_engines import engines_from_env
from anagram.network.matching.enclave.state import Host, Release, Role
from anagram.network.matching.hosting.clients import (
    IDENTITY_HEADERS,
    MAX_HANDOFF_RESPONSE_BYTES,
    HttpFeed,
    HttpLog,
    read_bounded_response,
)
from anagram.network.matching.hosting.gce_config import parse_strict_json
from anagram.network.matching.hosting.runtime import Ticker, event
from anagram.network.matching.hosting.tools.operator import ReleaseFile
from anagram.network.matching.trust.lines import line_writer
from anagram.network.matching.trust.platform import Platform
from anagram.network.matching.trust.profiles.simulated import PROFILE, SimulatedPlatform
from anagram.network.matching.trust.roots import Roots

TICK_SECONDS = 2.0
SWEEP_FAIL_COOLDOWN = 30  # minimum seconds before respawning a failing background sweep
MAX_UPGRADE_REQUEST_BYTES = 256 * 1024
MAX_UPGRADE_READY_BYTES = 64 * 1024
PREJUDGE_INTERVAL = 300  # minimum seconds between background pre-judge passes
RECORD_AAD = b"anagram/v1/enclave/simulated-record"
log = logging.getLogger("anagram.services.enclave")


class DiskSnapshots(MutableMapping[int, bytes]):
    """Sealed snapshots on the host disk, one file for each counter.
    `atomic_write`: a crash leaves the old snapshot or the new one, never
    half of one."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, counter: int) -> Path:
        return self.dir / f"{int(counter):012d}.snapshot"

    def __getitem__(self, counter: int) -> bytes:
        try:
            return self._path(counter).read_bytes()
        except FileNotFoundError:
            raise KeyError(counter) from None

    def __setitem__(self, counter: int, data: bytes) -> None:
        atomic_write(self._path(counter), data)

    def __delitem__(self, counter: int) -> None:
        try:
            self._path(counter).unlink()
        except FileNotFoundError:
            raise KeyError(counter) from None

    def __iter__(self) -> Iterator[int]:
        return iter(sorted(int(p.stem) for p in self.dir.glob("*.snapshot")))

    def __len__(self) -> int:
        return sum(1 for _ in self.dir.glob("*.snapshot"))


class DiskBlobs(MutableMapping[str, bytes]):
    """Sealed Tier-2 archive blobs on the host disk, one immutable file per
    `(archive_id, seq)` under `<snapshots>/blobs`. Filenames contain only the
    random 16-byte hex `archive_id` and 12-digit sequence number (zero subject
    key traces on untrusted disk)."""

    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        if not BLOB_KEY.match(key):
            raise KeyError(key)
        return self.dir / f"{key}.blob"

    def __getitem__(self, key: str) -> bytes:
        try:
            return self._path(key).read_bytes()
        except FileNotFoundError:
            raise KeyError(key) from None

    def __setitem__(self, key: str, data: bytes) -> None:
        atomic_write(self._path(key), data)

    def __delitem__(self, key: str) -> None:
        try:
            self._path(key).unlink()
        except FileNotFoundError:
            raise KeyError(key) from None

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(p.stem for p in self.dir.glob("*.blob") if BLOB_KEY.match(p.stem)))

    def __len__(self) -> int:
        return sum(1 for p in self.dir.glob("*.blob") if BLOB_KEY.match(p.stem))


class RecordSeal(Protocol):
    """Where the host keeps the instance's sealed record."""

    def read(self) -> JsonObject | None: ...

    def write(self, record: JsonObject) -> None: ...


class EphemeralSeal:
    """In-RAM record holder for real confidential VMs (`gcp-cs`, etc.).

    Keeps all private keys strictly inside encrypted VM RAM: never creates
    `platform.key` or writes `instance.sealed` on disk.
    """

    def __init__(self) -> None:
        self._last: bytes | None = None

    def read(self) -> JsonObject | None:
        if self._last is None:
            return None
        record: JsonObject = json.loads(self._last)
        return record

    def write(self, record: JsonObject) -> None:
        self._last = canonical_json(record)

    def clear(self) -> None:
        """Drop the in-RAM serialized copy of the instance record."""
        self._last = None


class SealedFile:
    """The simulated platform's sealing: the record, encrypted with a key
    in the host's state directory. A TEE would seal it to its measurement;
    here anyone with the directory can open it (the profile protects
    nothing).

    `write` seals and writes only a record that differs from the last one:
    the host saves after each tick (every 2 s), and most ticks change
    nothing in the record."""

    def __init__(self, directory: Path) -> None:
        self.path = directory / "instance.sealed"
        key_path = directory / "platform.key"
        if not key_path.exists():
            atomic_write(key_path, aead.new_key())
        self.key = key_path.read_bytes()
        self._last: bytes | None = None  # the canonical form of the record on disk

    def read(self) -> JsonObject | None:
        if not self.path.exists():
            return None
        raw = self.path.read_bytes()
        plain = aead.open_sealed(self.key, raw[:12], raw[12:], RECORD_AAD)
        record: JsonObject = json.loads(plain)  # written by `write`, sealed with the platform key
        self._last = canonical_json(record)
        return record

    def write(self, record: JsonObject) -> None:
        plain = canonical_json(record)
        if plain == self._last:
            return
        nonce, ct = aead.seal(self.key, plain, RECORD_AAD)
        atomic_write(self.path, nonce + ct)
        self._last = plain


class LockedFront(FrontEnd):
    """The front end of one instance, with the host lock on each call."""

    def __init__(
        self, release: Release, instances: list[EnclaveInstance], lock: threading.RLock
    ) -> None:
        super().__init__(release, instances)
        self.lock = lock

    def post(self, name: str, body: bytes, headers: dict[str, str]) -> None:
        with self.lock:
            super().post(name, body, headers)

    def receipt(self, digest: str, headers: dict[str, str]) -> bytes:
        with self.lock:
            return super().receipt(digest, headers)

    def slots(self, day: int, headers: dict[str, str]) -> bytes:
        with self.lock:
            return super().slots(day, headers)

    def attestation(self, headers: dict[str, str]) -> JsonObject:
        with self.lock:
            return super().attestation(headers)


def _resolve_platform_and_seal(
    state_dir: Path,
    release: ReleaseFile,
    roots: Roots,
    dev_root: SigningKey | None,
    platform: Platform | None,
    seal: RecordSeal | None,
) -> tuple[Platform, RecordSeal]:
    if platform is not None and dev_root is not None:
        raise ValueError("specify either platform or dev_root, not both")
    if platform is None:
        if dev_root is None:
            raise ValueError("simulated profile requires dev_root when platform is omitted")
        if PROFILE not in release.release["profiles"]:
            raise ValueError(f"release does not include profile {PROFILE!r}")
        reference = release.release["profiles"][PROFILE]["reference"]
        resolved_platform: Platform = SimulatedPlatform(dev_root, reference)
    else:
        resolved_platform = platform
        if resolved_platform.profile not in release.release["profiles"]:
            raise ValueError(f"release does not include profile {resolved_platform.profile!r}")
    if resolved_platform.profile != PROFILE:
        if roots.dev_root is not None:
            raise ValueError("non-simulated profile forbids roots.dev_root")
        if isinstance(seal, SealedFile):
            raise ValueError("non-simulated profile forbids SealedFile on untrusted disk")
    if seal is not None:
        resolved_seal = seal
    elif resolved_platform.profile == PROFILE:
        state_dir.mkdir(parents=True, exist_ok=True)
        resolved_seal = SealedFile(state_dir)
    else:
        resolved_seal = EphemeralSeal()
    return resolved_platform, resolved_seal


def _resolve_storage(
    snapshots: Path | None,
    disk: MutableMapping[int, bytes] | None,
    blobs: MutableMapping[str, bytes] | None,
) -> tuple[MutableMapping[int, bytes], MutableMapping[str, bytes]]:
    if disk is None:
        if snapshots is None:
            raise ValueError("snapshots path is required when disk is omitted")
        resolved_disk: MutableMapping[int, bytes] = DiskSnapshots(snapshots)
    else:
        resolved_disk = disk
    if blobs is None:
        if snapshots is None:
            raise ValueError("snapshots path is required when blobs is omitted")
        resolved_blobs: MutableMapping[str, bytes] = DiskBlobs(snapshots / "blobs")
    else:
        resolved_blobs = blobs
    return resolved_disk, resolved_blobs


@dataclass
class EnclaveHost:
    instance: EnclaveInstance
    sealed: RecordSeal
    standby_of: httpx.Client | None = None  # the writer, for a standby
    upgrade_from: httpx.Client | None = None  # the old writer, for a rolling upgrade successor
    lock: threading.RLock = field(default_factory=threading.RLock)
    # What `close` closes: the HTTP clients of the log and the control feed.
    closers: list[Callable[[], None]] = field(default_factory=list)
    first_line: bool = False
    front: LockedFront = field(init=False)
    _role: str = field(init=False, default="")
    _health: JsonObject = field(init=False, default_factory=dict)
    _last_cold_boot_attempt: int | None = field(default=None, init=False, repr=False)
    _pending_upgrade_ready: JsonObject | None = field(default=None, init=False, repr=False)
    _sweep_in_flight: bool = field(default=False, init=False, repr=False)
    _sweep_thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _sweep_cancel: threading.Event = field(default_factory=threading.Event, init=False, repr=False)
    _sweep_ledger_ref: object | None = field(default=None, init=False, repr=False)
    _sweep_state_gen: int | None = field(default=None, init=False, repr=False)
    _last_sweep_failure: int | None = field(default=None, init=False, repr=False)
    _prejudge_in_flight: bool = field(default=False, init=False, repr=False)
    _prejudge_thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _prejudge_cancel: threading.Event = field(
        default_factory=threading.Event, init=False, repr=False
    )
    _prejudge_ledger_ref: object | None = field(default=None, init=False, repr=False)
    _prejudge_state_gen: int | None = field(default=None, init=False, repr=False)
    _prejudge_day: int | None = field(default=None, init=False, repr=False)
    _last_prejudge_at: int | None = field(default=None, init=False, repr=False)
    _prejudged_state: dict[str, tuple[str, str]] = field(
        default_factory=dict, init=False, repr=False
    )
    _prejudged_state_gen: int | None = field(default=None, init=False, repr=False)
    _closing: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.standby_of is not None and self.upgrade_from is not None:
            raise ValueError("standby_of and upgrade_from cannot both be set")
        self.front = LockedFront(self.instance.release, [self.instance], self.lock)
        self._role = self.instance.role
        self._health = self._read_health()

    @classmethod
    def open(  # noqa: PLR0913 - host dependencies of an enclave instance
        cls,
        state_dir: Path,
        release: ReleaseFile,
        roots: Roots,
        log_client: HttpLog,
        feed: HttpFeed,
        clock: Callable[[], int],
        dev_root: SigningKey | None = None,
        snapshots: Path | None = None,
        *,
        platform: Platform | None = None,
        seal: RecordSeal | None = None,
        disk: MutableMapping[int, bytes] | None = None,
        blobs: MutableMapping[str, bytes] | None = None,
        engines: EngineFactory | None = None,
        closers: Sequence[Callable[[], None]] = (),
        standby_of: httpx.Client | None = None,
        upgrade_from: httpx.Client | None = None,
    ) -> EnclaveHost:
        """The instance of `state_dir`: the sealed record of an earlier run,
        or a new instance with new keys. `snapshots` is the directory of the
        sealed snapshots, shared by all instances of the line: a standby
        that takes over loads the writer's latest epoch from it."""
        rel = Release(release.release, tuple(release.descriptors))
        resolved_platform, resolved_seal = _resolve_platform_and_seal(
            state_dir, release, roots, dev_root, platform, seal
        )
        resolved_disk, resolved_blobs = _resolve_storage(snapshots, disk, blobs)
        host = Host(
            log_client,
            feed,
            clock,
            disk=resolved_disk,
            blobs=resolved_blobs,
        )
        factory = engines if engines is not None else engines_from_env()
        record = resolved_seal.read()
        if record is not None:
            if record["line_id"] != release.line_id:
                raise ValueError("the state directory holds another line")
            inst = EnclaveInstance.resume(record, rel, resolved_platform, roots, host, factory)
            event(log, "resumed", role=inst.role, instance_id=inst.instance_id)
        else:
            inst = EnclaveInstance(rel, resolved_platform, roots, host, release.line_id, factory)
            event(log, "created", instance_id=inst.instance_id)
        return cls(
            inst,
            resolved_seal,
            standby_of=standby_of,
            upgrade_from=upgrade_from,
            closers=[log_client.http.close, feed.close, *closers],
        )

    def save(self) -> None:
        with self.lock:
            self.sealed.write(self.instance.sealed_record())
            if self.instance.role != self._role:
                event(log, "role", role=self.instance.role, instance_id=self.instance.instance_id)
                self._role = self.instance.role
            self._health = self._read_health()

    def start(self, first_line: bool) -> None:
        """Log the instance key (a new instance), and start the line if this
        is its first instance."""
        with self.lock:
            if first_line and self.upgrade_from is not None:
                raise ValueError("first_line cannot be combined with upgrade_from")
            if self.standby_of is not None and self.upgrade_from is not None:
                raise ValueError("standby_of and upgrade_from cannot both be set")
            self.first_line = first_line
            inst = self.instance
            if inst.document is None:
                inst.register()
            if self.first_line and inst.role == Role.NEW:
                inst.start_line()
            self.save()

    def _cold_boot_step(self) -> None:
        """Retry cold-boot registration and `start_line`, gated by signed time
        (spec 6.4) and `RENEW_COOLDOWN`."""
        need_register = self.instance.document is None
        need_start = self.first_line and self.instance.role == Role.NEW
        if not need_register and not need_start:
            return
        try:
            signed_now = self.instance.observe()
        except Refused as exc:
            event(log, "start_waiting", logging.WARNING, error=exc.code)
            return
        if signed_now is None:
            return
        effective_now = max(signed_now, self.instance.host.clock())
        if (
            self._last_cold_boot_attempt is not None
            and effective_now - self._last_cold_boot_attempt < RENEW_COOLDOWN
        ):
            return
        self._last_cold_boot_attempt = (
            effective_now
            if self._last_cold_boot_attempt is None
            else max(self._last_cold_boot_attempt, effective_now)
        )
        try:
            if self.instance.document is None:
                self.instance.register()
            if (
                self.first_line
                and self.instance.document is not None
                and self.instance.role == Role.NEW
            ):
                self.instance.start_line()
        except Refused as exc:
            event(log, "start_waiting", logging.WARNING, error=exc.code)

    def tick(self) -> None:
        # The new entries come in before the lock: under it, a log read
        # fetches only the checkpoint and what was added since.
        view = self.instance.host.log.view()
        with self.lock:
            self._cold_boot_step()
            self.save()
            ask_standby = self.standby_of is not None and self.instance.role == Role.NEW
            ask_upgrade = self.upgrade_from is not None and self.instance.role == Role.NEW
            already_named_writer = (
                isinstance(self.instance, EnclaveInstance)
                and line_writer(view, self.instance.line_id, self.instance.roots)
                == self.instance.instance_id
            )
            pending_ready = (
                self._pending_upgrade_ready
                if (
                    self.upgrade_from is not None
                    and self.instance.role == Role.HOLDER
                    and not already_named_writer
                )
                else None
            )
            document = self.instance.document
            release_entry = self.instance.release.entry if ask_upgrade else None
        if ask_standby and self.standby_of is not None and document is not None:
            self._ask_for_standby(self.standby_of, document)
        elif (
            ask_upgrade
            and self.upgrade_from is not None
            and document is not None
            and release_entry is not None
        ):
            self._ask_for_upgrade(self.upgrade_from, document, release_entry)
        elif pending_ready is not None and self.upgrade_from is not None:
            self._send_upgrade_ready(self.upgrade_from, pending_ready)
        with self.lock:
            if isinstance(self.instance, EnclaveInstance):
                signed_now = self.instance.tick_host()
                if self.instance.role != Role.HOLDER and self._pending_upgrade_ready is not None:
                    self._pending_upgrade_ready = None
                self._prune_prejudged_state_locked()
                self._cancel_stale_sweep_locked()
                self._cancel_stale_prejudge_locked(signed_now)
                if self.instance.state_gen != self._prejudged_state_gen:
                    self._prejudged_state.clear()
                    self._prejudged_state_gen = self.instance.state_gen
                if (
                    signed_now is not None
                    and not self._closing
                    and not self._sweep_in_flight
                    and not self._prejudge_in_flight
                ):
                    effective_now = max(signed_now, self.instance.host.clock())
                    in_backoff = (
                        self._last_sweep_failure is not None
                        and effective_now - self._last_sweep_failure < SWEEP_FAIL_COOLDOWN
                    )
                    launched_sweep = False
                    if not in_backoff:
                        plan = self.instance.prepare_sweep(signed_now)
                        if plan is not None:
                            self._launch_sweep_locked(plan)
                            launched_sweep = True
                    if not launched_sweep and (
                        self._last_prejudge_at is None
                        or effective_now - self._last_prejudge_at >= PREJUDGE_INTERVAL
                    ):
                        pre = self.instance.prepare_prejudge(signed_now, self._prejudged_state)
                        if pre is not None:
                            pre_plan, peer_fp = pre
                            self._launch_prejudge_locked(pre_plan, peer_fp)
            else:
                self.instance.tick()
            self.save()

    def _cancel_stale_sweep_locked(self) -> None:
        if not self._sweep_in_flight or not isinstance(self.instance, EnclaveInstance):
            return
        inst = self.instance
        if (
            inst.role != Role.WRITER
            or inst.journal is None
            or inst.journal.ledger is not self._sweep_ledger_ref
            or inst.state_gen != self._sweep_state_gen
        ):
            self._sweep_cancel.set()

    def _prune_prejudged_state_locked(self) -> None:
        """Immediately purge erased/withdrawn/expired subjects from in-RAM
        `_prejudged_state` (spec/enclave-trust.md 7.1)."""
        if not self._prejudged_state:
            return
        if not isinstance(self.instance, EnclaveInstance):
            self._prejudged_state.clear()
            return
        inst = self.instance
        if inst.role != Role.WRITER or inst.journal is None:
            self._prejudged_state.clear()
            return
        subjects = inst.journal.ledger.subjects
        for subj in list(self._prejudged_state):
            rec = subjects.get(subj)
            if rec is None or rec.pack is None:
                del self._prejudged_state[subj]

    def _cancel_stale_prejudge_locked(self, signed_now: int | None = None) -> None:
        if not self._prejudge_in_flight or not isinstance(self.instance, EnclaveInstance):
            return
        inst = self.instance
        at_cut = (
            signed_now is not None
            and self._prejudge_day is not None
            and signed_now >= cut(self._prejudge_day)
        )
        if (
            at_cut
            or inst.role != Role.WRITER
            or inst.journal is None
            or inst.journal.ledger is not self._prejudge_ledger_ref
            or inst.state_gen != self._prejudge_state_gen
        ):
            self._prejudge_cancel.set()

    def _launch_sweep_locked(self, plan: SweepPlan) -> None:
        self._sweep_in_flight = True
        self._sweep_ledger_ref = plan.ledger_ref
        self._sweep_state_gen = plan.state_gen
        self._sweep_cancel.clear()
        thread = threading.Thread(
            target=self._run_sweep,
            args=(plan,),
            name="anagram-enclave-sweep",
            daemon=True,
        )
        self._sweep_thread = thread
        try:
            thread.start()
        except BaseException:
            self._sweep_in_flight = False
            self._sweep_thread = None
            self._sweep_ledger_ref = None
            self._sweep_state_gen = None
            plan.wipe()
            raise

    def _launch_prejudge_locked(self, plan: SweepPlan, peer_fp: str) -> None:
        self._prejudge_in_flight = True
        self._prejudge_ledger_ref = plan.ledger_ref
        self._prejudge_state_gen = plan.state_gen
        self._prejudge_day = plan.day
        self._prejudge_cancel.clear()
        thread = threading.Thread(
            target=self._run_prejudge,
            args=(plan, peer_fp),
            name="anagram-enclave-prejudge",
            daemon=True,
        )
        self._prejudge_thread = thread
        try:
            thread.start()
        except BaseException:
            self._prejudge_in_flight = False
            self._prejudge_thread = None
            self._prejudge_ledger_ref = None
            self._prejudge_state_gen = None
            self._prejudge_day = None
            plan.vector_snapshot.wipe()
            raise

    def _run_sweep(self, plan: SweepPlan) -> None:
        computed: ComputedSweep | None = None
        failed = False
        try:
            computed = self.instance.matching.match.compute_sweep(plan, cancel=self._sweep_cancel)
        except Exception:
            failed = True
            log.warning("enclave background sweep failed", exc_info=True)
        finally:
            plan.wipe()
            with self.lock:
                try:
                    if computed is not None and not self._closing:
                        committed = self.instance.commit_sweep(plan, computed)
                        if committed:
                            self._prejudged_state.clear()
                    else:
                        self.instance.purge_erased_vectors(plan)
                except Exception:
                    failed = True
                    log.warning("enclave sweep commit failed", exc_info=True)
                finally:
                    self._sweep_in_flight = False
                    self._sweep_ledger_ref = None
                    self._sweep_state_gen = None
                    if failed:
                        now_mark = max(plan.now, self.instance.host.clock())
                        self._last_sweep_failure = (
                            now_mark
                            if self._last_sweep_failure is None
                            else max(self._last_sweep_failure, now_mark)
                        )
                    elif computed is not None and not computed.cancelled:
                        self._last_sweep_failure = None
                    if not self._closing:
                        try:
                            self.save()
                        except Exception:
                            log.warning("enclave host save after sweep failed", exc_info=True)

    def _run_prejudge(self, plan: SweepPlan, peer_fp: str) -> None:
        computed: ComputedSweep | None = None
        try:
            computed = self.instance.matching.match.compute_sweep(
                plan, cancel=self._prejudge_cancel
            )
        except Exception:
            log.warning("enclave background pre-judge failed", exc_info=True)
        finally:
            plan.vector_snapshot.wipe()
            with self.lock:
                try:
                    if computed is not None and not self._closing:
                        done = self.instance.commit_prejudge(plan, computed)
                        if done is not None:
                            for subj in done:
                                self._prejudged_state[subj] = (plan.digests[subj], peer_fp)
                    else:
                        self.instance.purge_erased_vectors(plan)
                except Exception:
                    log.warning("enclave pre-judge commit failed", exc_info=True)
                finally:
                    self._prune_prejudged_state_locked()
                    self._prejudge_in_flight = False
                    self._prejudge_ledger_ref = None
                    self._prejudge_state_gen = None
                    self._prejudge_day = None
                    now_mark = max(plan.now, self.instance.host.clock())
                    self._last_prejudge_at = (
                        now_mark
                        if self._last_prejudge_at is None
                        else max(self._last_prejudge_at, now_mark)
                    )
                    if not self._closing:
                        try:
                            self.save()
                        except Exception:
                            log.warning("enclave host save after pre-judge failed", exc_info=True)

    def wait_for_sweep(self, timeout: float = 10.0) -> bool:
        """Wait for any in-flight background sweep thread to complete."""
        with self.lock:
            thread = self._sweep_thread
        if thread is None or thread is threading.current_thread():
            return True
        thread.join(timeout=timeout)
        return not thread.is_alive()

    def wait_for_prejudge(self, timeout: float = 10.0) -> bool:
        """Wait for any in-flight background pre-judge thread to complete."""
        with self.lock:
            thread = self._prejudge_thread
        if thread is None or thread is threading.current_thread():
            return True
        thread.join(timeout=timeout)
        return not thread.is_alive()

    # ---- standby handoff (5.3) ---------------------------------------------

    def _ask_for_standby(self, writer: httpx.Client, document: JsonObject) -> None:
        """A new instance asks the writer for the state key. The HTTP calls
        to the writer run without the lock."""
        try:
            with writer.stream(
                "POST",
                "/v1/handoff/standby",
                json={"document": document},
                headers=IDENTITY_HEADERS,
            ) as r:
                if r.status_code != 200:
                    event(log, "standby_refused", logging.WARNING, status=r.status_code)
                    return
                raw = read_bounded_response(
                    r, max_bytes=MAX_HANDOFF_RESPONSE_BYTES, label="standby handoff"
                )
            msg = json.loads(raw)["message"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            event(log, "standby_refused", logging.WARNING, status=0)
            return
        with self.lock:
            self.instance.accept_hand_off(msg)
            self.save()
            note = self.instance.ready(msg)
        with writer.stream(
            "POST",
            "/v1/handoff/finish",
            json={"ready": note},
            headers=IDENTITY_HEADERS,
        ) as r:
            status = r.status_code
            if status == 200:
                read_bounded_response(
                    r, max_bytes=MAX_HANDOFF_RESPONSE_BYTES, label="standby finish"
                )
        event(log, "standby_ready", status=status, role=self.instance.role)

    def give_standby(self, document: JsonObject) -> JsonObject:
        with self.lock:
            try:
                msg = self.instance.hand_off(document, self.instance.release.entry, standby=True)
            finally:
                self._cancel_stale_sweep_locked()
                self._cancel_stale_prejudge_locked()
            self.save()
            return msg

    def finish_standby(self, note: object) -> None:
        with self.lock:
            if self.instance.role != Role.WRITER:
                raise Refused("handoff_not_successor", "no standby handoff in progress")
            try:
                sid = self.instance.check_ready(note)
                self.instance.finish_hand_off(sid)
            finally:
                self._cancel_stale_sweep_locked()
                self._cancel_stale_prejudge_locked()
            self.save()

    # ---- rolling upgrade handoff (5.3) -------------------------------------

    def _ask_for_upgrade(
        self, writer: httpx.Client, document: JsonObject, release: JsonObject
    ) -> None:
        """A new successor-release instance asks the old writer for the state
        key and immediately delivers its signed `ready` note. All HTTP calls
        run without holding `self.lock`."""
        try:
            with writer.stream(
                "POST",
                "/v1/handoff/upgrade",
                json={"document": document, "release": release},
                headers=IDENTITY_HEADERS,
            ) as r:
                if r.status_code != 200:
                    event(log, "upgrade_refused", logging.WARNING, status=r.status_code)
                    return
                raw = read_bounded_response(
                    r, max_bytes=MAX_HANDOFF_RESPONSE_BYTES, label="upgrade handoff"
                )
            parsed = parse_strict_json(raw, "upgrade handoff")
            if not isinstance(parsed, dict) or not isinstance(parsed.get("message"), dict):
                raise ValueError("upgrade handoff response missing message")
            msg: JsonObject = parsed["message"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            event(log, "upgrade_refused", logging.WARNING, status=0)
            return
        with self.lock:
            if self.instance.role != Role.NEW:
                return
            try:
                self.instance.accept_hand_off(msg)
            except Refused as exc:
                event(log, "upgrade_accept_refused", logging.WARNING, error=exc.code)
                return
            note = self.instance.ready(msg)
            self._pending_upgrade_ready = note
            self.save()
        self._send_upgrade_ready(writer, note)

    def _send_upgrade_ready(self, writer: httpx.Client, note: JsonObject) -> None:
        """Send the signed `ready` note to `/v1/handoff/upgrade/ready`. Clears
        `_pending_upgrade_ready` only on HTTP 200 so transient failures are
        retried on subsequent ticks."""
        status = 0
        try:
            with writer.stream(
                "POST",
                "/v1/handoff/upgrade/ready",
                json={"ready": note},
                headers=IDENTITY_HEADERS,
            ) as r:
                status = r.status_code
                if status == 200:
                    read_bounded_response(
                        r, max_bytes=MAX_HANDOFF_RESPONSE_BYTES, label="upgrade ready"
                    )
        except (httpx.HTTPError, ValueError):
            event(log, "upgrade_ready_retry", logging.WARNING, status=status)
            return
        if status == 200:
            with self.lock:
                if self._pending_upgrade_ready == note:
                    self._pending_upgrade_ready = None
                self.save()
            event(log, "upgrade_ready", status=status, role=self.instance.role)
        else:
            event(log, "upgrade_ready_retry", logging.WARNING, status=status)

    def give_upgrade(self, document: JsonObject, release: JsonObject) -> JsonObject:
        with self.lock:
            try:
                msg = self.instance.hand_off(document, release, standby=False)
            finally:
                self._cancel_stale_sweep_locked()
                self._cancel_stale_prejudge_locked()
            self.save()
            return msg

    def finish_upgrade(self, note: object) -> str:
        with self.lock:
            if self.instance.role != Role.DRAINING:
                raise Refused("handoff_not_successor", "no upgrade handoff in progress")
            try:
                sid = self.instance.check_ready(note)
                self.instance.finish_hand_off()
            finally:
                self._cancel_stale_sweep_locked()
                self._cancel_stale_prejudge_locked()
            self.save()
            return sid

    def close(self) -> None:
        """Cooperatively cancel/join any in-flight sweep or pre-judge, close
        HTTP clients and judge resources, and drop any ephemeral in-RAM record."""
        with self.lock:
            self._closing = True
            self._sweep_cancel.set()
            self._prejudge_cancel.set()
            sweep_thread = self._sweep_thread
            prejudge_thread = self._prejudge_thread
        if sweep_thread is not None and sweep_thread is not threading.current_thread():
            sweep_thread.join(timeout=10.0)
        if prejudge_thread is not None and prejudge_thread is not threading.current_thread():
            prejudge_thread.join(timeout=10.0)
        callbacks = list(self.closers)
        if self.standby_of is not None:
            callbacks.append(self.standby_of.close)
        if self.upgrade_from is not None:
            callbacks.append(self.upgrade_from.close)
        if isinstance(self.instance, EnclaveInstance):
            judge_close = getattr(self.instance.matching.match.engines.judge, "close", None)
            if callable(judge_close):
                callbacks.append(judge_close)
        try:
            for cb in callbacks:
                try:
                    cb()
                except Exception:
                    log.warning("enclave host closer failed", exc_info=True)
        finally:
            if isinstance(self.sealed, EphemeralSeal):
                with self.lock:
                    self.sealed.clear()

    def health(self) -> JsonObject:
        """The health at the last save. No lock: `/healthz` answers while
        a tick waits for a slow log."""
        return self._health

    def _read_health(self) -> JsonObject:
        inst = self.instance
        j = inst.journal
        return {
            "cosigned": j.cosigned if j is not None else None,
            "counter": j.counter if j is not None else None,
            "instance_id": inst.instance_id,
            "line_id": inst.line_id,
            "profile": inst.platform.profile,
            "role": inst.role,
            "status": "ok" if inst.document is not None else "starting",
        }


async def _read_bounded_json_body(request: Request, max_bytes: int, label: str) -> JsonObject:
    """Read a strictly bounded, uncompressed, strict JSON object request body."""
    for enc_header in request.headers.getlist("content-encoding"):
        for part in enc_header.split(","):
            if part.strip().lower() not in ("", "identity"):
                raise HTTPException(400, {"code": "bad_request"})
    for raw_len in request.headers.getlist("content-length"):
        stripped = raw_len.strip()
        if stripped.isascii() and stripped.isdigit() and int(stripped) > max_bytes:
            raise HTTPException(413, {"code": "too_large"})
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(413, {"code": "too_large"})
        chunks.append(chunk)
    try:
        parsed = parse_strict_json(b"".join(chunks), label)
    except ValueError as exc:
        raise HTTPException(400, {"code": "bad_request"}) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(400, {"code": "bad_request"})
    return parsed


def _register_handoff_routes(app: FastAPI, host: EnclaveHost) -> None:
    @app.post("/v1/handoff/standby")
    def standby(body: JsonObject = Body(...)) -> JsonObject:
        document: Any = body.get("document")  # untrusted: the hand-off checks it
        try:
            return {"message": host.give_standby(document)}
        except Refused as exc:  # the checks are total on any document
            raise HTTPException(409, {"code": exc.code}) from exc

    @app.post("/v1/handoff/finish")
    def finish(body: JsonObject = Body(...)) -> JsonObject:
        try:
            host.finish_standby(body.get("ready"))  # untrusted: `check_ready` is total
        except Refused as exc:
            raise HTTPException(409, {"code": exc.code}) from exc
        return {"role": host.instance.role}

    @app.post("/v1/handoff/upgrade")
    async def upgrade(request: Request) -> JsonObject:
        body = await _read_bounded_json_body(request, MAX_UPGRADE_REQUEST_BYTES, "upgrade handoff")
        if set(body) != {"document", "release"}:
            raise HTTPException(400, {"code": "bad_request"})
        document: Any = body["document"]
        release: Any = body["release"]
        if not isinstance(document, dict) or not isinstance(release, dict):
            raise HTTPException(400, {"code": "bad_request"})
        try:
            msg = await run_in_threadpool(host.give_upgrade, document, release)
        except Refused as exc:
            raise HTTPException(409, {"code": exc.code}) from exc
        return {"message": msg}

    @app.post("/v1/handoff/upgrade/ready")
    async def upgrade_ready(request: Request) -> JsonObject:
        body = await _read_bounded_json_body(request, MAX_UPGRADE_READY_BYTES, "upgrade ready")
        if set(body) != {"ready"}:
            raise HTTPException(400, {"code": "bad_request"})
        try:
            sid = await run_in_threadpool(host.finish_upgrade, body["ready"])
        except Refused as exc:
            raise HTTPException(409, {"code": exc.code}) from exc
        return {"retired": True, "next_writer": sid}


def enclave_app(
    host: EnclaveHost, first_line: bool = False, tick_every: float = TICK_SECONDS
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await run_in_threadpool(host.start, first_line)
        except Refused as exc:  # the log or the release is not ready: the ticker tries again
            event(log, "start_waiting", logging.WARNING, error=exc.code)
        ticker = Ticker("enclave", host.tick, tick_every).start()
        event(log, "started", role=host.instance.role, instance_id=host.instance.instance_id)
        yield
        ticker.stop()
        if not isinstance(host.sealed, EphemeralSeal):
            await run_in_threadpool(host.save)
        host.close()
        event(log, "stopped", role=host.instance.role)

    app = FastAPI(
        title=f"Anagram matching enclave ({host.instance.platform.profile} profile)",
        lifespan=lifespan,
    )
    app.include_router(relay_router(host.front))
    _register_handoff_routes(app, host)

    @app.get("/healthz")
    def health(response: Response) -> JsonObject:
        doc = host.health()
        if doc["status"] != "ok":
            response.status_code = 503
        return doc

    return app
