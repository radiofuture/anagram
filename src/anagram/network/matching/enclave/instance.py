"""One instance of the matching enclave (spec/enclave-trust.md 1, 5, 6).

An `EnclaveInstance` is one confidential VM of a release. Its keys
(`InstanceKeys`) come from inside and never leave; the state key of its
line seals snapshots and moves only by the signed handoff (`HandoffSteps`).
The live packs, the sweep, the reveal and the day batch are `Matching`.
Its roles (`Role`):

- `new`: logged its instance key; holds no state key;
- `writer`: the one instance of the line that opens requests and keeps
  state. It writes a state epoch at each 10-minute boundary and releases
  receipts and day batches only after a cosigned checkpoint holds an epoch
  that holds them (6.3);
- `holder`: holds the state key after a handoff; it writes when the latest
  cosigned epoch names it `next_writer`, or when a cosigned failover entry
  names it after the writer's lease ended (enclave-trust.md 5.7);
- `draining`: sent the state key to a successor; opens nothing;
- `retired`: wrote the epoch that hands the line over, or saw a failover
  to another holder; it holds no state key.

The instance reads only signed inputs: the log checkpoints (signed time,
epochs), the roster and node control chains, and the sealed requests. It
trusts the host for storage and transport only.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto import aead
from anagram.core.crypto.signing import verify
from anagram.network.formats import enclave as m
from anagram.network.formats import pack as packs
from anagram.network.formats.roster import ROSTER, Network, check_checkpoint
from anagram.network.formats.strict import (
    DAY,
    NONCE_MEMORY,
    REQUEST_SKEW,
    Refused,
    need,
    parse_time,
)
from anagram.network.matching.enclave import intake
from anagram.network.matching.enclave.archive import ArchiveStore
from anagram.network.matching.enclave.funnel import (
    ComputedSweep,
    EngineFactory,
    PackMatch,
    Rules,
    SweepPlan,
)
from anagram.network.matching.enclave.handoff_steps import Handoff, HandoffSteps
from anagram.network.matching.enclave.instance_keys import InstanceKeys
from anagram.network.matching.enclave.journal import Journal
from anagram.network.matching.enclave.ledger import Ledger, cut
from anagram.network.matching.enclave.pairs import Matching
from anagram.network.matching.enclave.state import (
    EPOCH,
    RENEW,
    SNAPSHOT_SIZES,
    Forbidden,
    Host,
    LogPort,
    NotReady,
    Release,
    Role,
)
from anagram.network.matching.enclave.vector_index import VectorIndex
from anagram.network.matching.trust import descriptor as dsc
from anagram.network.matching.trust import snapshot as snap
from anagram.network.matching.trust.bundle import make_bundle
from anagram.network.matching.trust.clock import SignedClock
from anagram.network.matching.trust.entries import entry_digest, sign_entry
from anagram.network.matching.trust.issuance import Issuance, policy_limit
from anagram.network.matching.trust.lines import latest_epoch, lease_ended, line_writer
from anagram.network.matching.trust.platform import Platform
from anagram.network.matching.trust.profiles.gcp import TOKEN_RENEW as TOKEN_RENEW
from anagram.network.matching.trust.roots import Roots, quorum_times

RENEW_COOLDOWN = 60  # minimum seconds between automatic renewal attempts
HOLDER_PRUNE_GRACE = 6 * 3_600  # grace period past 24h lease expiry before pruning a dead standby
PREJUDGE_CUT_MARGIN = 120  # stop launching pre-judge 2 min before 23:00 UTC cut


@dataclass
class EnclaveInstance(HandoffSteps):
    release: Release
    platform: Platform
    roots: Roots
    host: Host
    line_id: str
    engines: EngineFactory  # the host's engines for the release's models
    keys: InstanceKeys = field(default_factory=InstanceKeys)
    new_id: Callable[[], str] = field(default=lambda: secrets.token_hex(16))  # proposal IDs
    role: Role = Role.NEW
    state_key: bytes | None = None
    journal: Journal | None = None
    signed: SignedClock = field(default_factory=SignedClock)
    last_epoch: int = -1  # the 10-minute index of the last epoch written
    last_digest: str | None = None  # digest of the line's latest epoch entry
    pending_epoch: JsonObject | None = None  # latest uncosigned epoch emitted by this writer
    handoff: Handoff = field(default_factory=Handoff)
    refusals: dict[str, int] = field(default_factory=dict)  # counted without line state
    nonces: dict[tuple[str, str], int] = field(default_factory=dict)  # (node, nonce) -> time
    issuance: Issuance = field(default_factory=Issuance)  # from the public log, not state
    net: Network = field(init=False)
    vector_index: VectorIndex = field(init=False)
    archive: ArchiveStore = field(init=False)
    matching: Matching = field(init=False)
    _last_register_attempt: int | None = field(default=None, init=False, repr=False)
    _state_gen: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        body = self.release.matching
        self.net = Network(body["network"], body["roster_key"])
        models = self.release.kind("model")
        embed_digest = next(
            (str(d["body"]["digest"]) for d in models if d["body"].get("role") == "embed"),
            None,
        )
        engines = self.engines(models)
        self.vector_index = VectorIndex()
        self.archive = ArchiveStore(
            self.host.blobs,
            embedder=engines.vectors.embedder,
            embed_digest=embed_digest,
        )
        rules = Rules.of(self.release.kind("matching")[0])
        match = PackMatch(engines, rules, vector_index=self.vector_index)
        self.matching = Matching(
            self.net,
            match,
            self.new_id,
            self._count,
            archive=self.archive,
            vector_index=self.vector_index,
        )

    @property
    def log(self) -> LogPort:
        return self.host.log

    @property
    def instance_id(self) -> str:
        return self.keys.instance_id

    @property
    def document(self) -> JsonObject | None:
        return self.keys.document

    @property
    def state_gen(self) -> int:
        return self._state_gen

    @property
    def ledger(self) -> Ledger:
        if self.journal is None:
            raise Refused("unavailable", "the instance holds no line state")
        return self.journal.ledger

    # ---- keys and the line (sections 3.3, 5.4, 5.5) -------------------------

    def register(self) -> None:
        """Make a new attestation document and log the instance key with a
        lease of 24 hours. Called at start, every 12 hours, and before any
        short-lived attestation token expires."""
        now = self.host.clock()
        signed = self.signed.now(now)
        effective_now = max(signed, now) if signed is not None else now
        self._last_register_attempt = (
            effective_now
            if self._last_register_attempt is None
            else max(self._last_register_attempt, effective_now)
        )
        note = self.log.checkpoint()
        self.keys.register(
            self.line_id, self.release, self.platform, self.roots, self.log, note, now
        )

    def start_line(self) -> None:
        """The first instance of an authorised line: a new state key and the
        epoch at counter 0 (section 5.5)."""
        if self.role != Role.NEW:
            raise Refused("unavailable", "instance is not new")
        if latest_epoch(self.log.view(), self.line_id) is not None:
            raise Refused("unavailable", "line already has a state epoch")
        self.state_key = aead.new_key()
        self.journal = self._journal(Ledger())
        try:
            self._write_epoch(next_writer=None, holders=[self.instance_id])
        except Exception:
            self.state_key = None
            self.journal = None
            raise
        self.role = Role.WRITER
        self._state_gen += 1

    def _journal(self, ledger: Ledger) -> Journal:
        key = self.state_key
        if key is None:
            raise Refused("unavailable", "no state key")

        def seal(counter: int, body: bytes) -> bytes:
            size = next((s for s in SNAPSHOT_SIZES if s >= len(body) + 4), None)
            if size is None:
                raise Refused("too_large", f"state of {len(body)} bytes is over the largest bucket")
            return snap.seal(key, self.line_id, counter, size, body)

        def unseal(counter: int, sealed: bytes) -> bytes:
            head, body = snap.open_snapshot(key, sealed)
            if head["counter"] != counter or head["line_id"] != self.line_id:
                raise Refused("snapshot_unknown", "header")
            return body

        return Journal(
            ledger=ledger,
            snapshots=self.host.disk,
            blobs=self.host.blobs,
            seal=seal,
            unseal=unseal,
        )

    def _restored(self) -> None:
        """The line state came back from a snapshot: run the removal pass
        again, because the restored epoch may be older than an erasure, and
        rebuild the in-RAM archive vector index from sealed Tier-2 blobs."""
        self._state_gen += 1
        self.matching.removals_at = -1
        self.vector_index.clear()
        self.matching.match.engines.vectors.clear()
        if self.journal is None:
            return
        for subject, s in sorted(self.journal.ledger.subjects.items()):
            if s.archive_id is not None and s.archive_seq > 0:
                cards, vecs = self.archive.load_with_vectors(s)
                if cards and vecs.shape[0] == len(cards):
                    self.vector_index.upsert_subject(subject, cards, vecs)

    def _retire(self) -> None:
        """Stop for good: purge in-RAM archive and Tier-1 vectors and drop line state."""
        self._state_gen += 1
        self.vector_index.clear()
        self.matching.match.engines.vectors.clear()
        super()._retire()

    # ---- signed time, the log and the network ----------------------------

    def observe(self) -> int | None:
        """Read the newest checkpoint and the control events. Return the
        signed time, or None in `clock_unsafe` (6.4)."""
        host = self.host.clock()
        _, _, lower, upper, _ = quorum_times(self.log.checkpoint(), self.roots)
        self.signed.observe(lower, upper, host)
        now = self.signed.now(host)
        if now is None:
            self._count("clock_unsafe")
            return None
        self._follow_network()
        if self.journal is not None:
            self.journal.ledger.max_seen = max(self.journal.ledger.max_seen, self.signed.max_seen)
        if self.role == Role.WRITER and self.journal is not None:
            self.matching.erase_removed(self.journal.ledger, now)
        latest = latest_epoch(self.log.view(), self.line_id)
        j = self.journal
        if j is not None and latest is not None:
            if j.cosigned < latest["counter"] < j.counter:
                j.cosign(latest["counter"])
                if self.pending_epoch is not None and self.pending_epoch["counter"] <= j.cosigned:
                    self.pending_epoch = None
            elif latest["counter"] >= j.counter and self.role == Role.WRITER:
                try:
                    self.restart()
                except Refused:
                    pass
        return now

    def _signed_epoch(self) -> int:
        """The 10-minute index of the signed time, which the tick compares
        with signed time (6.4). In `clock_unsafe` it keeps the last value."""
        now = self.signed.now(self.host.clock())
        return self.last_epoch if now is None else now // EPOCH

    def _follow_network(self) -> None:
        """Apply new roster and node events in order (spec/network.md 8.6).
        A bad event stops its chain, and the chain then refuses credentials."""
        for chain in [ROSTER, *sorted(self.net.nodes)]:
            for event in self.host.feed.events(chain, self.net.chain(chain).count):
                try:
                    self.net.receive(event)
                except Refused:
                    self._count("bad_control_event")

    def _roster_fresh(self, now: int) -> bool:
        found = [
            e
            for _, e in self.log.view().of_kind("roster_checkpoint")
            if e["signer"] == self.net.roster_key
        ]
        if not found:
            return False
        try:
            check_checkpoint(found[-1], self.net, now)
        except Refused:
            return False
        return True

    def _count(self, name: str) -> None:
        if self.journal is not None and self.role == Role.WRITER:
            self.journal.ledger.count(name)
        else:
            self.refusals[name] = self.refusals.get(name, 0) + 1

    # ---- the tick ----------------------------------------------------------

    def _needs_renewal(self, effective_now: int) -> bool:
        if self.keys.lease_until - effective_now < RENEW:
            return True
        valid_until = self.keys.token_valid_until
        return valid_until is not None and valid_until - effective_now <= TOKEN_RENEW

    def _maybe_renew(self, signed_now: int) -> None:
        eligible = self.role in (Role.WRITER, Role.HOLDER) or (
            self.role == Role.NEW and self.keys.document is not None
        )
        if not eligible:
            return
        effective_now = max(signed_now, self.host.clock())
        if not self._needs_renewal(effective_now):
            return
        if (
            self._last_register_attempt is not None
            and effective_now - self._last_register_attempt < RENEW_COOLDOWN
        ):
            return
        self._last_register_attempt = (
            effective_now
            if self._last_register_attempt is None
            else max(self._last_register_attempt, effective_now)
        )
        if self.keys.document is None:
            self.register()
            return
        try:
            self.register()
        except Refused:
            self._count("register_failed")

    def _tick_step(self, *, run_sweep: bool) -> int | None:
        now = self.observe()
        if now is None:
            return None
        writer = line_writer(self.log.view(), self.line_id, self.roots)
        if self.role in (Role.WRITER, Role.DRAINING) and writer not in (self.instance_id, None):
            self._retire()  # a failover named another holder (5.7)
            return None
        self._maybe_renew(now)
        if self.role == Role.HOLDER:
            self._take_over()
        elif self.role == Role.WRITER:
            self._writer_tick(now, run_sweep=run_sweep)
            return now
        return None

    def tick(self) -> None:
        """The work that time drives: lease and token renewal, expiry, waiting
        reveals, the cut (sweep and day batch) and the 10-minute epoch.
        Runs synchronously and deterministically for direct callers and tests."""
        self._tick_step(run_sweep=True)

    def tick_host(self) -> int | None:
        """Host-managed tick step: runs observe, failover check, lease/token
        renewal, expiry, reveals, and 10-minute epochs without blocking on a
        matching sweep. Returns the signed time when ready to check `prepare_sweep`."""
        return self._tick_step(run_sweep=False)

    def _writer_tick(self, now: int, *, run_sweep: bool = True) -> None:
        if self.journal is None:
            raise Refused("unavailable", "no line state")
        ledger = self.journal.ledger
        for aid in ledger.expire(now):
            self.archive.delete_archive(aid)
        for subject in list(self.vector_index.indexed_subjects()):
            s = ledger.subjects.get(subject)
            if s is None or s.archive_id is None:
                self.vector_index.purge_subject(subject)
        vectors = self.matching.match.engines.vectors
        for subject in list(vectors.tracked_subjects()):
            s = ledger.subjects.get(subject)
            if s is None or s.pack is None:
                vectors.purge_subject(subject)
        for pair_id in ledger.ready_pairs(now):
            self.matching.try_reveal(ledger, pair_id, now)
        if run_sweep:
            day = now // DAY + 1
            if now >= cut(day) and str(day) not in ledger.batches:
                self.matching.sweep(ledger, now)
                self.matching.make_batch(ledger, day, self.journal.counter, self.keys.output)
        if now // EPOCH > self.last_epoch:
            try:
                self._write_epoch(next_writer=None)
            except Refused:
                self._count("pending_epoch_conflict")

    def prepare_sweep(self, now: int) -> SweepPlan | None:
        """Capture an immutable `SweepPlan` under `EnclaveHost.lock` when a day
        cut is due and no batch exists yet for that day."""
        if self.role != Role.WRITER or self.journal is None:
            return None
        ledger = self.journal.ledger
        day = now // DAY + 1
        if now < cut(day) or str(day) in ledger.batches:
            return None
        return self.matching.prepare_sweep(
            ledger, now, day, self.journal, state_gen=self._state_gen
        )

    def prepare_prejudge(
        self,
        now: int,
        prejudged_state: Mapping[str, tuple[str, str]],
    ) -> tuple[SweepPlan, str] | None:
        """Capture an immutable `SweepPlan` under `EnclaveHost.lock` for
        background pre-judging before `cut(day) - PREJUDGE_CUT_MARGIN`."""
        if self.role != Role.WRITER or self.journal is None:
            return None
        ledger = self.journal.ledger
        day = now // DAY + 1
        if now >= cut(day) - PREJUDGE_CUT_MARGIN or str(day) in ledger.batches:
            return None
        return self.matching.prepare_prejudge(
            ledger, now, day, self.journal, prejudged_state, state_gen=self._state_gen
        )

    def commit_prejudge(self, plan: SweepPlan, computed: ComputedSweep) -> set[str] | None:
        """Fence-commit off-lock pre-judge results into `ledger.decided` and
        `ledger.prejudged` without ever emitting proposals, writing slot
        batches, or clearing `s.changed`."""
        if computed.cancelled:
            self.purge_erased_vectors(plan)
            return None
        if (
            self.role != Role.WRITER
            or self.journal is None
            or self.journal is not plan.journal_ref
            or self.journal.ledger is not plan.ledger_ref
            or self._state_gen != plan.state_gen
        ):
            self.purge_erased_vectors(plan)
            return None
        ledger = self.journal.ledger
        if str(plan.day) in ledger.batches:
            self.purge_erased_vectors(plan)
            return None
        signed_now = self.signed.now(self.host.clock())
        live_now = max(plan.now, signed_now) if signed_now is not None else plan.now
        return self.matching.commit_prejudge(ledger, plan, computed, live_now)

    def purge_erased_vectors(self, plan: SweepPlan) -> None:
        """Purge any subject in `plan` that was erased/withdrawn/expired mid-sweep."""
        if self.journal is None:
            self.matching.match.engines.vectors.clear()
            return
        self.matching.purge_erased_vectors(self.journal.ledger, plan)

    def commit_sweep(self, plan: SweepPlan, computed: ComputedSweep) -> bool:
        """Fence-commit off-lock sweep results against the live ledger.

        Discards results cleanly if the instance is no longer the writer, its
        journal or ledger was replaced (restart/failover), its state generation
        advanced, the day batch already exists, or the sweep was cancelled on
        shutdown.
        """
        if computed.cancelled:
            self.purge_erased_vectors(plan)
            return False
        if (
            self.role != Role.WRITER
            or self.journal is None
            or self.journal is not plan.journal_ref
            or self.journal.ledger is not plan.ledger_ref
            or self._state_gen != plan.state_gen
        ):
            self.purge_erased_vectors(plan)
            return False
        ledger = self.journal.ledger
        if str(plan.day) in ledger.batches:
            self.purge_erased_vectors(plan)
            return False
        signed_now = self.signed.now(self.host.clock())
        live_now = max(plan.now, signed_now) if signed_now is not None else plan.now
        self.matching.commit_sweep(ledger, plan, computed, live_now)
        self.matching.make_batch(ledger, plan.day, self.journal.counter, self.keys.output)
        return True

    def _write_epoch(self, next_writer: str | None, holders: list[str] | None = None) -> None:
        if self.journal is None:
            raise Refused("unavailable", "no line state")
        view = self.log.view()
        latest = latest_epoch(view, self.line_id)
        if latest is not None and self.journal.cosigned < latest["counter"] < self.journal.counter:
            self.journal.cosign(latest["counter"])
        if (
            self.pending_epoch is not None
            and self.pending_epoch["counter"] <= self.journal.cosigned
        ):
            self.pending_epoch = None
        if self.pending_epoch is not None and self.pending_epoch["counter"] > self.journal.cosigned:
            self.log.append(self.pending_epoch)
            self.journal.counter = max(self.journal.counter, self.pending_epoch["counter"] + 1)
            self.last_digest = entry_digest(self.pending_epoch).hex()
            self.last_epoch = self._signed_epoch()
            return
        self.journal.ledger.max_seen = max(self.journal.ledger.max_seen, self.signed.max_seen)
        counter = self.journal.counter
        refs = {
            s.archive_id: s.archive_seq
            for s in self.journal.ledger.subjects.values()
            if s.archive_id is not None and s.archive_seq > 0
        }
        sealed = self.journal.seal(counter, canonical_json(self.journal.ledger.to_json()))
        if holders is None:
            if latest:
                signed_now = self.signed.now(self.host.clock())
                if signed_now is not None:
                    keep = {self.instance_id}
                    if next_writer is not None:
                        keep.add(next_writer)
                    n_entries = len(view.entries)
                    prune_at = signed_now - HOLDER_PRUNE_GRACE
                    holders = [
                        h
                        for h in latest["holders"]
                        if h in keep or not lease_ended(view, self.line_id, h, n_entries, prune_at)
                    ]
                else:
                    holders = list(latest["holders"])
            else:
                holders = [self.instance_id]
        fields = {
            "checkpoint": quorum_times(self.log.checkpoint(), self.roots)[0].hex(),
            "counter": counter,
            "holders": sorted(holders),
            "instance_id": self.instance_id,
            "line_id": self.line_id,
            "next_writer": next_writer,
            "prev": self.last_digest,
            "rekey": False,
            "snapshot_digest": snap.digest(sealed).hex(),
            "snapshot_size": len(sealed),
        }
        entry = sign_entry("enclave_state_epoch", fields, self.keys.output)
        existed = counter in self.host.disk
        if not existed:
            self.host.disk[counter] = sealed
        try:
            self.log.append(entry)
        except Refused:
            if not existed:
                self.host.disk.pop(counter, None)
            raise
        if existed:
            self.host.disk[counter] = sealed
        self.journal.record_archive_refs(counter, refs)
        self.journal.counter = counter + 1
        self.pending_epoch = entry
        self.last_digest = entry_digest(entry).hex()
        self.last_epoch = self._signed_epoch()

    # ---- requests (enclave-messages.md 3, 9) -----------------------------

    def check_node(self, method: str, path: str, body: bytes, headers: dict[str, str]) -> str:
        """The node request signature (9.3). Return the node ID, or raise
        Forbidden."""
        self._follow_network()
        now = self.host.clock()
        node = headers.get("anagram-node", "")
        rec = self.net.nodes.get(node)
        if rec is None or node in self.net.removed:
            raise Forbidden("node not in the roster")
        try:
            t = parse_time(headers.get("anagram-time"), "time")
            sig = bytes.fromhex(headers.get("anagram-signature", ""))
            nonce = bytes.fromhex(headers.get("anagram-nonce", ""))
            payload = m.node_request_payload(node, self.log.origin, method, path, t, body, nonce)
        except (Refused, ValueError) as exc:
            raise Forbidden("headers") from exc
        if abs(t - now) > REQUEST_SKEW:
            raise Forbidden("time")
        if not verify(bytes.fromhex(rec["key"]), m.TAG_SIGN_NODE_REQUEST, payload, sig):
            raise Forbidden("signature")
        self.nonces = {k: v for k, v in self.nonces.items() if v > now - NONCE_MEMORY}
        if (node, nonce.hex()) in self.nonces:
            raise Forbidden("replay")
        self.nonces[(node, nonce.hex())] = now
        return node

    def take(self, cls: int, node: str, raw: bytes) -> None:
        """Open one request and keep its receipt (released per 4.4). Only
        the writer takes requests (enclave-trust.md 3.7); the front end
        sends every request to it. `raw` has the length of its route's
        class (the front end checks it), so the response key is at bytes
        69 to 101 and a step-1 failure also gets a receipt (3.3)."""
        if self.role != Role.WRITER or self.journal is None:
            raise NotReady
        ledger = self.journal.ledger
        digest = m.request_digest(raw)
        if digest.hex() in ledger.receipts:
            return  # the same bytes again: the same receipt, no change (8.5)
        now = self.observe()
        try:
            req = m.parse_header(raw)
            need(req.cls == cls, "bad_envelope", "class of the route")
        except Refused as exc:
            reason: str | None = exc.code
        else:
            reason = self._process(raw, node, now)
        stamp = now if now is not None else ledger.max_seen
        status = "accepted" if reason is None else "rejected"
        doc = m.receipt(status, reason, digest, stamp, self.keys.output)
        try:
            sealed = m.seal_receipt(raw[m.RESPONSE], digest, doc)
        except ValueError:
            self._count("bad_envelope")
            return
        encoded = base64.b64encode(sealed).decode("ascii")
        ledger.add_receipt(digest.hex(), node, self.journal.counter, encoded, stamp)

    def _process(self, raw: bytes, node: str, now: int | None) -> str | None:
        k = self.keys
        keys = intake.Keys(k.intake_public, k.intake, k.attestation_digest())
        try:
            req, body = intake.open_sealed(raw, keys, now)
            if now is None:  # open_sealed refused already; this narrows the type
                return "clock_unsafe"
            entries = self.log.view().entries
            self.issuance.update(entries[self.issuance.seen :], self.issuance.seen)
            gate = intake.Gate(
                ledger=self.ledger,
                net=self.net,
                ctx=self._context(now),
                node=node,
                shard=(0, 1),
                roster_fresh=self._roster_fresh(now),
                issuance=self.issuance,
                issuance_limit=policy_limit(self.net.policy_at(now)),
                archive=self.archive,
                vector_index=self.vector_index,
                vectors=self.matching.match.engines.vectors,
            )
            if req.cls == m.CLASS_UPLOAD:
                intake.take_upload(body, gate)
            elif req.cls == m.CLASS_KNOWN:
                intake.take_known(body, gate)
            else:
                pair = intake.take_answer(body, gate)
                if pair is not None and pair in self.ledger.ready_pairs(now):
                    self.matching.try_reveal(self.ledger, pair, now)
        except Refused as exc:
            return exc.code
        return None

    def _context(self, now: int) -> packs.Context:
        body = self.release.matching
        nodes = {k: v["key"] for k, v in self.net.nodes.items() if k not in self.net.removed}
        size = len(self.log.view().entries)
        return packs.Context(
            now=now,
            network=body["network"],
            node_keys=nodes,
            log_roots=intake.LogRoots(self.log.root_at, size),
            descriptor_set=self.release.descriptor_set.hex(),
            statement=dsc.statement_hash(self.release.kind("matching")[0]),
            teasers_allowed=body["card_option"] == "b",
            schemas=tuple(s for s in body["accepted_schemas"] if s.startswith("anagram.pack.")),
        )

    # ---- relay reads ---------------------------------------------------------

    def receipt(self, node: str, digest: str) -> bytes:
        if self.role != Role.WRITER or self.journal is None or self.observe() is None:
            raise NotReady
        found = self.journal.ledger.receipt(digest, node, self.journal.cosigned)
        if found is None:
            raise NotReady
        return base64.b64decode(found)

    def slots(self, node: str, day: int) -> bytes:
        if self.role != Role.WRITER or self.journal is None or self.observe() is None:
            raise NotReady
        nodes = self.journal.ledger.batch(day, self.journal.cosigned)
        if nodes is None:
            raise NotReady
        found = {bytes.fromhex(a): base64.b64decode(v) for a, v in nodes.get(node, [])}
        return m.slot_batch(day, found)

    # ---- the sealed record (6.2) -------------------------------------------

    def sealed_record(self) -> JsonObject:
        """What the instance keeps across a restart of its process: its keys,
        its role and its document, and the state key. The platform seals
        this record (the simulated host keeps it in a file that it encrypts
        with a host key; a TEE seals it to the measurement). The line state
        itself is in the sealed snapshots on the host disk."""
        received = self.handoff.received
        return {
            **self.keys.record(),
            "handoff": list(received) if received else None,
            "line_id": self.line_id,
            "pending_epoch": self.pending_epoch,
            "role": self.role.value,
            "state_key": self.state_key.hex() if self.state_key else None,
        }

    @classmethod
    def resume(
        cls,
        record: JsonObject,
        release: Release,
        platform: Platform,
        roots: Roots,
        host: Host,
        engines: EngineFactory,
    ) -> EnclaveInstance:
        """The instance of a `sealed_record` after a restart. A writer loads
        the latest cosigned epoch from the host disk (6.2), as `restart`
        does; work after that epoch is lost and no output of it was
        released (6.3). A writer whose snapshot does not load (a failover
        happened while it was down, or the disk lost it) opens nothing."""
        inst = cls(
            release=release,
            platform=platform,
            roots=roots,
            host=host,
            line_id=record["line_id"],
            engines=engines,
            keys=InstanceKeys.from_record(record),
            role=Role(record["role"]),
        )
        inst.load_state(record)
        return inst

    def load_state(self, record: JsonObject) -> None:
        if record["state_key"]:
            self.state_key = bytes.fromhex(record["state_key"])
        if record["handoff"]:
            me, counter, digest = record["handoff"]
            self.handoff.received = (me, counter, digest)
        pending = record.get("pending_epoch")
        if isinstance(pending, dict):
            self.pending_epoch = pending
        if self.role in (Role.WRITER, Role.DRAINING) and self.state_key is not None:
            self.journal = self._journal(Ledger())
            try:
                self.restart()
            except Refused:
                self._retire()


def bundle(log: LogPort, release: Release, instances: list[EnclaveInstance]) -> JsonObject:
    """The attestation bundle (enclave-trust.md 3.7): the latest checkpoint,
    the descriptors and the document of the writer of each line."""
    docs = [i.document for i in instances if i.role == Role.WRITER and i.document is not None]
    return make_bundle(log.checkpoint(), list(release.descriptors), docs)
