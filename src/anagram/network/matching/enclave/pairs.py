"""The matching part of an enclave instance: live packs, the sweep, the
reveal and the day batch (spec/enclave-messages.md 6;
spec/enclave-trust.md 7.1).

`Matching` reads and changes only the ledger that it is given and the
network (roster and node chains) of its instance. Every item that leaves
passes the release check (`release.py`) first.
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from anagram.core.canonical import JsonObject, canonical_json
from anagram.core.crypto.signing import SigningKey
from anagram.network.formats import credential as cred
from anagram.network.formats import enclave as m
from anagram.network.formats import pack as packs
from anagram.network.formats.roster import Network
from anagram.network.formats.strict import Refused
from anagram.network.matching.enclave.archive import ArchiveStore
from anagram.network.matching.enclave.funnel import (
    SCORE_SCALE,
    ComputedSweep,
    MayProposeSnapshot,
    PackMatch,
    Party,
    Proposal,
    SweepPlan,
    both_allow,
    eligible,
    line_digest,
)
from anagram.network.matching.enclave.ledger import Ledger, pair_key
from anagram.network.matching.enclave.slot_release import ReleaseDenied, check_item, check_reveal
from anagram.network.matching.enclave.vector_index import VectorIndex, VectorIndexSnapshot


@dataclass
class Matching:
    net: Network  # the instance's network; the instance applies new events to it
    match: PackMatch
    new_id: Callable[[], str]  # random proposal IDs
    count: Callable[[str], None]  # counts an event of the instance (`release_denied`)
    removals_at: int = -1  # control events applied at the last removal pass (7.1)
    archive: ArchiveStore | None = None
    vector_index: VectorIndex | None = None

    # ---- live packs ---------------------------------------------------------

    def party(self, ledger: Ledger, subject: str, now: int) -> Party | None:
        """A live pack: its credential is valid now and usable in the
        network (a dormant pack is not used, spec/pack.md 5)."""
        s = ledger.subjects.get(subject)
        if s is None or s.pack is None or s.facts is None or s.facts["expires"] <= now:
            return None
        node = self.net.nodes.get(s.facts["node"])
        if node is None or not self._usable(subject, s.facts):
            return None
        return Party(subject, s.facts["pid"], node, s.pack, archive_root=s.archive_root)

    def _member(self, subject: str, facts: JsonObject) -> cred.MemberFacts:
        return cred.MemberFacts(
            network=self.net.network,
            node=facts["node"],
            subject=subject,
            kind=str(facts.get("kind", "person")),
            issued=facts["issued"],
            expires=facts["expires"],
            control_head=facts["control_head"],
            pid=facts["pid"],
        )

    @staticmethod
    def _token(facts: JsonObject) -> bytes:
        return cred.unb64url(facts["token"])

    def _usable(self, subject: str, facts: JsonObject) -> bool:
        try:
            self.net.credential_usable(self._member(subject, facts), self._token(facts))
        except Refused:
            return False
        return True

    def erase_removed(self, ledger: Ledger, now: int) -> None:
        """A control event that removes a member (`member_removed`,
        `member_left` other than `moved`, `credential_revoked`,
        `node_removed`, `ban`) erases the subject at once, with a tombstone
        (enclave-trust.md 7.1; network.md 8.4, 8.5). The pass runs when
        new events were applied, and again after a restart, because the
        restored epoch may be older than the erasure (`removals_at` = -1)."""
        applied = sum(c.count for c in self.net.chains.values())
        if applied == self.removals_at:
            return
        for subject, s in sorted(ledger.subjects.items()):
            facts = s.facts
            if facts is not None and self.net.removes(
                self._member(subject, facts), self._token(facts)
            ):
                erased_archive = ledger.erase(subject, s.version, now, "removed")
                if erased_archive is not None and self.archive is not None:
                    self.archive.delete_archive(erased_archive)
                if self.vector_index is not None:
                    self.vector_index.purge_subject(subject)
                self.match.engines.vectors.purge_subject(subject)
        self.removals_at = applied

    # ---- the sweep and the reveal --------------------------------------------

    def prepare_sweep(
        self,
        ledger: Ledger,
        now: int,
        day: int,
        journal_ref: object,
        *,
        state_gen: int = 0,
    ) -> SweepPlan:
        """Capture an immutable `SweepPlan` under `EnclaveHost.lock` so Stage 1
        and Stage 2 can execute completely off-lock."""
        live_parties = {
            s: p for s in ledger.subjects if (p := self.party(ledger, s, now)) is not None
        }
        snap_parties = {
            s: Party(
                p.subject,
                p.pid,
                copy.deepcopy(p.node),
                copy.deepcopy(p.pack),
                archive_root=p.archive_root,
            )
            for s, p in live_parties.items()
        }
        changed = frozenset(s for s in snap_parties if ledger.subjects[s].changed)
        snap_digests = {s: line_digest(p.pack, p.archive_root) for s, p in snap_parties.items()}
        decided = {k: list(v) for k, v in ledger.decided.items()}
        vector_snapshot = (
            self.vector_index.snapshot()
            if self.vector_index is not None
            else VectorIndexSnapshot(None, {}, None)
        )
        return SweepPlan(
            day=day,
            now=now,
            journal_ref=journal_ref,
            ledger_ref=ledger,
            state_gen=state_gen,
            parties=snap_parties,
            changed=changed,
            digests=snap_digests,
            decided=decided,
            may_propose=MayProposeSnapshot.from_ledger(ledger),
            vector_snapshot=vector_snapshot,
        )

    def purge_erased_vectors(self, ledger: Ledger, plan: SweepPlan) -> None:
        """Purge any subject in `plan` whose pack was erased, withdrawn,
        expired, or materially replaced while the sweep ran off-lock so stale
        Tier-1 text cannot linger in RAM."""
        vectors = self.match.engines.vectors
        for s in plan.parties:
            rec = ledger.subjects.get(s)
            if (
                rec is None
                or rec.pack is None
                or line_digest(rec.pack, rec.archive_root) != plan.digests[s]
            ):
                vectors.purge_subject(s)

    def prepare_prejudge(
        self,
        ledger: Ledger,
        now: int,
        day: int,
        journal_ref: object,
        prejudged_state: Mapping[str, tuple[str, str]],
        *,
        state_gen: int = 0,
    ) -> tuple[SweepPlan, str] | None:
        """Capture an immutable `SweepPlan` for off-lock pre-judging when at
        least one live changed subject has not yet been pre-judged against the
        current live peer set."""
        live_parties = {
            s: p for s in ledger.subjects if (p := self.party(ledger, s, now)) is not None
        }
        if len(live_parties) < 2:
            return None
        live_digests = {s: line_digest(p.pack, p.archive_root) for s, p in live_parties.items()}
        peer_fp = _peer_fingerprint(live_parties, live_digests)
        pending_changed = frozenset(
            s
            for s in live_parties
            if ledger.subjects[s].changed and prejudged_state.get(s) != (live_digests[s], peer_fp)
        )
        if not pending_changed:
            return None
        snap_parties = {
            s: Party(
                p.subject,
                p.pid,
                copy.deepcopy(p.node),
                copy.deepcopy(p.pack),
                archive_root=p.archive_root,
            )
            for s, p in live_parties.items()
        }
        decided = {k: list(v) for k, v in ledger.decided.items()}
        vector_snapshot = (
            self.vector_index.snapshot()
            if self.vector_index is not None
            else VectorIndexSnapshot(None, {}, None)
        )
        plan = SweepPlan(
            day=day,
            now=now,
            journal_ref=journal_ref,
            ledger_ref=ledger,
            state_gen=state_gen,
            parties=snap_parties,
            changed=pending_changed,
            digests=live_digests,
            decided=decided,
            may_propose=MayProposeSnapshot.from_ledger(ledger),
            vector_snapshot=vector_snapshot,
        )
        return plan, peer_fp

    def commit_prejudge(
        self,
        ledger: Ledger,
        plan: SweepPlan,
        computed: ComputedSweep,
        live_now: int,
    ) -> set[str]:
        """Fence-commit off-lock pre-judge results into `ledger.decided` and
        `ledger.prejudged` without ever creating proposals, writing slot
        batches, or clearing `s.changed`. Returns the subset of `plan.changed`
        that completed cleanly without retry or mid-flight mutation."""
        self.purge_erased_vectors(ledger, plan)
        live_parties = {
            s: p for s in ledger.subjects if (p := self.party(ledger, s, live_now)) is not None
        }
        live_digests = {s: line_digest(p.pack, p.archive_root) for s, p in live_parties.items()}

        def _party_unchanged(s: str) -> bool:
            live = live_parties.get(s)
            snap = plan.parties.get(s)
            if live is None or snap is None:
                return False
            return (
                live_digests[s] == plan.digests[s]
                and live.node == snap.node
                and live.pid == snap.pid
            )

        def _still_matching(a: str, b: str, digests: list[str]) -> bool:
            return (
                _party_unchanged(a)
                and _party_unchanged(b)
                and [live_digests[a], live_digests[b]] == digests
            )

        for a, b, digests in computed.decided_updates:
            if _still_matching(a, b, digests):
                ledger.decided[pair_key(a, b)] = digests

        for a, b, digests, kind, reasons, score, judge_score in computed.mutual:
            if not _still_matching(a, b, digests):
                continue
            pa, pb = live_parties[a], live_parties[b]
            if not (
                eligible(pa, pb)
                and both_allow(pa, pb, kind)
                and ledger.may_propose(a, b, kind, live_now)
            ):
                continue
            ledger.prejudged[pair_key(a, b, kind)] = {
                "a": a,
                "b": b,
                "digests": digests,
                "judge_score": round(judge_score * SCORE_SCALE),
                "kind": kind,
                "nodes": {a: pa.node_id, b: pb.node_id},
                "pids": {a: pa.pid, b: pb.pid},
                "reasons": reasons,
                "score": round(score * SCORE_SCALE),
            }

        live_rows = [row for a, b, digests, row in computed.rows if _still_matching(a, b, digests)]
        ledger.count("judge_disagreements", computed.disagreements)
        ledger.count("decision_rows", len(live_rows))
        return {s for s in plan.changed if s not in computed.retry_subjects and _party_unchanged(s)}

    def commit_sweep(
        self,
        ledger: Ledger,
        plan: SweepPlan,
        computed: ComputedSweep,
        live_now: int,
    ) -> None:
        """Reconcile off-lock Stage-1/Stage-2 results against live `ledger` and
        live `parties`, preserving erasure (`spec/enclave-trust.md` 7.1) and
        fencing against mid-sweep node moves, `pid` changes, and roster updates."""
        self.purge_erased_vectors(ledger, plan)
        live_parties = {
            s: p for s in ledger.subjects if (p := self.party(ledger, s, live_now)) is not None
        }
        live_digests = {s: line_digest(p.pack, p.archive_root) for s, p in live_parties.items()}

        def _party_unchanged(s: str) -> bool:
            live = live_parties.get(s)
            snap = plan.parties.get(s)
            if live is None or snap is None:
                return False
            return (
                live_digests[s] == plan.digests[s]
                and live.node == snap.node
                and live.pid == snap.pid
            )

        def _still_matching(a: str, b: str, digests: list[str]) -> bool:
            return (
                _party_unchanged(a)
                and _party_unchanged(b)
                and [live_digests[a], live_digests[b]] == digests
            )

        for a, b, digests in computed.decided_updates:
            if _still_matching(a, b, digests):
                ledger.decided[pair_key(a, b)] = digests

        for s in plan.changed:
            if s not in computed.retry_subjects and _party_unchanged(s):
                ledger.subjects[s].changed = False

        live_rows = [row for a, b, digests, row in computed.rows if _still_matching(a, b, digests)]
        ready: list[Proposal] = []
        for a, b, digests, kind, reasons, score, judge_score in computed.mutual:
            if not _still_matching(a, b, digests):
                continue
            pa, pb = live_parties[a], live_parties[b]
            if not (
                eligible(pa, pb)
                and both_allow(pa, pb, kind)
                and self.match.may_propose_pair(ledger, live_parties, a, b, kind, plan.now)
            ):
                continue
            nodes = {s: live_parties[s].node_id for s in (a, b)}
            ready.append(Proposal(a, b, kind, reasons, nodes, score, judge_score))

        fresh = {(p.a, p.b, p.kind) for p in ready}
        ready += self.match.consume_prejudged(ledger, live_parties, plan.now, fresh)
        ready += self.match.waiting(
            ledger, live_parties, plan.now, {(p.a, p.b, p.kind) for p in ready}
        )
        proposals = self.match.rank(ledger, live_parties, ready, plan.now)
        for prop in proposals:
            ledger.propose(
                prop.a,
                prop.b,
                prop.kind,
                prop.reasons,
                plan.now,
                self.new_id,
                nodes=prop.nodes,
                answer_day=self.match.rules.answer_day,
            )
        ledger.count("sweeps")
        ledger.count("judge_disagreements", computed.disagreements)
        ledger.count("decision_rows", len(live_rows))

    def sweep(self, ledger: Ledger, now: int) -> None:
        parties = {s: p for s in ledger.subjects if (p := self.party(ledger, s, now)) is not None}
        result = self.match.sweep(ledger, parties, now)
        for prop in result.proposals:
            ledger.propose(
                prop.a,
                prop.b,
                prop.kind,
                prop.reasons,
                now,
                self.new_id,
                nodes=prop.nodes,
                answer_day=self.match.rules.answer_day,
            )
        ledger.count("sweeps")
        ledger.count("judge_disagreements", result.disagreements)
        ledger.count("decision_rows", len(result.decisions.rows))

    def try_reveal(self, ledger: Ledger, pair_id: str, now: int) -> None:
        """Both said yes: check the credentials, deny and block again on the
        current packs. Wait while a credential is only expired;
        end the pair on any other failed check (spec/enclave-messages.md 6.6)."""
        pair = ledger.pairs[pair_id]
        records = [f for s in (pair.a, pair.b) if (f := ledger.subjects[s].facts) is not None]
        if len(records) < 2:
            ledger.end_pair(pair_id)
            return
        if any(r["expires"] <= now for r in records):
            return
        a, z = self.party(ledger, pair.a, now), self.party(ledger, pair.b, now)
        if a is None or z is None or not eligible(a, z):
            ledger.end_pair(pair_id)
            return
        try:
            items = {
                me.subject: check_reveal(
                    ledger, pair_id, me.subject, _reveal_item(ledger, pair_id, me, peer), peer.node
                )
                for me, peer in ((a, z), (z, a))
            }
        except ReleaseDenied:
            self.count("release_denied")
            ledger.end_pair(pair_id)
            return
        ledger.reveal(pair_id, items, now)

    # ---- the day batch -------------------------------------------------------

    def make_batch(self, ledger: Ledger, day: int, counter: int, output: SigningKey) -> None:
        """Seal the day's slots after the release check of each item. An
        item that fails the check goes out as `empty` and is counted.
        `counter` is the epoch that will hold the batch."""
        slots = ledger.take_slots(day)
        if slots is None:
            return
        nodes: dict[str, dict[str, str]] = {}
        for s in slots:
            item = {"kind": "empty"}
            if s.item is not None:
                try:
                    item = check_item(ledger, s.subject, s.item, archive=self.archive)
                except ReleaseDenied:
                    self.count("release_denied")
            reply = bytes.fromhex(s.reply_key)
            try:
                sealed = m.seal_slot(reply, day, m.slot_doc(day, item, output))
            except ValueError:
                self.count("bad_reply_key")
                continue
            address = m.slot_address(day, reply).hex()
            nodes.setdefault(s.node, {})[address] = base64.b64encode(sealed).decode("ascii")
        entries = {n: [[a, v[a]] for a in sorted(v)] for n, v in nodes.items()}
        ledger.store_batch(day, counter, entries)


def _peer_fingerprint(parties: Mapping[str, Party], digests: Mapping[str, str]) -> str:
    """Compact deterministic fingerprint of the current live peer set."""
    rows = [[s, digests[s], parties[s].node_id, parties[s].pid] for s in sorted(parties)]
    return hashlib.sha256(canonical_json(rows)).hexdigest()


def _reveal_item(ledger: Ledger, pair_id: str, me: Party, peer: Party) -> JsonObject:
    """The reveal for `me`: the peer's card, subject and roster record,
    and whether my known object names the peer (spec/pack.md 9.2)."""
    known = ledger.subjects[me.subject].known
    tags = {packs.known_tag(packs.person_id(peer.subject)).hex()}
    if peer.pid:
        tags.add(packs.known_tag(peer.pid).hex())
    facts = ledger.subjects[peer.subject].facts
    if facts is None:  # a `Party` has facts (`party`); this narrows the type
        raise ReleaseDenied("the peer has no credential")
    tags.update(facts["email_tags"])
    return {
        "card": ledger.copy_of(pair_id, peer.subject).card,
        "kind": "reveal",
        "known": bool(known and tags & set(known["tags"])),
        "node": {k: peer.node[k] for k in ("affiliation", "id", "ror")},
        "peer": peer.subject,
        "proposal": ledger.pairs[pair_id].copies[me.subject],
        "type": ledger.pairs[pair_id].type,
    }
