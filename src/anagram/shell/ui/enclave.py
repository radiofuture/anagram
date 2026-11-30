"""Matching through the network enclave in the local UI (layer L3).

The screen "Network matching": set up (log URL and network pins), the
beacon draft from the `profile` lens or typed lines, the consent statement
of the checked release, approval (manual or ambient), on and off, the day's
work, the cards, and the answers. The logic is in `EnclaveMatching`
(`network/matching/app/enclave_matching.py`); this part maps it to the
screen and gives each error plain words.

The lens runs only on a local model (the `draft` model of the model
profiles, for example Ollama) and the index embedder. Without them the
person types the lines.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import re
import threading
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any

from anagram.core.errors import ClientError, FormatError, LogMisbehaved
from anagram.core.nodeapi import NodeHTTPError
from anagram.identity.api import clear_session
from anagram.local.api import (
    DEFAULT_PERSONA,
    TRUST_DISCOVERABLE,
    DeterministicProfileModel,
    LocalIndex,
    ProfileLens,
    SqliteLensCache,
    TrustPolicy,
    TrustStore,
    buckets_of,
    humanize_title,
    lens_items,
    normalize_persona,
    policy_for,
    tier_at_least,
)
from anagram.network.api import (
    LabError,
    email_id,
    known_tag,
    materialize_archive_cards,
    person_id,
)
from anagram.shell.ui.errors import UIError

if TYPE_CHECKING:
    from anagram.shell.ui.service import UIService

log = logging.getLogger(__name__)

MAX_REASON_SOURCES = 2
_PID_RE = re.compile(r"^pid:[0-9a-f]{32}$")
NO_LENS = (
    "Anagram can draft your lines only with a local model and the search index."
    " Set a local model in Account under Model, or type your lines."
)


@contextlib.contextmanager
def _map_ui_errors(ui: UIService):
    """Map client/node errors from off-lock `open_client()` calls to `UIError`,
    matching `UIService.session()` (including 401 session invalidation) without
    holding `UIService.lock`."""
    try:
        yield
    except UIError:
        raise
    except LogMisbehaved as exc:
        raise UIError(
            409,
            "The community server gave an answer that does not match its public log."
            " Anagram stopped to keep your data safe. Tell your community organizer.",
            {"details": str(exc)},
        ) from exc
    except NodeHTTPError as exc:
        if exc.status == 401:
            clear_session(ui.keystore())
            ui.close()
            raise UIError(401, "Your sign-in has ended. Sign in again.", {"signin": True}) from exc
        raise UIError(502, f"The community server said: {exc.detail}") from exc
    except (ClientError, FormatError, KeyError, ValueError) as exc:
        raise UIError(400, str(exc).strip("'\"")) from exc


def _collect_known_tags(
    c, idx: LocalIndex | None, policy: TrustPolicy | None = None
) -> list[bytes]:
    """Build known-contact tags (spec/pack.md 9.2) strictly from local state:
    (a) revealed peers, (b) cached lab & sharing-ring peers, and (c) known
    collaborator emails from non-confidential, discoverable items in
    `LocalIndex`. Performs zero outbound network I/O."""
    tags: set[bytes] = set()
    for peer in c.enclave.revealed_peers():
        tags.add(known_tag(person_id(peer)))
    own_subject = c.device.subject
    with contextlib.suppress(ClientError, KeyError, ValueError):
        for ring in c.grants.ring_list():
            for member in ring.get("members") or ():
                if isinstance(member, str) and member != own_subject and _PID_RE.match(member):
                    tags.add(known_tag(member))
    with contextlib.suppress(ClientError, KeyError, ValueError):
        for lab_id in c.lab_roster.labcache.labs():
            try:
                state = c.lab_roster.member_cache(lab_id)
            except LabError:
                continue
            for member in state.members:
                if isinstance(member, str) and member != own_subject and _PID_RE.match(member):
                    tags.add(known_tag(member))
    if idx is not None:
        emails: list[str] = []
        with contextlib.suppress(Exception):
            effective_policy = policy if policy is not None else _trust_policy(c, idx)
            emails = idx.collaborator_emails(policy=effective_policy)
        for addr in emails:
            with contextlib.suppress(Exception):
                tags.add(known_tag(email_id(addr)))
    return sorted(tags)


def _is_simulated(enclave) -> bool:
    s = enclave.settings()
    pins = s.get("pins") if isinstance(s, dict) else None
    if not isinstance(pins, dict):
        return False
    return bool(pins.get("dev_root")) or pins.get("profile") == "simulated"


def _trust_policy(c, idx) -> TrustPolicy:
    device = c.device
    return TrustStore(idx.store, device.subject, [device.device_key().public_bytes()]).current()


def _items_fingerprint(
    items,
    *,
    default_scope: str | None = None,
    draft_mode: str | None = None,
    model_id: str | None = None,
    persona: str = DEFAULT_PERSONA,
    iso_week: tuple[int, int] | None = None,
) -> str:
    parts = sorted(
        f"{i.id}\x1f{i.role}\x1f{i.date}\x1f{i.tier}\x1f{i.bucket}\x1f{i.origin}\x1f"
        f"{i.artifact_class}\x1f{i.polarity or ''}\x1f{','.join(i.topics)}\x1f"
        f"{'\x1e'.join(i.claims)}\x1f"
        f"{hashlib.sha256(i.text.encode()).hexdigest()}"
        for i in items
    )
    if default_scope is not None:
        parts.append(f"__default_scope__\x1f{default_scope}")
    if draft_mode is not None or model_id is not None:
        parts.append(f"__draft_model__\x1f{draft_mode or ''}\x1f{model_id or ''}")
    parts.append(f"__persona__\x1f{persona}")
    if iso_week is not None:
        parts.append(f"__iso_week__\x1f{iso_week[0]}-W{iso_week[1]:02d}")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _private_items(
    idx: LocalIndex,
    policy: TrustPolicy,
    *,
    candidate_ids: set[str] | None = None,
) -> set[str]:
    """Return live `sid:key` IDs currently `private` (in `TrustPolicy`) or
    `confidential` / third-party (in `LocalIndex`) so `scrub_pack_readings()`
    and archive sync immediately drop readings/cards backed by them on upload.

    When `candidate_ids` is supplied (from `EnclaveMatching.basis_item_ids()`),
    only those referenced items are inspected instead of scanning the full index."""
    versions: list[tuple[str, str, int]] = []
    out: set[str] = set()
    if candidate_ids is not None:
        if not candidate_ids:
            return set()
        for basis_id in candidate_ids:
            sid, sep, key = basis_id.partition(":")
            if not sep or not sid or not key:
                continue
            ver = idx.current_version(sid, key)
            if ver is not None:
                versions.append((sid, key, int(ver["id"])))
            else:
                tier = policy.item_tier(sid, key, third_party=False)
                if not tier_at_least(tier, TRUST_DISCOVERABLE):
                    out.add(basis_id)
    else:
        for view in idx.items(present_only=False):
            ver = idx.current_version(view.source_id, view.key)
            if ver is not None:
                versions.append((view.source_id, view.key, int(ver["id"])))
    if not versions:
        return out
    vids = [vid for _, _, vid in versions]
    bucket_map = buckets_of(idx, vids)
    for sid, key, vid in versions:
        ib = bucket_map.get(vid)
        third_party = idx.is_third_party(vid)
        tier = policy.item_tier(sid, key, third_party=third_party)
        if (
            third_party
            or (ib is not None and ib.bucket == "confidential")
            or not tier_at_least(tier, TRUST_DISCOVERABLE)
        ):
            out.add(f"{sid}:{key}")
    return out


def _local_draft_model(ui: UIService, c, idx):
    if ui.embedder is None:
        return None
    model, _ = ui.settings.draft_model(c, idx)
    if model is None or getattr(model, "external", True):
        return None
    return model


def _draft_model_and_mode(
    ui: UIService, c, idx, *, persona: str = DEFAULT_PERSONA
) -> tuple[Any, str]:
    """Return `(model, draft_mode)` for local profile drafting:
    - `("unavailable")`: search embedder is not available;
    - `("local_llm")`: a local LLM (Ollama or loopback OpenAI-compatible) is active;
    - `("basic")`: offline `DeterministicProfileModel` fallback."""
    if ui.embedder is None:
        return None, "unavailable"
    model = _local_draft_model(ui, c, idx)
    if model is not None:
        return model, "local_llm"
    return DeterministicProfileModel(persona=persona), "basic"


def _scope_and_index_data(
    idx: LocalIndex, policy: TrustPolicy
) -> tuple[dict[str, int], dict[tuple[str, str], tuple[Any, int]], dict[int, Any], dict[str, dict]]:
    """Metadata-only scope summary and lookup tables for proposal provenance.

    Never reads document bodies (`lens_items` is never called here).
    """
    sources_map = idx.sources()
    own_items = idx.items(own_only=True)
    versions: list[tuple[Any, int]] = []
    for view in own_items:
        ver = idx.current_version(view.source_id, view.key)
        if ver is not None:
            versions.append((view, int(ver["id"])))
    vids = [vid for _, vid in versions]
    bucket_map = buckets_of(idx, vids) if vids else {}
    own_work_count = 0
    active_sources: set[str] = set()
    present_items: dict[tuple[str, str], tuple[Any, int]] = {}
    for view, vid in versions:
        present_items[(view.source_id, view.key)] = (view, vid)
        ib = bucket_map.get(vid)
        if ib is None or ib.bucket != "own_work":
            continue
        tier = policy.item_tier(view.source_id, view.key, third_party=False)
        if not tier_at_least(tier, TRUST_DISCOVERABLE):
            continue
        own_work_count += 1
        if view.source_id in sources_map:
            active_sources.add(view.source_id)
    scope_summary = {
        "own_work_count": own_work_count,
        "source_count": len(active_sources),
    }
    return scope_summary, present_items, bucket_map, sources_map


def _resolve_sources(
    idx: LocalIndex,
    basis_ids: list[str],
    *,
    policy: TrustPolicy,
    present_items: dict[tuple[str, str], tuple[Any, int]],
    bucket_map: dict[int, Any],
    sources_map: dict[str, dict],
) -> list[dict[str, str]]:
    """Resolve `sid:key` basis IDs to safe local `item:<int>` UI links.

    Confidential, private-tier, third-party, or missing/deleted items are
    skipped silently so deleted files degrade cleanly to `[]`.
    """
    resolved: list[dict[str, str]] = []
    seen_refs: set[str] = set()
    for basis_id in basis_ids:
        if len(resolved) >= MAX_REASON_SOURCES:
            break
        if not isinstance(basis_id, str):
            continue
        sid, sep, key = basis_id.partition(":")
        if not sep or not sid or not key or sid not in sources_map:
            continue
        hit = present_items.get((sid, key))
        if hit is None:
            continue
        view, vid = hit
        try:
            ref = idx.item_ref(sid, key)
        except KeyError:
            continue
        if ref in seen_refs:
            continue
        ib = bucket_map.get(vid) or buckets_of(idx, [vid]).get(vid)
        if ib is not None and ib.bucket == "confidential":
            continue
        if idx.is_third_party(vid):
            continue
        tier = policy.item_tier(sid, key, third_party=False)
        if not tier_at_least(tier, TRUST_DISCOVERABLE):
            continue
        doc = idx.document(vid)
        doc_title = doc.title.strip() if doc is not None and isinstance(doc.title, str) else ""
        fallback = PurePosixPath((view.name or key).replace("\\", "/")).name
        title = doc_title or humanize_title(view.name or key) or fallback
        src_label = str(sources_map[sid].get("label") or "")
        resolved.append({"ref": ref, "title": title, "source_label": src_label})
        seen_refs.add(ref)
    return resolved


def _enrich_cards(
    cards: list[dict],
    *,
    idx: LocalIndex | None,
    policy: TrustPolicy | None = None,
    present_items: dict[tuple[str, str], tuple[Any, int]] | None = None,
    bucket_map: dict[int, Any] | None = None,
    sources_map: dict[str, dict] | None = None,
) -> list[dict]:
    out: list[dict] = []
    for card in cards:
        if card.get("kind") != "proposal":
            out.append(card)
            continue
        enriched_items: list[dict] = []
        for reason in card.get("reason_items") or ():
            basis_ids = reason.get("basis_ids")
            if (
                idx is not None
                and policy is not None
                and present_items is not None
                and bucket_map is not None
                and sources_map is not None
                and isinstance(basis_ids, list)
                and basis_ids
            ):
                sources = _resolve_sources(
                    idx,
                    basis_ids,
                    policy=policy,
                    present_items=present_items,
                    bucket_map=bucket_map,
                    sources_map=sources_map,
                )
            else:
                sources = []
            enriched_items.append(
                {
                    **{k: v for k, v in reason.items() if k != "basis_ids"},
                    "sources": sources,
                }
            )
        out.append({**card, "reason_items": enriched_items})
    return out


class EnclaveUI:
    def __init__(self, ui: UIService) -> None:
        self.ui = ui
        # Dedicated lock serializing all `enclave/state` mutations so off-lock
        # HTTP ticks and local LLM drafting never race with UI actions and never
        # stall `/api/ask`, `/api/sources`, or `/api/library`.
        # Lock order invariant: always acquire `_enclave_op_lock` BEFORE `ui.session()`.
        self._enclave_op_lock = threading.Lock()
        # Coalescing guard so concurrent ticks, indexer hooks, and rapid persona
        # switches never run duplicate parallel LLM passes in `refresh_ambient()`.
        self._ambient_refresh_lock = threading.Lock()
        self._ambient_refresh_running = False
        self._ambient_refresh_again = False

    def _view(
        self, c, *, idx: LocalIndex | None, can_ambient: bool, draft_mode: str = "unavailable"
    ) -> dict:
        status = c.enclave.status()
        st = self.ui.state.load()
        persona = normalize_persona(st.get("persona"))
        persona_draft_stale = bool(st.get("persona_draft_stale"))
        if idx is not None:
            policy = _trust_policy(c, idx)
            scope_summary, present_items, bucket_map, sources_map = _scope_and_index_data(
                idx, policy
            )
            cards = _enrich_cards(
                status.get("cards") or [],
                idx=idx,
                policy=policy,
                present_items=present_items,
                bucket_map=bucket_map,
                sources_map=sources_map,
            )
        else:
            scope_summary = {"own_work_count": 0, "source_count": 0}
            cards = _enrich_cards(status.get("cards") or [], idx=None)
        return {
            **status,
            "cards": cards,
            "can_ambient": can_ambient,
            "draft_mode": draft_mode,
            "persona": persona,
            "persona_draft_stale": persona_draft_stale,
            "scope_summary": scope_summary,
            "simulated": _is_simulated(c.enclave),
        }

    def state(self) -> dict:
        has_index = self.ui.embedder is not None or (self.ui.home / "index.sqlite").exists()
        if not has_index:
            with self.ui.session() as c:
                return self._view(c, idx=None, can_ambient=False, draft_mode="unavailable")
        with self.ui.session(index=True) as (c, idx):
            if self.ui.embedder is None:
                can_ambient = False
                draft_mode = "unavailable"
            else:
                can_ambient = True
                draft_mode = (
                    "local_llm" if _local_draft_model(self.ui, c, idx) is not None else "basic"
                )
            return self._view(c, idx=idx, can_ambient=can_ambient, draft_mode=draft_mode)

    @contextlib.contextmanager
    def op_lock(self):
        """Serialize enclave state mutations across UI parts (must always be
        acquired before `ui.session()`)."""
        with self._enclave_op_lock:
            yield

    def summary(self) -> dict:
        """Lightweight vault-only summary for Home and nav alerts (zero index scans)."""
        with self.ui.session() as c:
            return c.enclave.summary()

    def mark_reveals_seen(self) -> dict:
        """Mark all current reveal cards as seen so `summary().unread_reveals` clears."""
        with self._enclave_op_lock, self.ui.session() as c:
            before = c.enclave.summary()
            after = c.enclave.mark_reveals_seen()
        if after != before:
            self.ui.publish("enclave.changed", {})
        return after

    def discover(self) -> dict:
        with self.ui.session() as c:
            if c.enclave.settings() is not None:
                return {"available": False}
            found = c.enclave.discover_network()
            if found is None:
                return {"available": False}
            return {"available": True, **found}

    def setup(self, log_url: str, pins: dict) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            c.enclave.set_settings(
                log_url,
                pins,
                allow_remote_simulated=self.ui.transport is not None,
            )
            return {**c.enclave.status(), "simulated": _is_simulated(c.enclave)}

    def draft(self) -> dict:
        """A new beacon draft and staged evergreen Tier-2 archive candidates from
        the `profile` lens. Runs `ProfileLens.view()` completely off `ui.lock`,
        then briefly acquires `_enclave_op_lock` + `ui.session()` to stage the
        draft and `draft_archive_cards` (live `archive_cards` are promoted only
        on `approve()`). Nothing leaves the device."""
        ui = self.ui
        if ui.embedder is None:
            raise UIError(409, NO_LENS)
        persona = normalize_persona(ui.state.get("persona"))
        with _map_ui_errors(ui), ui.open_client(index=True) as (c, idx):
            model, draft_mode = _draft_model_and_mode(ui, c, idx, persona=persona)
            if model is None:
                raise UIError(409, NO_LENS)
            policy = _trust_policy(c, idx)
            deny_subjects = policy.subjects("deny")
            items = lens_items(idx, policy=policy)
            default_scope = c.enclave.default_scope()
            published = {i.id for i in items if i.published} if default_scope == "both" else set()
            cache = SqliteLensCache(idx.store, clock=ui.clock)
            view = ProfileLens(model, ui.embedder, answers=cache, persona=persona).view(
                items,
                today=datetime.fromtimestamp(ui.clock(), UTC).date(),
                published=published,
                default_scope=default_scope,
            )
            payload = view.pack_payload()
            line_basis = view.line_basis()
            reading_basis = view.reading_basis()
            archive_candidates = view.archive_candidates()
        with self._enclave_op_lock, ui.session() as c:
            c.enclave.sync_trust_policy(deny_subjects)
            excluded = c.enclave.status().get("excluded_lines") or ()
            cards, card_basis = materialize_archive_cards(
                archive_candidates,
                excluded_lines=excluded,
            )
            c.enclave.set_draft(
                payload,
                line_basis=line_basis,
                reading_basis=reading_basis,
            )
            c.enclave.set_draft_archive_cards(cards, card_basis=card_basis)
            if (
                ui.state.get("persona_draft_stale")
                and normalize_persona(ui.state.get("persona")) == persona
            ):
                ui.state.update(persona_draft_stale=False)
            stale_now = bool(ui.state.get("persona_draft_stale"))
            return {
                **c.enclave.status(),
                "draft_mode": draft_mode,
                "persona": normalize_persona(ui.state.get("persona")),
                "persona_draft_stale": stale_now,
            }

    def _run_ambient_refresh_once(self) -> dict | None:
        ui = self.ui
        if ui.embedder is None or not ui.joined():
            return None
        persona = normalize_persona(ui.state.get("persona"))
        persona_policy = policy_for(persona)
        today = datetime.fromtimestamp(ui.clock(), UTC).date()
        iso = today.isocalendar()
        iso_week = (iso.year, iso.week) if persona_policy.weekly_decay_tick else None
        with ui.open_client(index=True) as (c, idx):
            if not c.enclave.ambient_active():
                return None
            model, draft_mode = _draft_model_and_mode(ui, c, idx, persona=persona)
            if model is None:
                return None
            policy = _trust_policy(c, idx)
            items = lens_items(idx, policy=policy)
            if not items:
                return None
            default_scope = c.enclave.default_scope()
            fp = _items_fingerprint(
                items,
                default_scope=default_scope,
                draft_mode=draft_mode,
                model_id=str(getattr(model, "model_id", "") or ""),
                persona=persona,
                iso_week=iso_week,
            )
            if fp == c.enclave.ambient_fingerprint():
                if (
                    ui.state.get("persona_draft_stale")
                    and normalize_persona(ui.state.get("persona")) == persona
                ):
                    ui.state.update(persona_draft_stale=False)
                    ui.publish("enclave.changed", {})
                return None
            published = {i.id for i in items if i.published} if default_scope == "both" else set()
            cache = SqliteLensCache(idx.store, clock=ui.clock)
            view = ProfileLens(model, ui.embedder, answers=cache, persona=persona).view(
                items,
                today=today,
                published=published,
                default_scope=default_scope,
            )
            if view.errors > 0:
                return None
            candidate = view.pack_payload()
            line_basis = view.line_basis()
            reading_basis = view.reading_basis()
            archive_candidates = view.archive_candidates()
            known_tags = (
                _collect_known_tags(c, idx, policy) if c.enclave.known_upload_due() else None
            )
        with self._enclave_op_lock, ui.session() as c:
            if known_tags is not None:
                c.enclave.set_known_tags(known_tags)
            updated = c.enclave.update_ambient_lines(
                candidate,
                fingerprint=fp,
                line_basis=line_basis,
                reading_basis=reading_basis,
                archive_candidates=archive_candidates,
            )
            cleared_stale = False
            if (
                ui.state.get("persona_draft_stale")
                and normalize_persona(ui.state.get("persona")) == persona
            ):
                ui.state.update(persona_draft_stale=False)
                cleared_stale = True
        if updated is not None or cleared_stale:
            ui.publish("enclave.changed", {})
        return updated

    def refresh_ambient(self) -> dict | None:
        """Ambient background refresh: once the person has consented to ambient
        mode and matching is on, keep the active matching lines and Tier-2
        archive cards updated from indexed work (respecting `TrustPolicy`,
        `default_scope`, active `PersonaPolicy`, and user-removed lines).

        Coalesced so concurrent ticks, indexer callbacks, and rapid persona
        switches never run duplicate parallel LLM passes; a trigger arriving
        mid-flight schedules exactly one follow-up pass."""
        with self._ambient_refresh_lock:
            if self._ambient_refresh_running:
                self._ambient_refresh_again = True
                return None
            self._ambient_refresh_running = True
        last_updated: dict | None = None
        try:
            while True:
                with self._ambient_refresh_lock:
                    self._ambient_refresh_again = False
                updated = self._run_ambient_refresh_once()
                if updated is not None:
                    last_updated = updated
                with self._ambient_refresh_lock:
                    if not self._ambient_refresh_again:
                        self._ambient_refresh_running = False
                        return last_updated
        except BaseException:
            with self._ambient_refresh_lock:
                self._ambient_refresh_running = False
                self._ambient_refresh_again = False
            raise

    def trigger_ambient_refresh(self) -> bool:
        """Spawn a non-blocking, coalesced background ambient refresh when
        ambient mode is active (used after role switches so `PUT /api/identity`
        returns immediately without blocking HTTP or violating lock order)."""
        ui = self.ui
        if ui.embedder is None or not ui.joined():
            return False
        with self._ambient_refresh_lock:
            if self._ambient_refresh_running:
                self._ambient_refresh_again = True
                return True
        try:
            with ui.session() as c:
                if not c.enclave.ambient_active():
                    return False
        except Exception:
            return False

        def _worker() -> None:
            try:
                self.refresh_ambient()
            except Exception as exc:
                log.warning("enclave ambient refresh failed: %s", type(exc).__name__)

        threading.Thread(target=_worker, name="enclave-ambient-refresh", daemon=True).start()
        return True

    def set_scope(self, scope: str) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            out = {**c.enclave.set_default_scope(scope), "simulated": _is_simulated(c.enclave)}
        self.ui.publish("enclave.changed", {})
        return out

    def switch_manual(self) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            out = {**c.enclave.switch_to_manual(), "simulated": _is_simulated(c.enclave)}
        self.ui.publish("enclave.changed", {})
        return out

    def archive_line(self, text: str) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            out = {**c.enclave.remove_draft_line(text), "simulated": _is_simulated(c.enclave)}
        self.ui.publish("enclave.changed", {})
        return out

    def save_draft(self, body: dict) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            c.enclave.set_draft(body)
            if self.ui.state.get("persona_draft_stale"):
                self.ui.state.update(persona_draft_stale=False)
            return {**c.enclave.status(), "persona_draft_stale": False}

    def consent(self) -> dict:
        with self._enclave_op_lock, _map_ui_errors(self.ui), self.ui.open_client() as c:
            return c.enclave.consent()

    def approve(self, statement_hash: str, *, ambient: bool = False) -> dict:
        if ambient:
            if self.ui.embedder is None:
                raise UIError(409, NO_LENS)
            with self._enclave_op_lock, self.ui.session() as c:
                c.enclave.approve(statement_hash, ambient=True)
                out = c.enclave.status()
        else:
            with self._enclave_op_lock, self.ui.session() as c:
                c.enclave.approve(statement_hash, ambient=False)
                out = c.enclave.status()
        self.ui.publish("enclave.changed", {})
        return out

    def set_on(self, on: bool) -> dict:
        with (
            self._enclave_op_lock,
            _map_ui_errors(self.ui),
            self.ui.open_client(index=True) as (c, idx),
        ):
            if on:
                policy = _trust_policy(c, idx)
                c.enclave.sync_trust_policy(policy.subjects("deny"))
                if c.enclave.known_upload_due(assume_active=True):
                    c.enclave.set_known_tags(_collect_known_tags(c, idx, policy))
                out = c.enclave.turn_on(
                    private_items=lambda: _private_items(
                        idx, policy, candidate_ids=c.enclave.basis_item_ids()
                    )
                )
            else:
                out = c.enclave.turn_off()
        self.ui.publish("enclave.changed", {})
        return out

    def set_weekly_cap(self, value: object) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            return c.enclave.set_weekly_cap(value)

    def run(self) -> dict:
        with (
            self._enclave_op_lock,
            _map_ui_errors(self.ui),
            self.ui.open_client(index=True) as (c, idx),
        ):
            policy = _trust_policy(c, idx)
            c.enclave.sync_trust_policy(policy.subjects("deny"))
            if c.enclave.known_upload_due():
                c.enclave.set_known_tags(_collect_known_tags(c, idx, policy))
            out = c.enclave.run(
                private_items=lambda: _private_items(
                    idx, policy, candidate_ids=c.enclave.basis_item_ids()
                )
            )
        self.ui.publish("enclave.changed", {})
        return out

    def answer(self, proposal: str, choice: str, card: dict | None) -> dict:
        with self._enclave_op_lock, self.ui.session() as c:
            out = c.enclave.answer(proposal, choice, card)
        self.ui.publish("enclave.changed", {})
        return out

    def tick(self) -> None:
        """Run the day's enclave matching off `ui.lock` (serialized by
        `_enclave_op_lock`) so HTTP I/O never stalls `/api/ask`, `/api/sources`,
        or `/api/library` and never races with concurrent UI actions; only
        collects known tags when `known_upload_due()` is True and only
        publishes `enclave.changed` when state actually changed; then runs
        ambient line refresh in isolation."""
        changed = False
        try:
            if self.ui.joined():
                with self._enclave_op_lock, self.ui.open_client(index=True) as (c, idx):
                    if c.enclave.settings() and c.enclave.status()["enrolled"]:
                        before = (c.enclave.status(), c.enclave.summary())
                        policy = _trust_policy(c, idx)
                        c.enclave.sync_trust_policy(policy.subjects("deny"))
                        if c.enclave.known_upload_due():
                            c.enclave.set_known_tags(_collect_known_tags(c, idx, policy))
                        c.enclave.run(
                            private_items=lambda: _private_items(
                                idx, policy, candidate_ids=c.enclave.basis_item_ids()
                            ),
                            use_jitter=not _is_simulated(c.enclave) and self.ui.transport is None,
                        )
                        after = (c.enclave.status(), c.enclave.summary())
                        changed = after != before
        except (UIError, ClientError, FormatError, LogMisbehaved, NodeHTTPError):
            pass
        if changed:
            self.ui.publish("enclave.changed", {})
        try:
            self.refresh_ambient()
        except Exception as exc:
            log.warning("enclave ambient refresh failed: %s", type(exc).__name__)
