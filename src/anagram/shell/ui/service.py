"""The local UI service: the composition root of the UI parts, and the
session state that they share. The HTTP layer (`shell/ui/server.py`,
`ui/routers/`) is thin: each route calls one method of one part.

Parts (each one calls the API of one layer of the client):

    join          join, sign-in, sign-out, ORCID link (L4, L1)    shell/ui/join.py
    account       overview, identity, devices, guardians, kit (L1) shell/ui/account.py
    people        member directory and search (L1)               shell/ui/people.py
    sources       sources, refresh, folder picker (L2)           shell/ui/sources.py
    connections   connected accounts and sign-in flows (L2)      shell/ui/connections.py
    lab_sources   the source settings of a lab (L2, L3)          shell/ui/lab_sources.py
    library       proposed findings, findings, proof files (L2)  shell/ui/library.py
    models        model profiles, keys, budget, recipients (L2)  shell/ui/models.py
    understanding items, suggestions (L2)                        shell/ui/understanding.py
    agents        assistant access: grants, proposals (XG)       shell/ui/agents.py
    ask           search, ask, timeline (L2)                     shell/ui/ask.py
    sharing       sharing, rings, inbox, reading (L3)            shell/ui/sharing.py
    labs          labs and the lab space (L3)                    shell/ui/labs.py
    enclave       matching through the network enclave (L3)       shell/ui/enclave.py
    settings      the drafting settings (models)                 shell/ui/settings.py

Rules:

- The UI only calls public client and index methods. It adds
  no cryptography and no protocol of its own.
- One lock serialises all UI actions. Each action opens a fresh client and
  reuses a warm `LocalIndex` connection (invalidated on key/home/file change
  and closed on `UIService.close()`), keeping the SQLCipher page cache warm
  across searches and requests. Background tasks open their own connections
  via `open_client`.
- Plain words for the person. IDs and hashes only in "Details" fields.
- Nothing is committed, shared, or submitted without an explicit action.
- A part publishes its live events with `publish` after the action returns.
"""

from __future__ import annotations

import contextlib
import json
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path

import sqlcipher3

from anagram.core.errors import ClientError, FormatError, LogMisbehaved
from anagram.core.nodeapi import HttpNode, NodeHTTPError, Transport
from anagram.identity.api import (
    INDEX_KEY,
    Keystore,
    SlotLocked,
    clear_session,
    open_keystore,
    read_session,
    session_token,
)
from anagram.local.api import Drafter, IndexStore, LocalIndex
from anagram.models.embed import Embedder
from anagram.models.ollama_client import OllamaClient
from anagram.network.api import ThirdPartyWarning
from anagram.shell.client import Client
from anagram.shell.ui.account import AccountUI
from anagram.shell.ui.agents import AgentsUI
from anagram.shell.ui.ask import AskUI
from anagram.shell.ui.connections import ConnectionsUI
from anagram.shell.ui.enclave import EnclaveUI
from anagram.shell.ui.errors import UIError
from anagram.shell.ui.events import Publisher
from anagram.shell.ui.institutions import InstitutionLookup, StaticInstitutions
from anagram.shell.ui.join import JoinUI
from anagram.shell.ui.lab_sources import LabSourcesUI
from anagram.shell.ui.labs import LabUI
from anagram.shell.ui.library import LibraryUI
from anagram.shell.ui.models import ModelsUI
from anagram.shell.ui.people import PeopleUI
from anagram.shell.ui.settings import SettingsUI
from anagram.shell.ui.sharing import SharingUI
from anagram.shell.ui.sources import SourcesUI
from anagram.shell.ui.state import UIState
from anagram.shell.ui.understanding import UnderstandingUI

UI_INDEX_CACHE_MB = 256
BACKGROUND_INDEX_CACHE_MB = 16
BRIDGE_INDEX_CACHE_MB = 8
INDEX_DB_NAME = "index.sqlite"


def _file_id(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino)


class UIService:
    def __init__(
        self,
        home: str | Path,
        *,
        transport: Transport | None = None,
        clock: Callable[[], float] | None = None,
        institutions: InstitutionLookup | None = None,
        drafters: dict[str, Drafter] | None = None,
        return_to: str = "http://127.0.0.1:9/auth/callback",
        ollama: OllamaClient | None = None,
        embedder: Embedder | None = None,
    ) -> None:
        # `ollama`: the local Ollama client for drafting and the Settings
        # check (None: no detection; tests give a fake transport).
        # `embedder`: the index embedder for the lens draft of the matching lines.
        self.ollama = ollama
        self.embedder = embedder
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.transport = transport
        self.clock = clock or time.time
        self.institutions = institutions or StaticInstitutions([])
        self.drafters = drafters or {}
        self.return_to = return_to
        self._ks: Keystore | None = None
        self._index: LocalIndex | None = None
        self._index_sig: tuple | None = None
        self._index_depth = 0
        self._sources_changed_hook: Callable[[], None] | None = None
        self.state = UIState(self.home, self.keystore)
        self.lock = threading.RLock()
        self.publish = Publisher()
        self.join = JoinUI(self)
        self.account = AccountUI(self)
        self.people = PeopleUI(self)
        self.sources = SourcesUI(self)
        self.connections = ConnectionsUI(self)
        self.lab_sources = LabSourcesUI(self)
        self.library = LibraryUI(self)
        self.models = ModelsUI(self)
        self.understanding = UnderstandingUI(self)
        self.agents = AgentsUI(self)
        self.ask = AskUI(self)
        self.sharing = SharingUI(self)
        self.labs = LabUI(self)
        self.enclave = EnclaveUI(self)
        self.settings = SettingsUI(self)

    # ------------------------------------------------------------ session

    def has_identity(self) -> bool:
        cfg = self.home / "config.json"
        return cfg.exists() and bool(json.loads(cfg.read_text()).get("identity", {}).get("subject"))

    def keystore(self) -> Keystore:
        """The keystore of this home, opened at the first use. A keychain that
        refuses the access is an error that the person can correct."""
        if self._ks is None:
            try:
                self._ks = open_keystore(self.home)
            except SlotLocked as exc:
                raise UIError(
                    423,
                    "Anagram cannot get its key from the keychain of this computer."
                    " Unlock the keychain, then try again.",
                    {"keychain": True},
                ) from exc
        return self._ks

    def joined(self) -> bool:
        if not self.has_identity():
            return False
        return read_session(self.keystore()) is not None

    def _client(self) -> Client:
        if not self.joined():
            raise UIError(409, "Join a community first.")
        cfg = json.loads((self.home / "config.json").read_text())
        token = session_token(self.keystore())
        node = HttpNode(cfg["node"]["url"], self.transport, token=token)
        return Client(self.home, node=node, clock=self.clock)

    def _index_signature(self, client: Client) -> tuple:
        return (
            self.home.resolve(),
            client.keystore.get(INDEX_KEY),
            self.embedder,
            self.clock,
            _file_id(self.home / INDEX_DB_NAME),
        )

    def _close_index(self) -> None:
        idx, self._index, self._index_sig = self._index, None, None
        if idx is not None:
            with contextlib.suppress(Exception):
                idx.close()

    def _warm_index(self, client: Client) -> LocalIndex:
        sig = self._index_signature(client)
        if self._index is not None and self._index_sig == sig:
            return self._index
        self._close_index()
        idx = LocalIndex.for_client(
            client,
            clock=self.clock,
            cache_mb=UI_INDEX_CACHE_MB,
            check_same_thread=False,
        )
        self._index = idx
        self._index_sig = self._index_signature(client)
        return idx

    def set_sources_changed_hook(self, hook: Callable[[], None] | None) -> None:
        """Register a hook invoked when sources are added, updated, or removed
        (used by `AppRuntime` to trigger immediate `Indexer.request_watch_sync()`)."""
        self._sources_changed_hook = hook

    def notify_sources_changed(self) -> None:
        hook = self._sources_changed_hook
        if hook is not None:
            with contextlib.suppress(Exception):
                hook()

    def close(self) -> None:
        """Close the cached warm index connection, if open."""
        with self.lock:
            self._close_index()

    def open_index_store(
        self, *, cache_mb: int = BRIDGE_INDEX_CACHE_MB, load_vec: bool = False
    ) -> IndexStore | None:
        """Open a lightweight standalone `IndexStore` for read-only background
        consumers (such as `SourceEventBridge`), or None if the index does not
        exist yet."""
        path = self.home / INDEX_DB_NAME
        if not path.exists():
            return None
        key = self.keystore().get(INDEX_KEY)
        if key is None:
            return None
        return IndexStore(
            path,
            key,
            cache_mb=cache_mb,
            load_vec=load_vec,
            check_same_thread=False,
        )

    @contextmanager
    def session(self, index: bool = False):
        """Lock, open a fresh client (and reuse the warm index), and map client
        errors to plain UI errors."""
        with self.lock:
            client = self._client()
            idx: LocalIndex | None = None
            prev_binding = None
            entered_index = False
            if index:
                idx = self._warm_index(client)
                if self._index_depth > 0:
                    prev_binding = (
                        idx.secret,
                        idx.credentials,
                        idx.owner_emails,
                        idx.owner_names,
                    )
                idx.bind_client(client)
                self._index_depth += 1
                entered_index = True
            try:
                yield (client, idx) if index else client
            except UIError:
                raise
            except ThirdPartyWarning:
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
                    # The node ended the session (expired, or this device was
                    # removed). The Join screen signs in again with ORCID only.
                    clear_session(self.keystore())
                    self._close_index()
                    raise UIError(
                        401, "Your sign-in has ended. Sign in again.", {"signin": True}
                    ) from exc
                raise UIError(502, f"The community server said: {exc.detail}") from exc
            except sqlcipher3.DatabaseError:
                self._close_index()
                raise
            except (ClientError, FormatError, KeyError, ValueError) as exc:
                raise UIError(400, str(exc).strip("'\"")) from exc
            finally:
                if entered_index:
                    self._index_depth -= 1
                    if prev_binding is not None and self._index is idx and idx is not None:
                        (
                            idx.secret,
                            idx.credentials,
                            idx.owner_emails,
                            idx.owner_names,
                        ) = prev_binding
                        idx.connectors.clear()
                client.close()

    @contextmanager
    def open_client(self, index: bool = False, *, cache_mb: int = BACKGROUND_INDEX_CACHE_MB):
        """Open a client (and the index) for background work: the helper and
        the tasks of `shell/ui/tasks.py`. As `session`, but it does not take the UI
        lock and it does not map errors. The caller has its own connections,
        so a long scan does not stop a UI request."""
        client = self._client()
        idx = None
        try:
            if index:
                idx = LocalIndex.for_client(client, clock=self.clock, cache_mb=cache_mb)
            yield (client, idx) if index else client
        finally:
            if idx is not None:
                idx.close()
            client.close()
