"""Tests for Microsoft Entra OAuth PKCE, Microsoft Graph SSRF guards,
Outlook Mail connector, and OneDrive connector (Bucket 4)."""

from __future__ import annotations

import urllib.parse
from pathlib import Path

import pytest
from indexkit import KEY
from sourcekit import browse, creds_for, fake_client, loopback_only, tokens  # noqa: F401
from test_source_space import make_lab
from test_ui_source_settings import put_client
from test_ui_sources_api import member  # noqa: F401

from anagram.identity.app.keystore import MemoryKeystore
from anagram.local.index.local import LocalIndex
from anagram.local.index.store import loads
from anagram.local.sources import SOURCES, connector_from_config
from anagram.local.sources import source_state as ss
from anagram.local.sources.base import SourceContext
from anagram.local.sources.fake_microsoft import FakeMicrosoft
from anagram.local.sources.http import SourceFault
from anagram.local.sources.microsoft import (
    MicrosoftApi,
    check_download_url,
    check_graph_link,
)
from anagram.local.sources.oauth import (
    MICROSOFT,
    ONEDRIVE_SCOPE,
    OUTLOOK_SCOPE,
    OAuthClient,
    OAuthFlow,
    normalize_scope,
)
from anagram.local.sources.onedrive import OneDriveConnector
from anagram.local.sources.outlook import OutlookConnector
from anagram.local.understanding import buckets
from anagram.local.understanding.kind_rules import ItemInfo, classify
from anagram.network.groups.app.labspace import NEVER_IN_LAB
from anagram.shell.ui.source_kinds import KINDS


class _Clock:
    def __init__(self, now: float = 1_767_225_600.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class _MicrosoftHarness:
    def __init__(self, tmp_path: Path, scopes: tuple[str, ...]) -> None:
        self.fake = FakeMicrosoft()
        self.clock = _Clock()
        self.idx = LocalIndex(tmp_path / "idx.sqlite", KEY, http=self.fake, clock=self.clock)
        self.creds = creds_for(
            MemoryKeystore(),
            self.idx.store,
            self.fake,
            self.clock,
            microsoft=fake_client(self.fake),
        )
        self.idx.credentials = self.creds
        self.idx.owner_emails = frozenset({self.fake.email})
        tok = self.fake.grant(*scopes)
        ref = self.fake.grant(*scopes)
        self.acct = self.creds.save(
            "microsoft",
            self.fake.sub,
            self.fake.email,
            self.fake.client_id,
            tokens(tok, ref, self.clock() + 3600.0, *scopes),
        )

    def add_and_scan(self, cfg: dict) -> str:
        sid = self.idx.add_source(connector_from_config(cfg))
        self.idx.connectors.pop(sid, None)
        ss.ensure(self.idx.store, sid, self.clock(), account_id=self.acct.id)
        self.idx.scan([sid], process=True)
        return sid

    def items_by_key(self, sid: str) -> dict[str, dict]:
        rows = self.idx.store.q(
            "SELECT i.key, i.name, i.kind AS item_kind, v.id AS vid, v.extra"
            " FROM item i JOIN version v ON v.item_id = i.id"
            " WHERE i.source_id = ? AND i.present = 1"
            " AND v.id = (SELECT MAX(v2.id) FROM version v2 WHERE v2.item_id = i.id)",
            (sid,),
        )
        out: dict[str, dict] = {}
        for r in rows:
            out[r["key"]] = {
                "extra": loads(r["extra"]) or {},
                "item_kind": r["item_kind"],
                "key": r["key"],
                "name": r["name"],
                "vid": r["vid"],
            }
        return out

    def close(self) -> None:
        self.idx.close()


# ------------------------------------------------------------------ OAuth PKCE


def test_microsoft_scope_normalization_and_registry():
    assert normalize_scope("microsoft", "https://graph.microsoft.com/Mail.Read") == "Mail.Read"
    assert normalize_scope("microsoft", "https://graph.microsoft.com/Files.Read") == "Files.Read"
    assert normalize_scope("microsoft", "Mail.Read") == "Mail.Read"
    assert normalize_scope("google", "https://www.googleapis.com/auth/gmail.readonly") == (
        "https://www.googleapis.com/auth/gmail.readonly"
    )
    assert SOURCES.get("outlook") is OutlookConnector
    assert SOURCES.get("onedrive") is OneDriveConnector
    assert "outlook" in NEVER_IN_LAB
    assert KINDS["outlook"].spaces == ("private",)
    assert KINDS["onedrive"].provider == "microsoft"


def test_microsoft_pkce_public_client_without_secret(loopback_only):  # noqa: F811
    """Entra ID Desktop public app uses http://localhost:<port>, sends no
    client_secret, normalizes Graph URI scopes, and parses id_token identity."""
    fake = FakeMicrosoft(client_secret=None)
    client = OAuthClient(fake.client_id, None, "user")
    flow = OAuthFlow(MICROSOFT, client, (OUTLOOK_SCOPE, ONEDRIVE_SCOPE), fake)
    url = flow.start()
    try:
        parsed = urllib.parse.urlsplit(url)
        q = dict(urllib.parse.parse_qsl(parsed.query))
        assert parsed.hostname == "login.microsoftonline.com"
        assert q["redirect_uri"].startswith("http://localhost:")
        assert q["code_challenge_method"] == "S256"
        cb = fake.authorize(url)
        status, _ = browse(cb)
        assert status == 200
        toks, ident = flow.finish(timeout_s=5.0)
        assert ident["external_id"] == fake.sub
        assert ident["label"] == fake.email
        assert OUTLOOK_SCOPE in toks.scopes
        assert ONEDRIVE_SCOPE in toks.scopes
    finally:
        flow.cancel()


# -------------------------------------------------------- SSRF & token guards


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://graph.microsoft.com/v1.0/me",
        "https://evil.com/v1.0/me",
        "https://graph.microsoft.com.evil.com/v1.0/me",
        "https://graph.microsoft.com:8443/v1.0/me",
        "https://user:pass@graph.microsoft.com/v1.0/me",
    ],
)
def test_check_graph_link_rejects_untrusted_urls(bad_url):
    with pytest.raises(SourceFault):
        check_graph_link(bad_url)


def test_check_graph_link_accepts_graph():
    url = "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=abc"
    assert check_graph_link(url) == url


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://files.1drv.com/dl/1",
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/secret",
        "https://[::1]/secret",
        "https://evilsharepoint.com/dl/1",
        "https://sharepoint.com.evil.com/dl/1",
        "https://user@files.1drv.com/dl/1",
        "https://files.1drv.com:8443/dl/1",
        "https://attacker.example/file.pdf",
    ],
)
def test_check_download_url_blocks_ssrf(bad_url):
    with pytest.raises(SourceFault):
        check_download_url(bad_url)


@pytest.mark.parametrize(
    "good_url",
    [
        "https://files.1drv.com/dl/abc",
        "https://contoso-my.sharepoint.com/personal/u/_layouts/15/download.aspx",
        "https://abc.livefilestore.com/y123",
        "https://eastus1-mediap.svc.ms/transform/pdf",
        "https://foo.microsoftpersonalcontent.com/dl/1",
    ],
)
def test_check_download_url_allows_microsoft_storage(good_url):
    assert check_download_url(good_url) == good_url


def test_download_presigned_strips_auth_and_enforces_limit(tmp_path):
    h = _MicrosoftHarness(tmp_path, (ONEDRIVE_SCOPE,))
    try:
        fid = h.fake.add_file("big.txt", b"x" * 100)
        api = MicrosoftApi(h.creds, h.acct.id)
        data = api.download_presigned(f"https://files.1drv.com/dl/{fid}", max_bytes=200)
        assert data == b"x" * 100
        with pytest.raises(SourceFault) as exc:
            api.download_presigned(f"https://files.1drv.com/dl/{fid}", max_bytes=50)
        assert exc.value.code == "too_large"
        dl_calls = [hdrs for _, u, hdrs in h.fake.calls if "files.1drv.com" in u]
        assert dl_calls and all("authorization" not in hdrs for hdrs in dl_calls)
    finally:
        h.close()


# ----------------------------------------------------------- Outlook connector


def test_outlook_sent_only_own_and_spoofed_from_stays_third_party(tmp_path, monkeypatch):
    """Authorship is fail-closed from SentItems only; a spoofed From: me in
    Inbox stays third_party and confidential."""
    monkeypatch.setattr(OutlookConnector, "rate", 1e9)
    h = _MicrosoftHarness(tmp_path, (OUTLOOK_SCOPE,))
    try:
        h.fake.add_message(
            subject="My real memo",
            body="Draft hypothesis for assay 42.",
            folder="SentItems",
            sender=h.fake.email,
            to="collab@uni.edu",
        )
        h.fake.add_message(
            subject="Spoofed inbox mail",
            body="Pretending to be from you in Inbox.",
            folder="Inbox",
            sender=h.fake.email,  # spoofed!
        )
        sid = h.add_and_scan({"account": h.acct.id, "filter": {"mode": "all"}, "kind": "outlook"})
        by_key = h.items_by_key(sid)
        assert len(by_key) == 2
        # Keys must be slash-safe hashed `<conv_hash>/<msg_hash>` (no raw Graph slashes)
        assert all(
            len(k.split("/")) == 2 and all(len(part) == 16 for part in k.split("/")) for k in by_key
        )

        sent_row = next(r for r in by_key.values() if r["name"] == "My real memo.eml")
        sent_doc = h.idx.document(sent_row["vid"])
        assert sent_doc is not None and not sent_doc.meta.get("third_party")
        assert buckets.bucket_of(h.idx, sent_row["vid"]).bucket == "own_work"
        assert sent_doc.meta.get("to") == ["collab@uni.edu"]

        spoof_row = next(r for r in by_key.values() if r["vid"] != sent_row["vid"])
        # Third-party received mail gets a neutral name (subject not leaked)
        assert spoof_row["name"].startswith("Received mail, ")
        spoof_doc = h.idx.document(spoof_row["vid"])
        assert spoof_doc is not None and spoof_doc.meta.get("third_party") is True
        assert buckets.bucket_of(h.idx, spoof_row["vid"]).bucket == "confidential"
        assert spoof_doc.markdown == ""
    finally:
        h.close()


def test_outlook_mine_mode_forwards_and_thread_duplicate_quarantine(tmp_path, monkeypatch):
    """mode=mine pulls SentItems + matching thread replies, skips unrelated
    Inbox mail, quarantines forwarded attachments & thread-duplicate attachments."""
    monkeypatch.setattr(OutlookConnector, "rate", 1e9)
    h = _MicrosoftHarness(tmp_path, (OUTLOOK_SCOPE,))
    try:
        shared_pdf = b"%PDF-1.4 peer protocol bytes"
        mid_peer, conv = h.fake.add_message(
            subject="Protocol review",
            body="Please review our attached protocol.",
            folder="Inbox",
            sender="peer@uni.edu",
            attachments=(("peer.pdf", "application/pdf", shared_pdf),),
        )
        mid_reply, _ = h.fake.add_message(
            subject="Re: Protocol review",
            body="Looks promising, re-attaching for reference.",
            folder="SentItems",
            conversation=conv,
            attachments=(
                ("peer_copy.pdf", "application/pdf", shared_pdf),
                ("my_notes.md", "text/markdown", b"# My own notes\nOriginal analysis."),
            ),
        )
        mid_fwd, _ = h.fake.add_message(
            subject="Fwd: External report",
            body="FYI passing this along.",
            folder="SentItems",
            attachments=(("external.md", "text/markdown", b"# Third-party report"),),
        )
        mid_unrelated, _ = h.fake.add_message(
            subject="Unrelated cold pitch",
            body="Buy lab supplies now.",
            folder="Inbox",
            sender="sales@vendor.com",
        )

        sid = h.add_and_scan({"account": h.acct.id, "filter": {"mode": "mine"}, "kind": "outlook"})
        rows = list(h.items_by_key(sid).values())
        fetch_ids = {(r["extra"].get("fetch") or {}).get("id") for r in rows}
        assert mid_unrelated not in fetch_ids
        assert {mid_peer, mid_reply, mid_fwd} <= fetch_ids

        # Find attachments by (fetch.id, fetch.attachment)
        att_by_ref = {
            (r["extra"]["fetch"]["id"], r["extra"]["fetch"]["attachment"]): r
            for r in rows
            if r["item_kind"] == "email_attachment"
        }
        # Peer attachment, thread-duplicate re-attachment, and forwarded attachment -> third_party
        for ref in ((mid_peer, 1), (mid_reply, 1), (mid_fwd, 1)):
            row = att_by_ref[ref]
            doc = h.idx.document(row["vid"])
            assert doc is not None and doc.meta.get("third_party") is True, ref
            assert buckets.bucket_of(h.idx, row["vid"]).bucket == "confidential", ref

        # Own original attachment on non-forwarded SentItems message -> own_work
        own_att = att_by_ref[(mid_reply, 2)]
        assert own_att["name"] == "my_notes.md"
        own_doc = h.idx.document(own_att["vid"])
        assert own_doc is not None and not own_doc.meta.get("third_party")
        assert buckets.bucket_of(h.idx, own_att["vid"]).bucket == "own_work"
    finally:
        h.close()


def test_outlook_delta_delete_expired_410_refetch_and_kind_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(OutlookConnector, "rate", 1e9)
    h = _MicrosoftHarness(tmp_path, (OUTLOOK_SCOPE,))
    try:
        mid_keep, _ = h.fake.add_message(
            subject="Keep me",
            body="Initial text.",
            folder="SentItems",
            attachments=(("notes.txt", "text/plain", b"attachment content"),),
        )
        mid_del, _ = h.fake.add_message(subject="Delete me", body="Bye.", folder="SentItems")
        sid = h.add_and_scan({"account": h.acct.id, "filter": {"mode": "all"}, "kind": "outlook"})
        rows = list(h.items_by_key(sid).values())
        assert len(rows) == 3  # 2 msgs + 1 attachment

        conn = OutlookConnector.from_config(
            {"account": h.acct.id, "filter": {"mode": "all"}, "kind": "outlook"},
            SourceContext(http=h.fake, credentials=h.creds),
        )
        att_row = next(r for r in rows if r["name"] == "notes.txt")
        msg_row = next(r for r in rows if r["name"] == "Keep me.eml")
        assert conn.fetch(att_row["key"], att_row["extra"]) == b"attachment content"
        assert b"Initial text." in conn.fetch(msg_row["key"], msg_row["extra"])

        # Delete + 410 expired delta link -> full reconcile removes deleted message
        h.fake.delete_message(mid_del)
        h.fake.expire_mail_delta()
        h.idx.scan([sid], process=True)
        remaining_ids = {
            (r["extra"].get("fetch") or {}).get("id") for r in h.items_by_key(sid).values()
        }
        assert mid_keep in remaining_ids and mid_del not in remaining_ids

        assert classify(None, ItemInfo(source_kind="outlook")).kind == "correspondence"
    finally:
        h.close()


# ----------------------------------------------------------- OneDrive connector


def test_onedrive_ownership_personal_shared_folder_path_and_delta(tmp_path, monkeypatch):
    """OneDrive matches ownership by ID (Personal) or email (Business), marks
    shared/remote/other-owner files third_party without folder_path, unquotes
    space-separated sensitive folder paths (Due%20Diligence -> confidential),
    handles missing delta downloadUrl fallback, deletes, and 410 reconcile."""
    monkeypatch.setattr(OneDriveConnector, "rate", 1e9)
    h = _MicrosoftHarness(tmp_path, (ONEDRIVE_SCOPE,))
    try:
        lab_dir = h.fake.add_folder("Lab Notes")
        dd_dir = h.fake.add_folder("Due Diligence")

        f_own = h.fake.add_file(
            "protocol.md",
            b"# Protocol\nMy own experimental steps.",
            parent=lab_dir,
            creator_id=h.fake.sub,
            creator_email=None,
            last_modifier_email="coauthor@uni.edu",
            omit_delta_download_url=True,
        )
        f_dd = h.fake.add_file(
            "cap_table.md",
            b"# Notes\nTerm sheet review.",
            parent=dd_dir,
            creator_email=h.fake.email,
        )
        f_ext = h.fake.add_file(
            "external_paper.md",
            b"# External Draft\nWritten by peer.",
            parent=lab_dir,
            creator_email="other@uni.edu",
            shared_owner_email="other@uni.edu",
        )
        f_rem = h.fake.add_file(
            "remote_doc.md",
            b"# Remote\nShared folder item.",
            parent=lab_dir,
            creator_email=h.fake.email,
            remote=True,
        )

        sid = h.add_and_scan(
            {"account": h.acct.id, "include": {"my_drive": True}, "kind": "onedrive"}
        )
        by_key = h.items_by_key(sid)
        assert set(by_key) == {f_own, f_dd, f_ext, f_rem}

        own = by_key[f_own]
        assert own["name"] == "protocol.md"
        own_doc = h.idx.document(own["vid"])
        assert own_doc is not None and not own_doc.meta.get("third_party")
        assert buckets.bucket_of(h.idx, own["vid"]).bucket == "own_work"
        assert own["extra"]["folder_path"] == "Lab Notes"
        assert own["extra"]["last_modifying_user"] == "coauthor@uni.edu"

        dd = by_key[f_dd]
        assert dd["extra"]["folder_path"] == "Due Diligence"
        assert buckets.bucket_of(h.idx, dd["vid"]).bucket == "confidential"

        for fid in (f_ext, f_rem):
            row = by_key[fid]
            assert row["name"].startswith("Shared file, "), fid
            doc = h.idx.document(row["vid"])
            assert doc is not None and doc.meta.get("third_party") is True, fid
            assert buckets.bucket_of(h.idx, row["vid"]).bucket == "confidential", fid
            assert "folder_path" not in row["extra"], fid

        ctx = SourceContext(http=h.fake, credentials=h.creds)
        top = OneDriveConnector.choices(ctx, h.acct)["items"]
        assert top[0]["id"] == "my_drive"
        kids = OneDriveConnector.choices(ctx, h.acct, "my_drive")["items"]
        assert {k["name"] for k in kids} == {"Lab Notes", "Due Diligence"}
        conn = OneDriveConnector.from_config(
            {"account": h.acct.id, "include": {"my_drive": True}, "kind": "onedrive"}, ctx
        )
        assert conn.fetch(own["key"], own["extra"]) == b"# Protocol\nMy own experimental steps."

        h.fake.delete_file(f_own)
        h.fake.expire_drive_delta()
        h.idx.scan([sid], process=True)
        assert f_own not in h.items_by_key(sid)
    finally:
        h.close()


def test_ui_lab_client_microsoft_optional_secret_and_outlook_preset_refused(member):  # noqa: F811
    """Lab settings accepts a Microsoft UUID client ID with NO client secret
    (Entra Desktop public app), and Outlook refuses non-confidential bucket_preset."""
    svc, tc = member
    lab_id = make_lab(svc)

    ms_id = "11111111-2222-3333-4444-555555555555"
    bad = put_client(tc, lab_id, "microsoft", client_id="not-a-uuid")
    assert bad.status_code == 400 and bad.json()["code"] == "bad_client_id"

    ok = put_client(tc, lab_id, "microsoft", client_id=ms_id)
    assert ok.status_code == 200, ok.text
    assert ok.json()["clients"]["microsoft"] == {"client_id": ms_id, "has_secret": False}
    # Admin can add a secret and later clear it without deleting the Microsoft client
    with_sec = put_client(tc, lab_id, "microsoft", client_id=ms_id, client_secret="ms-sec-1")  # noqa: S106
    assert with_sec.status_code == 200
    assert with_sec.json()["clients"]["microsoft"] == {"client_id": ms_id, "has_secret": True}
    cleared = put_client(tc, lab_id, "microsoft", client_id=ms_id, clear_secret=True)
    assert cleared.status_code == 200
    assert cleared.json()["clients"]["microsoft"] == {"client_id": ms_id, "has_secret": False}
    kinds = {k["kind"]: k for k in tc.get("/api/source-kinds").json()["kinds"]}
    assert kinds["onedrive"]["available"] is True
    assert kinds["outlook"]["available"] is True
    assert kinds["outlook"]["spaces"] == ["private"]

    with pytest.raises(Exception) as exc_info:
        svc.sources._check_bucket_preset("outlook", "own_work")
    assert "Mail stays protected" in str(exc_info.value)
    assert svc.sources._check_bucket_preset("outlook", "auto") == "auto"
    assert svc.sources._check_bucket_preset("outlook", "confidential") == "confidential"


def test_review_hardening_onedrive_unknown_creator_expired_401_and_outlook_dedup(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(OneDriveConnector, "rate", 1e9)
    monkeypatch.setattr(OutlookConnector, "rate", 1e9)

    # 1. Malformed port and bare leading-dot suffix raise SourceFault (never ValueError)
    with pytest.raises(SourceFault):
        check_graph_link("https://graph.microsoft.com:bad/v1.0/me")
    with pytest.raises(SourceFault):
        check_download_url("https://files.1drv.com:bad/dl/1")
    with pytest.raises(SourceFault):
        check_download_url("https://.1drv.com/dl/1")

    # 2. OneDrive missing createdBy fails CLOSED as third_party + no folder_path,
    #    and expired pre-signed 401 refreshes link once without tainting account!
    od_dir = tmp_path / "od"
    od_dir.mkdir()
    h_od = _MicrosoftHarness(od_dir, (ONEDRIVE_SCOPE,))
    try:
        lab_dir = h_od.fake.add_folder("Lab Notes")
        f_anon = h_od.fake.add_file("anon.md", b"# Migrated", parent=lab_dir)
        h_od.fake.drive_items[f_anon].pop("createdBy", None)

        f_retry = h_od.fake.add_file("retry.md", b"# Own text", parent=lab_dir)
        h_od.fake.fail_next_download(401)  # first pre-signed download returns 401 (expired link)

        sid = h_od.add_and_scan(
            {"account": h_od.acct.id, "include": {"my_drive": True}, "kind": "onedrive"}
        )
        by_key = h_od.items_by_key(sid)
        assert by_key[f_anon]["name"].startswith("Shared file, ")
        assert "folder_path" not in by_key[f_anon]["extra"]
        assert buckets.bucket_of(h_od.idx, by_key[f_anon]["vid"]).bucket == "confidential"

        # 401 on pre-signed link recovered via fresh link without marking account auth_expired
        assert f_retry in by_key
        assert h_od.creds.account(h_od.acct.id).status == "ok"
    finally:
        h_od.close()

    # 3. Outlook mode=mine fetches each sent message /$value ONCE (no double download),
    #    choices() excludes Deleted Items / Junk Email / Drafts, and live sync continues after cap.
    ol_dir = tmp_path / "ol"
    ol_dir.mkdir()
    h_ol = _MicrosoftHarness(ol_dir, (OUTLOOK_SCOPE,))
    try:
        mid1, conv = h_ol.fake.add_message(subject="Thread 1", body="First.", folder="SentItems")
        mid2, _ = h_ol.fake.add_message(
            subject="Thread 1", body="Follow-up.", folder="SentItems", conversation=conv
        )
        h_ol.fake.add_message(
            subject="Re: Thread 1", body="Peer reply.", folder="Inbox", conversation=conv
        )

        # choices() must exclude Deleted Items, Junk Email, Drafts
        ctx = SourceContext(http=h_ol.fake, credentials=h_ol.creds)
        ch_names = {c["name"] for c in OutlookConnector.choices(ctx, h_ol.acct)["labels"]}
        assert "Inbox" in ch_names and "Sent Items" in ch_names
        assert not ({"Deleted Items", "Junk Email", "Drafts"} & ch_names)

        h_ol.fake.calls.clear()
        sid = h_ol.add_and_scan(
            {"account": h_ol.acct.id, "filter": {"mode": "mine"}, "kind": "outlook"}
        )
        val_calls = [u for _, u, _ in h_ol.fake.calls if u.endswith("/$value")]
        assert len(val_calls) == 3  # 3 distinct messages, ZERO double-downloads
        conv_queries = [u for _, u, _ in h_ol.fake.calls if "/me/messages?" in u]
        assert len(conv_queries) == 1  # conversation queried ONCE despite 2 sent msgs
        assert len(h_ol.items_by_key(sid)) == 3
    finally:
        h_ol.close()
