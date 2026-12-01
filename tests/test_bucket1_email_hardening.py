"""Bucket 1 tests: email privacy, MIME/HTML parsing, inline document attachments,
forwarded/thread-duplicate attachment quarantine, and collaborator metadata.
No network."""

from __future__ import annotations

import email
import email.policy
from email.message import EmailMessage

import pytest
from indexkit import KEY
from sourcekit import creds_for, fake_client, google_account

from anagram.identity.app.keystore import MemoryKeystore
from anagram.local.api import lens_items
from anagram.local.index import retrieve
from anagram.local.index.extract import (
    extract_eml,
    html_to_split_text,
    is_forwarded_email,
    mime_attachments,
)
from anagram.local.index.local import LocalIndex
from anagram.local.index.spaces import PRIVATE_SCOPE
from anagram.local.index.store import loads
from anagram.local.sources import connector_from_config
from anagram.local.sources import source_state as ss
from anagram.local.sources.fake_google import FakeGoogle
from anagram.local.sources.gdrive import GoogleDriveConnector
from anagram.local.sources.gmail import GmailConnector, attachments
from anagram.local.sources.oauth import DRIVE_SCOPE, GMAIL_SCOPE
from anagram.local.understanding import buckets

pytestmark = pytest.mark.usefixtures("no_network")

ME = "mira@example.org"
TP_CANARY = "xylophone_pitch_deck_9911"
OWN_CANARY = "zymoquartz_own_synthesis_4422"
QUOTE_CANARY = "quillionate_quoted_html_7733"


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _env(tmp_path, monkeypatch):
    monkeypatch.setattr(GmailConnector, "rate", 1e9)
    monkeypatch.setattr(GoogleDriveConnector, "rate", 1e9)
    fake = FakeGoogle(email=ME)
    clock = Clock()
    idx = LocalIndex(tmp_path / "index.sqlite", KEY, http=fake, clock=clock)
    creds = creds_for(MemoryKeystore(), idx.store, fake, clock, google=fake_client(fake))
    idx.credentials = creds
    idx.owner_emails = frozenset({ME})
    acct = google_account(creds, fake, clock(), GMAIL_SCOPE, DRIVE_SCOPE)
    return fake, clock, idx, acct


def _add_gmail(idx, clock, acct, flt: dict | None = None) -> str:
    conf: dict = {"account": acct.id, "kind": "gmail"}
    if flt is not None:
        conf["filter"] = flt
    sid = idx.add_source(connector_from_config(conf))
    idx.connectors.pop(sid, None)
    ss.ensure(idx.store, sid, clock(), account_id=acct.id)
    return sid


def _put_raw(
    fake_gmail,
    raw: bytes,
    *,
    sent: bool = False,
    sender: str | None = None,
    labels: tuple[str, ...] = ("INBOX",),
    thread: str | None = None,
):
    mid, tid = fake_gmail.add_message(
        subject="placeholder",
        body="placeholder",
        sender=sender,
        sent=sent,
        labels=labels,
        thread=thread,
    )
    fake_gmail.messages[mid]["raw"] = raw
    return mid, tid


def _build_eml(
    *,
    sender: str,
    to: str = "colleague@uni.example",
    cc: str = "",
    subject: str = "Update",
    plain: str | None = None,
    html: str | None = None,
    parts: list[tuple[str, str, bytes, str]] = (),
    nested_eml: bytes | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    msg["Subject"] = subject
    msg["Date"] = "Mon, 02 Nov 2026 10:00:00 +0000"
    if plain is not None:
        msg.set_content(plain)
        if html is not None:
            msg.add_alternative(html, subtype="html")
    elif html is not None:
        msg.set_content(html, subtype="html")
    else:
        msg.set_content("")
    for fname, ctype, data, disp in parts:
        main, sub = ctype.split("/", 1)
        msg.add_attachment(data, maintype=main, subtype=sub, filename=fname, disposition=disp)
    if nested_eml is not None:
        inner_msg = email.message_from_bytes(nested_eml, policy=email.policy.default)
        msg.add_attachment(
            inner_msg,
            filename="forwarded.eml",
            disposition="attachment",
        )
    return msg.as_bytes()


# ------------------------------------------------------- HTML-only email fallback


def test_html_only_own_email_splits_gmail_and_outlook_quotes():
    html = f"""<html><head><title>Ignored</title><style>.x{{color:red}}</style></head>
    <body>
      <!-- secret comment ignored -->
      <script>alert('bad')</script>
      <p>Here is my {OWN_CANARY} analysis.</p>
      <div class="gmail_quote_container">
        <div class="gmail_attr">On Mon, Peer wrote:</div>
        <blockquote class="gmail_quote">Confidential {QUOTE_CANARY} details.</blockquote>
      </div>
    </body></html>"""
    raw = _build_eml(sender=ME, subject="Analysis", html=html)
    ex = extract_eml(raw, "a.eml", "message/rfc822", owner_emails=frozenset({ME}), own=True)
    assert OWN_CANARY in ex.text
    assert QUOTE_CANARY not in ex.text
    assert QUOTE_CANARY in ex.quoted
    assert "alert" not in ex.text and "alert" not in ex.quoted
    assert "color:red" not in ex.text and "secret comment" not in ex.text


def test_whitespace_plain_falls_back_to_html_and_splits_outlook_table():
    html = f"""<html><body>
      <div>My {OWN_CANARY} reply.</div>
      <table><tr><td><b>From:</b></td><td>Alice &lt;alice@uni.example&gt;</td></tr>
             <tr><td><b>Sent:</b></td><td>Mon, 2 Nov 2026</td></tr>
             <tr><td><b>Subject:</b></td><td>Confidential</td></tr></table>
      <div>Secret {QUOTE_CANARY} payload.</div>
    </body></html>"""
    raw = _build_eml(sender=ME, subject="Re: Confidential", plain="   \n\t  ", html=html)
    ex = extract_eml(raw, "a.eml", "message/rfc822", owner_emails=frozenset({ME}), own=True)
    assert OWN_CANARY in ex.text
    assert QUOTE_CANARY not in ex.text
    assert QUOTE_CANARY in ex.quoted
    assert ex.title is None  # Re: subject quoted


def test_html_only_received_email_routes_all_text_to_quoted():
    html = f"<html><body><p>External {QUOTE_CANARY} message</p></body></html>"
    raw = _build_eml(sender="peer@uni.example", subject="External Deck", html=html)
    ex = extract_eml(raw, "r.eml", "message/rfc822", owner_emails=frozenset({ME}), own=False)
    assert ex.text == ""
    assert ex.title is None
    assert QUOTE_CANARY in ex.quoted
    assert "External Deck" in ex.quoted
    assert ex.meta == {"date": "Mon, 02 Nov 2026 10:00:00 +0000", "third_party": True}


def test_html_bogus_charset_and_deep_nesting_do_not_crash():
    msg = EmailMessage()
    msg["From"] = ME
    msg["Subject"] = "Weird charset"
    msg["Date"] = "Mon, 02 Nov 2026 10:00:00 +0000"
    msg.set_content(
        f"<div>{OWN_CANARY}</div>" + ("<div>" * 300) + "ok" + ("</div>" * 300),
        subtype="html",
    )
    msg.set_param("charset", "bogus-nonexistent-charset-999")
    ex = extract_eml(msg.as_bytes(), "x.eml", "message/rfc822", own=True)
    assert OWN_CANARY in ex.text

    own_txt, q_txt = html_to_split_text(
        f"<p>{OWN_CANARY}</p><div id='divRplyFwdMsg'><p>{QUOTE_CANARY}</p></div>"
    )
    assert OWN_CANARY in own_txt and QUOTE_CANARY not in own_txt and QUOTE_CANARY in q_txt


# -------------------------------------------- inline attachments & refetch order


def test_inline_document_attachments_captured_without_shifting_explicit_indices():
    sig_png = b"\x89PNG\r\n\x1a\nfake"
    inline_pdf = b"%PDF-1.4 inline apple mail pdf"
    explicit_txt = b"explicit attachment text"
    # Place inline parts BEFORE the explicit attachment in the MIME tree.
    raw = _build_eml(
        sender=ME,
        subject="Report",
        plain="See attached.",
        parts=[
            ("sig.png", "image/png", sig_png, "inline"),
            ("apple_inline.pdf", "application/pdf", inline_pdf, "inline"),
            ("explicit.txt", "text/plain", explicit_txt, "attachment"),
        ],
    )
    found = attachments(raw)
    # Explicit attachment MUST keep index 1 (refetch safety); inline PDF appended at index 2;
    # inline signature PNG excluded.
    assert [n for n, _ in found] == ["explicit.txt", "apple_inline.pdf"]
    assert found[0][1] == explicit_txt
    assert found[1][1] == inline_pdf


# --------------------------- forwarded & nested rfc822 & thread-dup quarantine


def test_forwarded_rfc2047_and_nested_rfc822_attachments_quarantined(tmp_path, monkeypatch):
    fake, clock, idx, acct = _env(tmp_path, monkeypatch)
    try:
        # 1. RFC 2047 encoded "Fwd: Pitch Deck — Café" with TXT attachment
        fwd_raw = _build_eml(
            sender=ME,
            subject="Fwd: Pitch Deck — Café",
            plain="Passing this along.",
            parts=[("pitch.txt", "text/plain", TP_CANARY.encode(), "attachment")],
        )
        assert b"=?utf-8?" in fwd_raw.lower()
        m1, t1 = _put_raw(fake.gmail, fwd_raw, sent=True)

        # 2. Forward as Attachment (nested message/rfc822) with innocuous outer subject "FYI"
        inner = _build_eml(
            sender="founder@startup.example",
            subject="Confidential",
            plain="Inner body.",
            parts=[("term_sheet.txt", "text/plain", TP_CANARY.encode(), "attachment")],
        )
        nested_raw = _build_eml(
            sender=ME,
            subject="FYI",
            plain="See attached.",
            nested_eml=inner,
        )
        m2, t2 = _put_raw(fake.gmail, nested_raw, sent=True)

        # 3. Body forward marker without Fwd: subject
        body_fwd_raw = _build_eml(
            sender=ME,
            subject="Look at this",
            plain="Thoughts?\n\nBegin forwarded message:\n\nFrom: Alice <a@b.org>",
            parts=[("memo.txt", "text/plain", TP_CANARY.encode(), "attachment")],
        )
        m3, t3 = _put_raw(fake.gmail, body_fwd_raw, sent=True)

        sid = _add_gmail(idx, clock, acct)
        idx.scan([sid], process=True)

        for key in (f"{t1}/{m1}/a1", f"{t2}/{m2}/a1", f"{t3}/{m3}/a1"):
            row = idx.store.one(
                "SELECT i.name, v.id AS vid, v.extra FROM item i JOIN version v ON v.item_id = i.id"
                " WHERE i.source_id = ? AND i.key = ?",
                (sid, key),
            )
            assert row is not None, f"missing attachment {key}"
            extra = loads(row["extra"]) or {}
            assert extra.get("third_party") is True
            assert row["name"].startswith("Attachment 1 of received mail, ")
            assert buckets.bucket_of(idx, row["vid"]).bucket == "confidential"

        # Canary must never leak into own chunks or lens_items
        own_chunks = idx.store.q("SELECT text FROM chunk")
        assert all(TP_CANARY not in r["text"] for r in own_chunks)
        assert all(TP_CANARY not in it.text for it in lens_items(idx))
        # Still searchable privately as context
        hits = retrieve.search(idx, TP_CANARY, scope=PRIVATE_SCOPE)
        assert hits and all(h.third_party for h in hits)
    finally:
        idx.close()


def test_thread_duplicate_attachment_quarantined_out_of_order(tmp_path, monkeypatch):
    fake, clock, idx, acct = _env(tmp_path, monkeypatch)
    try:
        shared_doc = f"Confidential applicant doc {TP_CANARY}".encode()
        own_doc = f"My own protocol {OWN_CANARY}".encode()

        # Received first, then SENT reply re-attaching same doc + own doc
        rec_raw = _build_eml(
            sender="applicant@uni.example",
            to=ME,
            subject="Application",
            plain="Please review.",
            parts=[("app.txt", "text/plain", shared_doc, "attachment")],
        )
        _, t1 = _put_raw(fake.gmail, rec_raw, sender="applicant@uni.example", sent=False)
        rep_raw = _build_eml(
            sender=ME,
            to="panel@uni.example",
            subject="Re: Application",
            plain="Sharing our protocol too.",
            parts=[
                ("app_copy.txt", "text/plain", shared_doc, "attachment"),
                ("my_protocol.txt", "text/plain", own_doc, "attachment"),
            ],
        )
        m_rep, _ = _put_raw(fake.gmail, rep_raw, sent=True, thread=t1)

        sid = _add_gmail(idx, clock, acct, flt={"mode": "all"})
        # In mode=all, FakeGmail lists newest messages first, so m_rep is synced BEFORE rec_raw!
        idx.scan([sid], process=True)

        # Re-attached copy of received doc MUST be retroactively quarantined
        dup_row = idx.store.one(
            "SELECT i.name, v.id AS vid, v.extra FROM item i JOIN version v ON v.item_id = i.id"
            " WHERE i.source_id = ? AND i.key = ?",
            (sid, f"{t1}/{m_rep}/a1"),
        )
        assert dup_row is not None
        assert (loads(dup_row["extra"]) or {}).get("third_party") is True
        assert dup_row["name"].startswith("Attachment 1 of received mail, ")
        assert buckets.bucket_of(idx, dup_row["vid"]).bucket == "confidential"

        # User's own new protocol attachment MUST stay own_work
        own_row = idx.store.one(
            "SELECT i.name, v.id AS vid, v.extra FROM item i JOIN version v ON v.item_id = i.id"
            " WHERE i.source_id = ? AND i.key = ?",
            (sid, f"{t1}/{m_rep}/a2"),
        )
        assert own_row is not None
        assert not (loads(own_row["extra"]) or {}).get("third_party")
        assert own_row["name"] == "my_protocol.txt"
        assert buckets.bucket_of(idx, own_row["vid"]).bucket == "own_work"

        # Canary must never be in chunk
        assert all(TP_CANARY not in r["text"] for r in idx.store.q("SELECT text FROM chunk"))
        assert any(OWN_CANARY in r["text"] for r in idx.store.q("SELECT text FROM chunk"))
    finally:
        idx.close()


def test_is_forwarded_email_handles_normal_outlook_reply_without_false_positive():
    raw = _build_eml(
        sender=ME,
        subject="Re: Protocol",
        plain="Here is my draft.\n\n-----Original Message-----\nFrom: Peer\nSent: Mon",
    )
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    assert is_forwarded_email(msg) is False
    assert mime_attachments(raw) == []


# --------------------------------------------------- collaborator email metadata


def test_collaborator_emails_collects_sent_recipients_and_drive_modifier_only(
    tmp_path, monkeypatch
):
    fake, clock, idx, acct = _env(tmp_path, monkeypatch)
    try:
        # Own SENT email with To and Cc (with display names) + noreply
        sent_raw = _build_eml(
            sender=ME,
            to="Alice Smith <Alice@Lab.Org>, NoReply <noreply@service.example>",
            cc="Bob Jones <bob@institute.edu>",
            subject="Experiment",
            plain=f"Working on {OWN_CANARY}.",
        )
        _put_raw(fake.gmail, sent_raw, sent=True)

        # Received email (third-party): its addresses must NOT leak into collaborator_emails
        rec_raw = _build_eml(
            sender="stranger@external.org",
            to="secret-cc@external.org",
            subject="Cold outreach",
            plain="Hello.",
        )
        _put_raw(fake.gmail, rec_raw, sender="stranger@external.org", sent=False)

        gsid = _add_gmail(idx, clock, acct, flt={"mode": "all"})

        # Drive: shared-drive file modified by a collaborator + other-owner file (third_party)
        sd_id = fake.add_drive("Team Drive")
        fid_shared = fake.add_file(
            "notes.md",
            b"Shared notes",
            parent=sd_id,
            mime="text/markdown",
        )
        fake.files[fid_shared]["lastModifyingUser"] = {"emailAddress": "carol@team.org"}
        fid_ext = fake.add_file(
            "external.md",
            b"Not mine",
            parent=fake.root_id,
            mime="text/markdown",
            owner="outsider@other.org",
        )
        fake.files[fid_ext]["lastModifyingUser"] = {"emailAddress": "outsider2@other.org"}
        dsid = idx.add_source(
            connector_from_config(
                {
                    "account": acct.id,
                    "include": {"folders": [], "my_drive": True, "shared_drives": [sd_id]},
                    "kind": "gdrive",
                }
            )
        )
        idx.connectors.pop(dsid, None)
        ss.ensure(idx.store, dsid, clock(), account_id=acct.id)

        idx.scan([gsid, dsid], process=True)

        collabs = idx.collaborator_emails()
        assert "alice@lab.org" in collabs
        assert "bob@institute.edu" in collabs
        assert "carol@team.org" in collabs
        assert ME not in collabs
        assert "noreply@service.example" not in collabs
        assert "stranger@external.org" not in collabs
        assert "secret-cc@external.org" not in collabs
        assert "outsider@other.org" not in collabs
        assert "outsider2@other.org" not in collabs
    finally:
        idx.close()


def test_malformed_rfc2047_headers_idna_charset_html5_head_and_rv_subject():
    # Malformed RFC 2047 encoded-word must never crash extract_eml or safe_header_dict
    raw = b"From: =?utf-8?B?!!!?=\r\nTo: =?utf-8?B?!!!?=\r\nSubject: Hi\r\n\r\nHello"
    res = extract_eml(raw, "bad.eml", "message/rfc822", own=False)
    assert res.meta.get("third_party") is True

    # Spanish RV: subject must move to quoted, not leak into title/markdown
    rv_raw = (
        f"From: {ME}\r\nTo: peer@lab.org\r\nSubject: RV: Secret Valuation\r\n\r\nMy note."
    ).encode()
    rv_res = extract_eml(rv_raw, "rv.eml", "message/rfc822", owner_emails=frozenset({ME}), own=True)
    assert rv_res.title is None
    assert "Secret Valuation" not in rv_res.text
    assert "Secret Valuation" in rv_res.quoted

    # HTML5 without </head> must still extract body text
    own_html, _ = html_to_split_text(
        "<html><head><title>Subj</title><body><p>Hello world</p></body></html>"
    )
    assert "Hello world" in own_html
    assert "Subj" not in own_html

    # Unsupported error-handling charset ("idna") must not raise UnicodeError
    idna_raw = (
        f"From: {ME}\r\nSubject: Test\r\nContent-Type: text/plain; charset=idna\r\n\r\nSafe text."
    ).encode()
    idna_res = extract_eml(idna_raw, "idna.eml", "message/rfc822", own=True)
    assert "Safe text." in idna_res.text


def test_is_forwarded_email_re_fwd_and_html_forward_class():
    import email
    import email.message
    import email.policy

    # Re: Fwd: subject prefix
    m1 = email.message.EmailMessage()
    m1["Subject"] = "Re: Fwd: External Deck"
    m1.set_content("See attached.")
    assert is_forwarded_email(m1) is True

    # Multipart/alternative with non-matching plain + HTML forward container class
    m2 = email.message.EmailMessage()
    m2["Subject"] = "Updated title"
    m2.set_content("FYI")
    m2.add_alternative(
        '<div>FYI</div><div class="moz-forward-container">Original text</div>',
        subtype="html",
    )
    assert is_forwarded_email(m2) is True


def test_after_sync_runs_even_when_later_batch_faults(tmp_path):
    from anagram.local.sources.http import SourceFault
    from anagram.local.sources.sync import Cursor, Upsert

    called: list[str] = []

    class _PartialFaultConnector:
        kind = "partial_fault"
        label = "Partial"
        refetchable = False
        own = True

        def config(self):
            return {"kind": self.kind}

        def describe(self):
            return self.label

        def sync(self, ctx):
            from anagram.core.crypto.chunked import hash_bytes
            from anagram.local.sources.base import EvidenceItem

            yield Upsert(
                EvidenceItem(
                    key="k1",
                    kind="file",
                    name="a.txt",
                    media_type="text/plain",
                    ref="k1",
                    digest=hash_bytes(b"hello"),
                    data=b"hello",
                )
            )
            yield Cursor({"step": 1})
            raise SourceFault("rate_limited", "later batch hit 429")

        def after_sync(self, index, sid):
            called.append(sid)

    idx = LocalIndex(tmp_path / "idx.sqlite", KEY, clock=Clock())
    try:
        conn = _PartialFaultConnector()
        sid = idx.add_source(conn)
        ss.ensure(idx.store, sid, 1_800_000_000.0)
        idx.scan([sid], process=False)
        assert ss.get(idx.store, sid, 1_800_000_000.0).fault["code"] == "rate_limited"
        assert called == [sid]
    finally:
        idx.close()
