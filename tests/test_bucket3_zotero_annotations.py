"""Bucket 3 tests: Zotero own notes & PDF annotations with strict third-party
highlight separation, record_item optional quoted compatibility, and safe local
.eml attachment metadata. No network."""

from __future__ import annotations

from email.message import EmailMessage

import pytest
from indexkit import KEY

from anagram.local.api import lens_items
from anagram.local.index import retrieve
from anagram.local.index.extract import extract_eml, extract_json
from anagram.local.index.local import LocalIndex
from anagram.local.index.spaces import PRIVATE_SCOPE
from anagram.local.sources.base import record_item
from anagram.local.sources.zotero import FakeZotero, ZoteroWebConnector
from anagram.local.understanding import buckets, kinds

pytestmark = pytest.mark.usefixtures("no_network")

ME = "mira@example.org"
QUOTE_CANARY = "quillionate_paper_highlight_8844"
COMMENT_CANARY = "zymoquartz_my_own_comment_3311"
NOTE_CANARY = "velvetine_my_own_note_5599"
HIGHLIGHT_ONLY_CANARY = "brindlewort_pure_highlight_6622"


def test_record_item_quoted_is_omitted_when_empty_and_type_safe():
    r1 = record_item(
        key="k1",
        kind="note",
        name="n",
        ref="r:1",
        record={"a": 1},
        text="hello",
        title="n",
        prose=True,
    )
    assert b'"quoted"' not in (r1.data or b"")

    r2 = record_item(
        key="k2",
        kind="note",
        name="n",
        ref="r:2",
        record={"a": 1},
        text="hello",
        quoted="third party quote",
        title="n",
        prose=True,
    )
    ex = extract_json(r2.data or b"", "r.json", "application/json")
    assert ex.text == "hello"
    assert ex.quoted == "third party quote"

    # Malformed non-string quoted/text fields in a local JSON record never crash
    bad = b'{"schema":"anagram.index.record.v1","kind":123,"text":456,"quoted":789,"title":1}'
    ex_bad = extract_json(bad, "bad.json", "application/json")
    assert ex_bad.text == "" and ex_bad.quoted == "" and ex_bad.title is None


def test_zotero_notes_and_annotations_privacy_buckets_and_relations(tmp_path):
    fake = FakeZotero(
        items=[
            {
                "id": "http://zotero.org/users/1/items/PAPER01",
                "type": "article-journal",
                "title": "Cryo-EM benchmarking",
                "issued": {"date-parts": [[2025]]},
            }
        ]
    )
    fake.add_note(
        "NOTE01",
        f"<p><strong>Follow-up idea</strong></p><script>bad()</script><p>We should test {NOTE_CANARY} next week.</p>",
        parent="PAPER01",
    )
    fake.add_annotation(
        "ANN01",
        comment=f"Need a calibration dataset for {COMMENT_CANARY}.",
        text=f"Exact third-party paper sentence {QUOTE_CANARY}.",
        parent="PAPER01",
    )
    fake.add_annotation(
        "ANN02",
        comment="",
        text=f"Highlight only excerpt {HIGHLIGHT_ONLY_CANARY}.",
        parent="PAPER01",
    )
    fake.add_annotation("ANN03", comment="", text="", annotation_type="image", parent="PAPER01")

    conn = ZoteroWebConnector(fake.user_id, fake.api_key, transport=fake)
    # Default config keeps exact backward-compatible dict shape
    assert conn.config() == {"kind": "zotero_web", "user_id": "1"}

    idx = LocalIndex(tmp_path / "index.sqlite", KEY, transport=fake)
    try:
        sid = idx.add_source(conn)
        idx.scan([sid], process=True)

        # Bibliography item stays reading / published_record
        v_paper = idx.current_version(sid, "http://zotero.org/users/1/items/PAPER01")
        assert v_paper is not None
        b_paper = buckets.bucket_of(idx, v_paper["id"])
        assert b_paper.bucket == "reading" and b_paper.artifact_class == "published_record"

        # User Zotero note -> own_work, working_asset, kind=note, script stripped
        v_note = idx.current_version(sid, "note:NOTE01")
        assert v_note is not None
        b_note = buckets.bucket_of(idx, v_note["id"])
        assert b_note.bucket == "own_work" and b_note.artifact_class == "working_asset"
        assert kinds.kind_of(idx, v_note["id"]).kind == "note"
        doc_note = idx.document(v_note["id"])
        assert (
            doc_note is not None
            and NOTE_CANARY in doc_note.markdown
            and "bad()" not in doc_note.markdown
        )

        # Commented PDF annotation -> own_work, title from comment ONLY, quote in context_chunk ONLY
        v_ann = idx.current_version(sid, "annotation:ANN01")
        assert v_ann is not None
        b_ann = buckets.bucket_of(idx, v_ann["id"])
        assert b_ann.bucket == "own_work" and b_ann.artifact_class == "working_asset"
        assert kinds.kind_of(idx, v_ann["id"]).kind == "note"
        doc_ann = idx.document(v_ann["id"])
        assert doc_ann is not None
        assert COMMENT_CANARY in doc_ann.markdown
        assert QUOTE_CANARY not in doc_ann.markdown
        assert QUOTE_CANARY not in (doc_ann.title or "")
        assert QUOTE_CANARY in doc_ann.quoted

        # Highlight-only annotation -> third_party / confidential, neutral name, context_chunk ONLY
        v_hl = idx.current_version(sid, "annotation:ANN02")
        assert v_hl is not None
        assert idx.is_third_party(v_hl["id"])
        assert buckets.bucket_of(idx, v_hl["id"]).bucket == "confidential"
        item_hl = idx.store.one(
            "SELECT name FROM item WHERE source_id = ? AND key = ?", (sid, "annotation:ANN02")
        )
        assert item_hl["name"] == "Highlight, 2026-11-15"

        # Image-only empty annotation skipped
        assert idx.current_version(sid, "annotation:ANN03") is None

        # Relations: annotates links note & annotation to parent paper
        rels = idx.relations("annotates")
        assert len(rels) == 2

        # Security check: third-party highlight canaries NEVER appear in chunk or lens_items
        own_chunks = [r["text"] for r in idx.store.q("SELECT text FROM chunk")]
        assert all(QUOTE_CANARY not in t and HIGHLIGHT_ONLY_CANARY not in t for t in own_chunks)
        assert any(NOTE_CANARY in t for t in own_chunks)
        assert any(COMMENT_CANARY in t for t in own_chunks)

        lens_texts = [it.text for it in lens_items(idx)]
        assert any(NOTE_CANARY in t for t in lens_texts)
        assert any(COMMENT_CANARY in t for t in lens_texts)
        assert all(QUOTE_CANARY not in t and HIGHLIGHT_ONLY_CANARY not in t for t in lens_texts)

        # Still privately searchable as context
        hits_q = retrieve.search(idx, QUOTE_CANARY, scope=PRIVATE_SCOPE)
        hits_hl = retrieve.search(idx, HIGHLIGHT_ONLY_CANARY, scope=PRIVATE_SCOPE)
        assert hits_q and all(h.third_party for h in hits_q)
        assert hits_hl and all(h.third_party for h in hits_hl)
    finally:
        idx.close()


def test_local_eml_attachment_meta_recorded_on_own_non_forwarded_only():
    def _eml(sender: str, subject: str, *, include_nested: bool = False) -> bytes:
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = "peer@uni.example"
        msg["Subject"] = subject
        msg["Date"] = "Mon, 02 Nov 2026 10:00:00 +0000"
        msg.set_content("Body.")
        msg.add_attachment(
            b"%PDF-1.4 x", maintype="application", subtype="pdf", filename="protocol.pdf"
        )
        msg.add_attachment(
            b"\x89PNG\r\n\x1a\nx",
            maintype="image",
            subtype="png",
            filename="sig.png",
            disposition="inline",
        )
        if include_nested:
            inner = EmailMessage()
            inner["From"] = "other@ext.org"
            inner["Subject"] = "Inner"
            inner.set_content("Inner.")
            inner.add_attachment(
                b"secret", maintype="text", subtype="plain", filename="secret_deck.txt"
            )
            msg.add_attachment(inner, filename="fwd.eml")
        return msg.as_bytes()

    ex_own = extract_eml(_eml(ME, "Protocol"), "p.eml", "message/rfc822", own=True)
    assert ex_own.meta.get("attachments") == ["protocol.pdf"]

    # Forwarded own email must NOT expose third-party attachment filenames in meta
    ex_fwd = extract_eml(_eml(ME, "Fwd: Pitch Deck"), "f.eml", "message/rfc822", own=True)
    assert "attachments" not in ex_fwd.meta

    ex_nested = extract_eml(
        _eml(ME, "FYI", include_nested=True), "n.eml", "message/rfc822", own=True
    )
    assert "attachments" not in ex_nested.meta

    # Received email must strip all metadata except date + third_party
    ex_rec = extract_eml(_eml("other@ext.org", "Deck"), "r.eml", "message/rfc822", own=False)
    assert ex_rec.meta == {"date": "Mon, 02 Nov 2026 10:00:00 +0000", "third_party": True}


def test_zotero_pdf_annotation_resolves_attachment_parent_and_kind_rules_preserve_email():
    from anagram.local.index.convert import Document
    from anagram.local.understanding.kind_rules import ItemInfo, classify

    # Real Zotero API v3: PDF annotation parentItem points to attachment -> paper
    fake = FakeZotero(
        items=[{"id": "PAPER1", "title": "Cryo-EM Methods", "type": "article-journal"}]
    )
    fake.add_attachment("ATT_PDF", parent="PAPER1")
    fake.add_annotation(
        "ANN_PDF",
        comment="Re-run with 2mM MgCl2.",
        text="Third-party highlight text.",
        parent="ATT_PDF",
    )
    conn = ZoteroWebConnector("1", fake.api_key, transport=fake, limit=500)
    assert conn.limit == 100  # clamped to Zotero v3 max limit
    by_key = {ev.key: ev for ev in conn.scan({})}
    assert "annotation:ANN_PDF" in by_key
    assert by_key["annotation:ANN_PDF"].extra["relations"] == [["annotates", "key:PAPER1"]]

    # Received email (third_party=True) must still classify as "correspondence", not "reference"
    rec_doc = Document(
        kind="email", title=None, markdown="", quoted="Hi", meta={"third_party": True}
    )
    assert classify(rec_doc, ItemInfo(source_kind="gmail", media_type="message/rfc822")).kind == (
        "correspondence"
    )
    # Highlight-only annotation stays "reference" both before (doc=None) and after conversion
    assert (
        classify(
            None,
            ItemInfo(
                kind="zotero_annotation",
                source_kind="zotero_web",
                extra={"third_party": True},
            ),
        ).kind
        == "reference"
    )
    hl_doc = Document(
        kind="zotero_annotation", title=None, markdown="", quoted="Q", meta={"third_party": True}
    )
    assert (
        classify(
            hl_doc,
            ItemInfo(
                kind="zotero_annotation",
                source_kind="zotero_web",
                extra={"third_party": True},
            ),
        ).kind
        == "reference"
    )
