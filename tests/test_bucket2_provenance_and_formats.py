"""Bucket 2 tests: Google Drive folder-path provenance, space-normalized
sensitive/reading dir matching, labspace confidential defense-in-depth, and
stdlib extractors for OpenDocument (ODT/ODS/ODP), RTF, and VTT/SRT transcripts.
No network."""

from __future__ import annotations

import io
import zipfile

import pytest
from indexkit import KEY
from sourcekit import creds_for, fake_client, google_account

from anagram.identity.app.keystore import MemoryKeystore
from anagram.local.api import lens_items
from anagram.local.index import retrieve
from anagram.local.index.extract import extract_odf, extract_rtf, extract_transcript
from anagram.local.index.local import LocalIndex
from anagram.local.index.media import ODP, ODS, ODT, SRT, VTT, sniff_bytes
from anagram.local.index.spaces import PRIVATE_SCOPE
from anagram.local.index.store import loads
from anagram.local.sources import FolderConnector, connector_from_config
from anagram.local.sources import source_state as ss
from anagram.local.sources.fake_google import FakeGoogle
from anagram.local.sources.gdrive import GoogleDriveConnector, _folder_path
from anagram.local.sources.oauth import DRIVE_SCOPE
from anagram.local.understanding import buckets, kind_rules
from anagram.network.groups.app import labspace
from anagram.network.groups.app.labroster import LabError

pytestmark = pytest.mark.usefixtures("no_network")

ME = "mira@example.org"


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in entries.items():
            zf.writestr(k, v)
    return buf.getvalue()


# ------------------------------------------------------- Google Drive folder_path


def test_gdrive_folder_path_provenance_and_pruning(tmp_path, monkeypatch):
    monkeypatch.setattr(GoogleDriveConnector, "rate", 1e9)
    fake = FakeGoogle(email=ME)
    clock = Clock()
    idx = LocalIndex(tmp_path / "index.sqlite", KEY, http=fake, clock=clock)
    try:
        creds = creds_for(MemoryKeystore(), idx.store, fake, clock, google=fake_client(fake))
        idx.credentials = creds
        idx.owner_emails = frozenset({ME})
        acct = google_account(creds, fake, clock(), DRIVE_SCOPE)

        # Space-separated sensitive folder, reading folder, funder folder, and unselected folder
        dd = fake.add_folder("Due Diligence", parent=fake.root_id)
        acme = fake.add_folder("Acme / Bio", parent=dd)
        f_dd = fake.add_file(
            "memo.md", b"Private diligence memo.", parent=acme, mime="text/markdown"
        )

        papers = fake.add_folder("Papers", parent=fake.root_id)
        f_paper = fake.add_file(
            "smith.md", b"Summary of paper.", parent=papers, mime="text/markdown"
        )

        apps = fake.add_folder("Applications", parent=fake.root_id)
        f_app = fake.add_file(
            "proposal.md", b"Grant application draft.", parent=apps, mime="text/markdown"
        )

        # Other-owner file inside Due Diligence: folder_path must NOT be persisted on third_party
        f_tp = fake.add_file(
            "their_deck.md",
            b"External content.",
            parent=dd,
            mime="text/markdown",
            owner="other@ext.org",
        )

        # Unselected folder outside selection: its name must be pruned from cursor folder_names
        other_root = fake.add_folder(
            "Secret Unselected Workspace Folder", parent="unselected-parent"
        )
        fake.files[other_root]["parents"] = []

        sid = idx.add_source(
            connector_from_config(
                {
                    "account": acct.id,
                    "include": {
                        "folders": [dd, papers, apps],
                        "my_drive": False,
                        "shared_drives": [],
                    },
                    "kind": "gdrive",
                }
            )
        )
        idx.connectors.pop(sid, None)
        ss.ensure(idx.store, sid, clock(), account_id=acct.id)
        idx.scan([sid], process=True)

        # Cursor must NOT retain unselected folder name
        state = ss.get(idx.store, sid, clock())
        assert other_root not in state.cursor.get("folder_names", {})
        assert dd in state.cursor.get("folder_names", {})

        def _row(fid):
            return idx.store.one(
                "SELECT v.id AS vid, v.extra FROM item i JOIN version v ON v.item_id = i.id"
                " WHERE i.source_id = ? AND i.key = ?",
                (sid, fid),
            )

        r_dd = _row(f_dd)
        assert (loads(r_dd["extra"]) or {}).get("folder_path") == "Due Diligence/Acme _ Bio"
        assert buckets.bucket_of(idx, r_dd["vid"]).bucket == "confidential"

        r_paper = _row(f_paper)
        assert (loads(r_paper["extra"]) or {}).get("folder_path") == "Papers"
        assert buckets.bucket_of(idx, r_paper["vid"]).bucket == "reading"

        r_app = _row(f_app)
        assert buckets.bucket_of(idx, r_app["vid"], persona="researcher").bucket == "own_work"
        assert (
            buckets.bucket_of(idx, r_app["vid"], persona="program_director").bucket
            == "confidential"
        )

        r_tp = _row(f_tp)
        tp_extra = loads(r_tp["extra"]) or {}
        assert tp_extra.get("third_party") is True
        assert "folder_path" not in tp_extra
    finally:
        idx.close()


def test_gdrive_legacy_cursor_without_folder_names_syncs_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr(GoogleDriveConnector, "rate", 1e9)
    fake = FakeGoogle(email=ME)
    clock = Clock()
    idx = LocalIndex(tmp_path / "index.sqlite", KEY, http=fake, clock=clock)
    try:
        creds = creds_for(MemoryKeystore(), idx.store, fake, clock, google=fake_client(fake))
        idx.credentials = creds
        idx.owner_emails = frozenset({ME})
        acct = google_account(creds, fake, clock(), DRIVE_SCOPE)
        f1 = fake.add_file("a.md", b"hello", parent=fake.root_id, mime="text/markdown")
        sid = idx.add_source(
            connector_from_config(
                {
                    "account": acct.id,
                    "include": {"folders": [], "my_drive": True, "shared_drives": []},
                    "kind": "gdrive",
                }
            )
        )
        idx.connectors.pop(sid, None)
        ss.ensure(idx.store, sid, clock(), account_id=acct.id)
        idx.scan([sid], process=False)

        # Simulate legacy v1 cursor without `folder_names`
        cur = dict(ss.get(idx.store, sid, clock()).cursor)
        cur.pop("folder_names", None)
        ss.set_cursor(idx.store, sid, cur, now=clock())

        fake.add_file("b.md", b"world", parent=fake.root_id, mime="text/markdown")
        idx.scan([sid], process=False)
        assert f1 in {
            r["key"] for r in idx.store.q("SELECT key FROM item WHERE source_id = ?", (sid,))
        }
    finally:
        idx.close()


def test_folder_path_cycle_guard():
    # Cyclic folder parent map must terminate cleanly without infinite loop
    folders = {"a": "b", "b": "a"}
    names = {"a": "Alpha", "b": "Beta"}
    res = _folder_path({"parents": ["a"]}, folders, names, root=None)
    assert res == "Beta/Alpha"


def test_kind_rules_uses_drive_folder_path_for_protocols():
    from anagram.local.index.enrich import ItemInfo

    info = ItemInfo(
        kind="gdrive_file",
        name="run1.md",
        ref="gdrive:123",
        source_kind="gdrive",
        extra={"folder_path": "Protocols/CryoEM"},
    )
    assert "protocols" in kind_rules.path_words(info)

    tp_info = ItemInfo(
        kind="gdrive_file",
        name="Shared file.md",
        ref="gdrive:456",
        source_kind="gdrive",
        extra={"folder_path": "Protocols/Secret", "third_party": True},
    )
    assert "protocols" not in kind_rules.path_words(tp_info)


# ------------------------------------------------------- OpenDocument (ODT/ODS/ODP)


def test_extract_odt_odp_ods_and_repeat_dos_guard():
    odt = _zip_bytes(
        {
            "mimetype": ODT.encode(),
            "meta.xml": (
                b'<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
                b' xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta>'
                b"<dc:title>Assay Notes</dc:title></office:meta></office:document-meta>"
            ),
            "content.xml": (
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
                b' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text>'
                b'<text:h text:outline-level="1">Intro</text:h>'
                b'<text:p>Hello <text:span>nested</text:span><text:s text:c="999999"/>world.</text:p>'
                b"</office:text></office:body></office:document-content>"
            ),
        }
    )
    assert sniff_bytes(odt, "notes.odt") == ODT
    ex_odt = extract_odf(odt, "notes.odt", ODT)
    assert ex_odt.title == "Assay Notes"
    assert "# Intro" in ex_odt.text and "Hello nested" in ex_odt.text and "world." in ex_odt.text
    assert len(ex_odt.text) < 500  # space repeat capped

    odp = _zip_bytes(
        {
            "mimetype": ODP.encode(),
            "content.xml": (
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
                b' xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
                b' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:presentation>'
                b'<draw:page draw:name="Slide 1"><draw:frame><draw:text-box>'
                b"<text:p>Key Result</text:p><text:p>2.1x speedup</text:p>"
                b"</draw:text-box></draw:frame></draw:page>"
                b"</office:presentation></office:body></office:document-content>"
            ),
        }
    )
    ex_odp = extract_odf(odp, "deck.odp", ODP)
    assert (
        ex_odp.kind == "slides" and "# Key Result" in ex_odp.text and "2.1x speedup" in ex_odp.text
    )

    # Malicious ODS with huge number-rows-repeated and number-columns-repeated
    ods = _zip_bytes(
        {
            "mimetype": ODS.encode(),
            "content.xml": (
                b'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
                b' xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"'
                b' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:spreadsheet>'
                b'<table:table table:name="Metrics">'
                b'<table:table-row table:number-rows-repeated="999999999">'
                b'<table:table-cell table:number-columns-repeated="16384"><text:p>val</text:p></table:table-cell>'
                b"</table:table-row></table:table>"
                b"</office:spreadsheet></office:body></office:document-content>"
            ),
        }
    )
    ex_ods = extract_odf(ods, "data.ods", ODS)
    assert ex_ods.kind == "table" and ex_ods.prose is False
    assert "# Metrics" in ex_ods.text
    assert ex_ods.text.count("\n") <= 505  # strictly bounded by ODS_MAX_ROWS


# ------------------------------------------------------- RTF (.rtf)


def test_extract_rtf_unicode_surrogates_bin_and_depth_bounds():
    # Tests: fonttbl skipped, \pict + \bin5 with unbalanced '{', cp1252 \'e9,
    # negative signed \uN, valid surrogate pair (😀 = U+1F600 -> -10179 / -8704),
    # unpaired surrogate dropped cleanly.
    rtf = (
        b"{\\rtf1\\ansi{\\fonttbl{\\f0 Helvetica;}}"
        b"{\\*\\ignorable hidden text}"
        b"{\\pict\\bin5 {{{{{deadbeef}"
        b"Caf\\'e9 \\u-10179?\\u-8704? \\u-10240? \\par Second line.}"
    )
    assert sniff_bytes(rtf, "note.rtf") == "application/rtf"
    ex = extract_rtf(rtf, "note.rtf", "application/rtf")
    assert "Café" in ex.text
    assert "😀" in ex.text
    assert "Second line." in ex.text
    assert "Helvetica" not in ex.text
    assert "hidden text" not in ex.text
    assert "deadbeef" not in ex.text
    # Ensure valid UTF-8 (no unpaired surrogates)
    ex.text.encode("utf-8")

    # Deep nesting > 256 does not raise RecursionError
    deep = b"{\\rtf1" + (b"{" * 400) + b"ok" + (b"}" * 400) + b"}"
    ex_deep = extract_rtf(deep, "deep.rtf", "application/rtf")
    assert ex_deep.kind == "document"


# ------------------------------------------------------- Transcripts (.vtt / .srt) & labspace


def test_transcripts_sniff_extract_and_fail_closed_confidential_and_blocked_in_labspace(tmp_path):
    vtt = (
        b"WEBVTT\n\n"
        b"NOTE internal note\n\n"
        b"00:00:01.000 --> 00:00:04.000\n"
        b"<v Alice>Hello everyone, let us discuss the bottleneck.</v>\n\n"
        b"00:00:05.000 --> 00:00:08.000\n"
        b"<v Bob>We tried two assays already.</v>\n"
    )
    srt_no_speaker = (
        b"1\n00:00:01,000 --> 00:00:03,000\nUnattributed spoken line one.\n\n"
        b"2\n00:00:04,000 --> 00:00:06,000\nUnattributed spoken line two.\n"
    )

    assert sniff_bytes(vtt, "meeting.vtt") == VTT
    assert sniff_bytes(vtt, "README") == VTT
    # Case-sensitive WEBVTT: lowercase "webvtt" in prose must NOT sniff as VTT
    assert sniff_bytes(b"webvtt is a subtitle format", "notes.txt") == "text/plain"
    assert sniff_bytes(srt_no_speaker, "call.srt") == SRT

    ex_vtt = extract_transcript(vtt, "meeting.vtt", VTT)
    assert "Alice: Hello everyone" in ex_vtt.text and "Bob: We tried two assays" in ex_vtt.text
    assert "NOTE" not in ex_vtt.text and "-->" not in ex_vtt.text

    ex_srt = extract_transcript(srt_no_speaker, "call.srt", SRT)
    assert "Unattributed spoken line one." in ex_srt.text and "-->" not in ex_srt.text

    # End-to-end index: BOTH multi-speaker .vtt and 0-speaker .srt classify synchronously
    # confidential, stay out of lens_items, stay searchable locally, and are refused by labspace!
    folder = tmp_path / "notes"
    folder.mkdir()
    (folder / "sync.vtt").write_bytes(vtt)
    (folder / "whisper.srt").write_bytes(srt_no_speaker)
    (folder / "own.md").write_text("My own note about cryo-EM.\n", encoding="utf-8")

    idx = LocalIndex(tmp_path / "index.sqlite", KEY)
    try:
        sid = idx.add_source(FolderConnector(folder))
        # Check synchronous pre-conversion classification first
        idx.scan([sid], process=False)
        for key in ("sync.vtt", "whisper.srt"):
            v = idx.current_version(sid, key)
            assert v is not None
            assert buckets.bucket_of(idx, v["id"]).bucket == "confidential"

        # Now convert & enrich
        idx.jobs.run()
        for key in ("sync.vtt", "whisper.srt"):
            v = idx.current_version(sid, key)
            assert buckets.bucket_of(idx, v["id"]).bucket == "confidential"
            # Defense-in-depth: labspace._draft refuses confidential items!
            with pytest.raises(LabError, match="Confidential"):
                labspace._draft(idx, idx.source(sid), sid, key)

        # Must not enter lens_items
        lens_texts = [it.text for it in lens_items(idx)]
        assert all("Unattributed spoken line" not in t for t in lens_texts)
        assert all("discuss the bottleneck" not in t for t in lens_texts)

        # Still searchable privately
        hits = retrieve.search(idx, "Unattributed spoken line", scope=PRIVATE_SCOPE)
        assert hits
    finally:
        idx.close()


def test_odf_ods_bomb_deep_nesting_rtf_big_int_vtt_redos_and_teams_uuid():
    import time

    from anagram.local.index.extract import MAX_TEXT_BYTES

    # 1. ODS memory amplification bomb (1 MiB cell repeated 100x must stay <= MAX_TEXT_BYTES)
    big_cell = "A" * (512 * 1024)
    ods_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
        ' xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"'
        ' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        '<office:body><office:spreadsheet><table:table table:name="Bomb">'
        '<table:table-row><table:table-cell table:number-columns-repeated="100">'
        f"<text:p>{big_cell}</text:p></table:table-cell></table:table-row>"
        "</table:table></office:spreadsheet></office:body></office:document-content>"
    ).encode()
    ex_ods = extract_odf(_zip_bytes({"content.xml": ods_xml}), "bomb.ods", ODS)
    assert len(ex_ods.text) <= MAX_TEXT_BYTES + 1024

    # 2. Deeply nested ODT (1500 nested spans) must not raise RecursionError
    open_spans = "<text:span>" * 1500
    close_spans = "</text:span>" * 1500
    odt_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
        ' xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:text><text:p>Start {open_spans}deep{close_spans}</text:p>"
        "<text:p>Outer<text:note><text:note-body><text:p>Footnote</text:p></text:note-body></text:note></text:p>"
        "</office:text></office:body></office:document-content>"
    ).encode()
    ex_odt = extract_odf(_zip_bytes({"content.xml": odt_xml}), "deep.odt", ODT)
    assert "Start" in ex_odt.text
    # Nested footnote paragraph must appear once, not duplicated inside outer paragraph
    assert ex_odt.text.count("Footnote") == 1

    # 3. RTF with >4300-digit control parameter must not raise ValueError
    rtf_big = b"{\\rtf1 \\u" + b"9" * 5000 + b" safe text}"
    ex_rtf = extract_rtf(rtf_big, "huge.rtf", "application/rtf")
    assert "safe text" in ex_rtf.text

    # 4. VTT voice tag ReDoS regression: n=50 dots must finish in milliseconds
    evil_vtt = ("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v" + "." * 50 + "x\n").encode()
    t0 = time.monotonic()
    extract_transcript(evil_vtt, "evil.vtt", VTT)
    assert time.monotonic() - t0 < 0.5

    # 5. Teams UUID cue identifiers must not pollute transcript text or break speaker detection
    teams_vtt = (
        b"WEBVTT\n\n"
        b"e3f1a2b4-1234-5678-9abc-def012345678/1-0\n"
        b"00:00:01.000 --> 00:00:03.000\n"
        b"Alice: Hello team.\n"
    )
    ex_teams = extract_transcript(teams_vtt, "teams.vtt", VTT)
    assert "e3f1a2b4" not in ex_teams.text
    assert ex_teams.meta["speakers"] == ["Alice"]
    assert "Alice: Hello team." in ex_teams.text


def test_gdrive_deep_research_folder_path_marks_agent_external():
    from anagram.local.index.convert import Blob

    blob = Blob(
        data=b"Plain summary",
        name="overview.md",
        media_type="text/markdown",
        extra={"folder_path": "Deep Research/Q4"},
    )
    assert buckets.is_agent_external(blob, None) is True
