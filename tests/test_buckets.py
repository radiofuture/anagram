"""Local 4-bucket provenance, sticky overrides, connector origins, and confidential hard wall."""

from __future__ import annotations

import json
import shutil
import subprocess
from contextlib import contextmanager

import pytest
from indexkit import KEY
from sourcekit import creds_for, fake_client, google_account

from anagram.gateway import access
from anagram.gateway.server import HEADER, Server
from anagram.identity.app.keystore import MemoryKeystore
from anagram.local.index import jobs, retention, retrieve
from anagram.local.index.convert import BasicConverter, Blob, Converter, Document
from anagram.local.index.enrich import Enricher
from anagram.local.index.local import LocalIndex
from anagram.local.index.spaces import PRIVATE_SCOPE
from anagram.local.sources import (
    FakeGitHub,
    FakeOrcid,
    FolderConnector,
    GitConnector,
    GitHubConnector,
    OrcidWorksConnector,
    ZoteroFileConnector,
    connector_from_config,
)
from anagram.local.sources import source_state as ss
from anagram.local.sources.fake_google import FakeGoogle
from anagram.local.sources.git import git_env
from anagram.local.sources.notion import FakeNotion, NotionConnector, para
from anagram.local.sources.oauth import DRIVE_SCOPE
from anagram.local.trust.policy import TrustPolicy
from anagram.local.understanding import ask as ask_mod
from anagram.local.understanding import buckets, understand
from anagram.models.providers.fake import FakeTextModel
from anagram.sim.writers import eml_bytes

pytestmark = pytest.mark.usefixtures("no_network")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

NOW = "2026-11-16T10:00:00Z"


def _git(repo, *args):
    subprocess.run(  # noqa: S603
        [shutil.which("git"), "-C", str(repo), *args],
        env=git_env(),
        check=True,
        capture_output=True,
    )


def test_bucket_constants_and_validators():
    assert buckets.BUCKET_IDS == ("own_work", "reading", "confidential", "clutter")
    assert set(buckets.BUCKETS) == set(buckets.BUCKET_IDS)
    assert buckets.BUCKET_PRESETS == ("auto", "own_work", "reading", "confidential")
    assert len(buckets.ORIGIN_IDS) == 8
    assert len(buckets.ARTIFACT_CLASSES) == 5
    assert buckets.check_bucket("confidential") == "confidential"
    assert buckets.check_bucket_preset("reading") == "reading"
    with pytest.raises(ValueError, match="unknown bucket"):
        buckets.check_bucket("public")
    with pytest.raises(ValueError, match="unknown bucket_preset"):
        buckets.check_bucket_preset("clutter")


def test_synchronous_pre_enrich_classification_and_safe_defaults(tmp_path):
    root = tmp_path / "lab"
    files = {
        "notes.md": "# Notes\n\nExperiment setup for assay.\n",
        "short.txt": "x",
        "data.csv": "a,b\n1,2\n",
        "fig.png": b"\x89PNG\r\n\x1a\n" + bytes(20),
        "blob.bin": b"\x00\x01\x02\x03" * 10,
        "interviews/alice.md": "Interview transcript with participant A.",
        "irb/protocol-2026.md": "IRB protocol application.",
        "clinical/cohort.md": "Clinical patient records.",
        "hipaa/audit.md": "HIPAA compliance notes.",
        "nda/acme.md": "Signed NDA terms.",
        "reviews/ms-42.md": "Anonymous peer review comments.",
        "peer-review/referee.md": "Referee report.",
        "grants-under-review/r01.md": "Confidential panel review.",
        "papers/smith2024.md": "Paper notes from Smith et al.",
        "literature/survey.md": "Survey of methods.",
        "reading/ch1.md": "Chapter 1 reading.",
        "references/cite.md": "Reference note.",
        "2301.12345v2.pdf": b"%PDF-1.4\n%%EOF",
        "deep-research-report.md": "Deep research output.",
        "temp.tmp": "scratch",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content)

    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        sid = idx.add_source(FolderConnector(root))
        # Pre-enrich: NO document or fact rows exist yet.
        idx.scan(process=False)
        assert idx.store.one("SELECT count(*) FROM document")[0] == 0
        assert idx.store.one("SELECT count(*) FROM fact")[0] == 0

        def b_of(key: str) -> buckets.ItemBucket:
            return buckets.bucket_of(idx, idx.current_version(sid, key)["id"])

        # Safe defaults stay own_work.
        for own_key in ("notes.md", "short.txt", "data.csv", "fig.png", "blob.bin"):
            got = b_of(own_key)
            assert got.bucket == "own_work" and got.origin == "self", own_key

        # Sensitive folders -> confidential_notes (confidential).
        for conf_key in (
            "interviews/alice.md",
            "irb/protocol-2026.md",
            "clinical/cohort.md",
            "hipaa/audit.md",
            "nda/acme.md",
            "reviews/ms-42.md",
            "peer-review/referee.md",
            "grants-under-review/r01.md",
        ):
            got = b_of(conf_key)
            assert got.bucket == "confidential" and got.origin == "confidential_notes", conf_key

        # Reading folders & arXiv filename -> literature (reading).
        for read_key in (
            "papers/smith2024.md",
            "literature/survey.md",
            "reading/ch1.md",
            "references/cite.md",
            "2301.12345v2.pdf",
        ):
            got = b_of(read_key)
            assert got.bucket == "reading" and got.origin == "literature", read_key

        # Deep Research dump -> agent_external (confidential).
        dr = b_of("deep-research-report.md")
        assert dr.bucket == "confidential" and dr.origin == "agent_external"

        # Explicit noise extension -> clutter (utility).
        noise = b_of("temp.tmp")
        assert noise.bucket == "clutter" and noise.origin == "utility"

        vids = [r[0] for r in idx.store.q("SELECT id FROM version")]
        counts = buckets.bucket_counts(idx, vids)
        assert counts == {"own_work": 5, "reading": 5, "confidential": 9, "clutter": 1}
    finally:
        idx.close()


def test_post_convert_refinements_doi_arxiv_admin_and_agent_external(tmp_path):
    root = tmp_path / "lab"
    root.mkdir()
    (root / "preprint.md").write_text(
        "# Fast cryo-EM alignment\n\narXiv:2405.01234v1\n\nAbstract: We present a method.\n"
    )
    (root / "journal_article.md").write_text(
        "# Transporter structure\n\nDOI: 10.1038/s41586-024-0001\n\n"
        "Published in Nature. Abstract: Structural characterization.\n"
    )
    (root / "budget_order.md").write_text(
        "# Lab order\n\nInvoice for freezer delivery, budget reimbursement, room B12 booking.\n"
    )
    (root / "generic_report.md").write_text(
        "# Topic overview\n\nGenerated by Perplexity Deep Research.\n\n"
        "Summary of web findings about ion channels with CANARY-AGENT-DUMP.\n"
    )
    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.scan()

        for key in ("preprint.md", "journal_article.md"):
            vid = idx.current_version(sid, key)["id"]
            got = buckets.bucket_of(idx, vid)
            assert got.bucket == "reading" and got.origin == "literature", key

        admin_vid = idx.current_version(sid, "budget_order.md")["id"]
        assert buckets.bucket_of(idx, admin_vid).bucket == "clutter"

        # Body-detected agent_external dump goes to context_chunk via third_party.as_context.
        dump_vid = idx.current_version(sid, "generic_report.md")["id"]
        dump_bucket = buckets.bucket_of(idx, dump_vid)
        assert dump_bucket.bucket == "confidential" and dump_bucket.origin == "agent_external"
        doc = idx.document(dump_vid)
        assert doc.markdown == ""
        assert doc.meta.get("third_party") is True
        assert doc.meta.get("origin") == "agent_external"
        assert "CANARY-AGENT-DUMP" in doc.quoted
        assert idx.store.one("SELECT count(*) FROM chunk WHERE version_id = ?", (dump_vid,))[0] == 0
        assert (
            idx.store.one("SELECT count(*) FROM context_chunk WHERE version_id = ?", (dump_vid,))[0]
            > 0
        )
    finally:
        idx.close()


def test_source_preset_sticky_override_and_remove_source_fk_cleanup(tmp_path):
    root = tmp_path / "lab"
    root.mkdir()
    (root / "note.md").write_text("# Note\n\nWorking note.\n")
    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.scan()
        vid = idx.current_version(sid, "note.md")["id"]
        assert buckets.bucket_of(idx, vid).bucket == "own_work"

        # Source-level preset overrides default classification.
        prefs = idx.set_source_prefs(sid, bucket_preset="confidential")
        assert prefs["bucket_preset"] == "confidential"
        got = buckets.bucket_of(idx, vid)
        assert got.bucket == "confidential" and got.by == "source"
        assert idx.is_confidential(vid) is True

        # User item override wins over source preset and survives new versions.
        item_id = int(idx.item_ref(sid, "note.md")[5:])
        events = []
        ov = buckets.set_bucket_override(
            idx, item_id, "reading", publish=lambda t, d: events.append((t, d))
        )
        assert ov.bucket == "reading" and ov.by == "person"
        assert events and events[0][0] == "item.bucket" and events[0][1]["bucket"] == "reading"

        (root / "note.md").write_text("# Note v2\n\nUpdated working note.\n")
        idx.scan()
        vid2 = idx.current_version(sid, "note.md")["id"]
        assert vid2 != vid
        assert buckets.bucket_of(idx, vid2).bucket == "reading"
        assert buckets.bucket_of(idx, vid2).by == "person"

        # remove_source() deletes bucket_override cleanly under PRAGMA foreign_keys = ON.
        res = retention.remove_source(idx, sid)
        assert res["removed_items"] == 1
        assert idx.store.one("SELECT count(*) FROM bucket_override")[0] == 0
    finally:
        idx.close()


@needs_git
def test_connector_origins_zotero_orcid_git_github_gdrive_notion(tmp_path):
    # 1. Zotero + ORCID
    zpath = tmp_path / "zotero-export.json"
    zpath.write_text(json.dumps([{"id": "z1", "title": "External paper", "type": "article"}]))
    fake_orcid = FakeOrcid()
    fake_orcid.add_work("fake-0000-0001-0000-0001", 1, "My paper", 2025, "10.5555/my.1", "J Test")

    # 2. Local Git repos: one own (with AI co-author), one foreign clone.
    own_repo = tmp_path / "own_repo"
    own_repo.mkdir()
    _git(own_repo, "init", "-q")
    (own_repo / "README.md").write_text("# Own Repo\n\nOwn processing scripts.\n")
    _git(own_repo, "add", "README.md")
    _git(
        own_repo,
        "-c",
        "user.name=Me",
        "-c",
        "user.email=me@lab.org",
        "commit",
        "-q",
        "-m",
        "Add script\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
    )

    foreign_repo = tmp_path / "foreign_repo"
    foreign_repo.mkdir()
    _git(foreign_repo, "init", "-q")
    (foreign_repo / "README.md").write_text("# Upstream Tool\n\nCLONED-README-TOKEN\n")
    _git(foreign_repo, "add", "README.md")
    _git(
        foreign_repo,
        "-c",
        "user.name=Upstream",
        "-c",
        "user.email=dev@upstream.org",
        "commit",
        "-q",
        "-m",
        "Upstream release",
    )

    # 3. GitHub commits
    fake_gh = FakeGitHub()
    fake_gh.add_commit(
        "me/tool",
        "a" * 40,
        "1" * 40,
        "Implement feature\n\nCo-Authored-By: Gemini 4 Neon <noreply@google.com>",
        "2026-10-01T10:00:00Z",
        author_email="me@lab.org",
    )
    fake_gh.add_commit(
        "other/lib",
        "b" * 40,
        "2" * 40,
        "Library commit",
        "2026-10-01T10:00:00Z",
        author_email="stranger@other.org",
    )

    idx = LocalIndex(tmp_path / "i.sqlite", KEY, owner_emails=["me@lab.org"], transport=fake_orcid)
    try:
        z_sid = idx.add_source(ZoteroFileConnector(zpath))
        o_sid = idx.add_source(
            OrcidWorksConnector("fake-0000-0001-0000-0001", transport=fake_orcid)
        )
        own_git = idx.add_source(GitConnector(own_repo))
        for_git = idx.add_source(GitConnector(foreign_repo))
        gh_own = idx.add_source(GitHubConnector(fake_gh.token, ["me/tool"], transport=fake_gh))
        gh_for = idx.add_source(GitHubConnector(fake_gh.token, ["other/lib"], transport=fake_gh))
        idx.scan()

        z_vid = idx.current_version(z_sid, "z1")["id"]
        zb = buckets.bucket_of(idx, z_vid)
        assert (zb.bucket, zb.origin, zb.artifact_class) == (
            "reading",
            "literature",
            "published_record",
        )

        o_vid = idx.current_version(o_sid, "1")["id"]
        ob = buckets.bucket_of(idx, o_vid)
        assert (ob.bucket, ob.origin, ob.artifact_class) == ("own_work", "self", "published_record")

        own_commit = idx.items(own_git)[0]
        ogb = buckets.bucket_of(idx, idx.current_version(own_git, own_commit.key)["id"])
        assert ogb.bucket == "own_work" and ogb.origin == "agent_directed"
        assert "Own processing scripts" in idx.meaning(own_git, own_commit.key).extracted.text

        for_commit = idx.items(for_git)[0]
        fgb = buckets.bucket_of(idx, idx.current_version(for_git, for_commit.key)["id"])
        assert fgb.bucket == "reading" and fgb.origin == "literature"
        # Foreign repo_summary is suppressed when owner_emails is non-empty and 0 commits match.
        assert "CLONED-README-TOKEN" not in idx.meaning(for_git, for_commit.key).extracted.text

        gh_own_vid = idx.current_version(gh_own, f"me/tool@{'a' * 40}")["id"]
        assert buckets.bucket_of(idx, gh_own_vid).origin == "agent_directed"
        gh_for_vid = idx.current_version(gh_for, f"other/lib@{'b' * 40}")["id"]
        assert buckets.bucket_of(idx, gh_for_vid).bucket == "reading"
        assert buckets.bucket_of(idx, gh_for_vid).origin == "literature"
    finally:
        idx.close()

    # 4. Shared Drive (owners=[]) vs My Drive other-owner
    fake_g = FakeGoogle()
    clock = lambda: 1_800_000_000.0  # noqa: E731
    idx_g = LocalIndex(tmp_path / "g.sqlite", KEY, http=fake_g, clock=clock)
    try:
        creds = creds_for(MemoryKeystore(), idx_g.store, fake_g, clock, google=fake_client(fake_g))
        idx_g.credentials = creds
        idx_g.owner_emails = frozenset({fake_g.email})
        acct = google_account(creds, fake_g, clock(), DRIVE_SCOPE)
        sd = fake_g.add_drive("Lab Shared")
        co_id = fake_g.add_file("shared_doc.txt", b"Coauthored draft", parent=sd)
        fake_g.files[co_id]["lastModifyingUser"] = {"emailAddress": "colleague@uni.example"}
        me_id = fake_g.add_file("my_shared_doc.txt", b"Edited by me", parent=sd)
        fake_g.files[me_id]["lastModifyingUser"] = {"emailAddress": fake_g.email}

        sid = idx_g.add_source(
            connector_from_config(
                {"kind": "gdrive", "account": acct.id, "include": {"shared_drives": [sd]}}
            )
        )
        idx_g.connectors.pop(sid)
        ss.ensure(idx_g.store, sid, clock(), account_id=acct.id)
        idx_g.scan([sid])
        assert buckets.bucket_of(idx_g, idx_g.current_version(sid, co_id)["id"]).origin == (
            "coauthored"
        )
        assert buckets.bucket_of(idx_g, idx_g.current_version(sid, me_id)["id"]).origin == "self"
    finally:
        idx_g.close()

    # 5. Notion created_by / last_edited_by metadata
    fn = FakeNotion()
    pid_self = fn.add_page("Self page", [para("My text.")])
    fn.pages[pid_self]["created_by"] = {"object": "user", "id": "user-1"}
    fn.pages[pid_self]["last_edited_by"] = {"object": "user", "id": "user-1"}
    pid_co = fn.add_page("Co page", [para("Team text.")])
    fn.pages[pid_co]["created_by"] = {"object": "user", "id": "user-1"}
    fn.pages[pid_co]["last_edited_by"] = {"object": "user", "id": "user-2"}
    conn = NotionConnector("acct-1")
    it_self = conn.item(fn.pages[pid_self], fn.blocks[pid_self])
    it_co = conn.item(fn.pages[pid_co], fn.blocks[pid_co])
    assert it_self.extra["origin"] == "self"
    assert it_co.extra["origin"] == "coauthored"


def test_confidential_hard_wall_blocks_mcp_external_converters_enrichers_and_models(tmp_path):
    CONF = "CANARYCONFIDENTIAL99"
    PUBLIC = "CANARYOWNWORK88"

    class FakeExtConverter(Converter):
        name = "fake-ext-conv"
        external = True
        recipient = "Remote Conv"
        accepts = frozenset({"application/x-secret"})

        def __init__(self) -> None:
            self.seen: list[str] = []

        def convert(self, blob: Blob) -> Document:
            self.seen.append(blob.name)
            return Document(markdown=blob.data.decode(), converter=self.name)

    class FakeExtEnricher(Enricher):
        name = "fake-ext-enrich"
        external = True
        recipient = "Remote Enrich"

        def __init__(self) -> None:
            self.seen: list[str] = []

        def enrich(self, doc, ctx):
            self.seen.append(ctx.item.name if ctx.item else "")
            return []

    root = tmp_path / "lab"
    (root / "notes").mkdir(parents=True)
    (root / "interviews").mkdir(parents=True)
    (root / "notes" / "own.md").write_text(
        f"# Own result\n\nWe found that {PUBLIC} increased yield across 12 runs with a clear shift. "
        + "Detailed measurement commentary for the model triage threshold. " * 4
    )
    (root / "interviews" / "participant.md").write_text(
        f"# Participant 1\n\nWe found that {CONF} was discussed privately during the 1:1 interview. "
        + "Detailed confidential interview notes exceeding two hundred chars. " * 4
    )
    (root / "interviews" / "scan.secret").write_bytes(b"secret bytes")
    (root / "notes" / "received.eml").write_bytes(
        eml_bytes(
            sender=("Other", "other@uni.org"),
            to=("Me", "me@lab.org"),
            subject="Private mail",
            date="Mon, 02 Nov 2026 10:00:00 +0000",
            message_id="<r1@uni.org>",
            body=f"External email body {CONF}.\n",
        )
    )

    ext_conv = FakeExtConverter()
    ext_enrich = FakeExtEnricher()
    idx = LocalIndex(
        tmp_path / "i.sqlite",
        KEY,
        owner_emails=["me@lab.org"],
        converters=[BasicConverter(), ext_conv],
        enrichers=[ext_enrich],
    )
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.set_source_prefs(
            sid,
            allow_external=["fake-ext-conv", "fake-ext-enrich", "model:cloud-1234abcd"],
        )
        idx.scan(process=False)
        # Force scan.secret to custom media type that only external converter handles.
        idx.store.x(
            "UPDATE version SET media_type = 'application/x-secret'"
            " WHERE item_id = (SELECT id FROM item WHERE key = 'interviews/scan.secret')"
        )
        idx.jobs.run()

        # 1. External converter & external enricher never saw confidential items.
        assert ext_conv.seen == []
        assert ext_enrich.seen == ["own.md"]

        # 2. LocalIndex.items(own_only=True) excludes confidential items.
        own_keys = {i.key for i in idx.items(own_only=True)}
        assert "notes/own.md" in own_keys
        assert "interviews/participant.md" not in own_keys
        assert "notes/received.eml" not in own_keys

        # 3. External `understand` model skips confidential items.
        part_vid = idx.current_version(sid, "interviews/participant.md")["id"]
        own_vid = idx.current_version(sid, "notes/own.md")["id"]
        assert idx.is_confidential(part_vid) is True
        jobs.enqueue(idx.store, jobs.UNDERSTAND, part_vid, sid, idx.clock(), reset=True)
        jobs.enqueue(idx.store, jobs.UNDERSTAND, own_vid, sid, idx.clock(), reset=True)

        def ext_reply(req):
            if req.purpose == "understand.verify":
                return {"in_paper": True, "result": 1, "role": "own_result", "whose": "own"}
            if req.purpose == "understand.extract":
                return {"claims": [], "entities": [], "people": [], "summary": ""}
            if req.schema and "items" in req.schema["properties"]:
                n = req.user.count('"n": ')
                return {
                    "items": [
                        {
                            "n": i,
                            "confidence": 0.9,
                            "kind": "note",
                            "second": "",
                            "polarity": "",
                            "stage": "",
                            "title": 1,
                        }
                        for i in range(1, n + 1)
                    ]
                }
            return {
                "confidence": 0.9,
                "kind": "note",
                "second": "",
                "polarity": "",
                "stage": "",
                "title": 1,
            }

        ext_model = FakeTextModel(
            ext_reply, external=True, profile_id="cloud-1234abcd", recipient="Cloud"
        )
        rep = understand.run(idx, ext_model, limit=10)
        assert rep.skipped == 1 and rep.done == 1
        assert all(CONF not in c.user for c in ext_model.calls)

        # Local `understand` model CAN still process self-authored confidential notes on device.
        jobs.enqueue(idx.store, jobs.UNDERSTAND, part_vid, sid, idx.clock(), reset=True)
        local_model = FakeTextModel(ext_reply, external=False)
        local_rep = understand.run(idx, local_model, limit=10)
        assert local_rep.done == 1 and any(CONF in c.user for c in local_model.calls)

        # 4. `ask.py` blocks confidential items from external models, allows local.
        assert retrieve.search(idx, CONF, scope=PRIVATE_SCOPE)  # locally searchable
        ext_ask_model = FakeTextModel(
            ["answer [1]"], external=True, profile_id="cloud-1234abcd", recipient="Cloud"
        )
        prep_ext = ask_mod.prepare(idx, CONF, scope=PRIVATE_SCOPE, model=ext_ask_model)
        assert prep_ext.hits == [] and prep_ext.left_out >= 1
        prep_local = ask_mod.prepare(
            idx, CONF, scope=PRIVATE_SCOPE, model=FakeTextModel(["ok"], external=False)
        )
        assert len(prep_local.hits) >= 1

        # 5. MCP gateway (`search`, `ask`, `read_item`, `timeline`) blocks confidential items.
        @contextmanager
        def session():
            yield None, idx

        grant = access.add(idx, "Claude Desktop", ["private"], NOW)
        server = Server(
            session, grant.id, policy=lambda c, i: TrustPolicy.default("pid:" + "aa" * 16)
        )

        def call(tool: str, **args):
            msg = {
                "id": 1,
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"arguments": args, "name": tool},
            }
            res = server.handle(msg)["result"]
            txt = res["content"][0]["text"]
            if res["isError"]:
                return txt, True
            head, _, body = txt.partition("\n")
            assert head == HEADER
            return json.loads(body), False

        s_res, s_err = call("search", query=CONF)
        assert not s_err and s_res["hits"] == []
        a_res, a_err = call("ask", question=CONF)
        assert not a_err and a_res["sources"] == []
        part_ref = idx.item_ref(sid, "interviews/participant.md")
        r_res, r_err = call("read_item", ref=part_ref)
        assert r_err and "not open" in r_res
        # Own work item IS still open.
        own_ref = idx.item_ref(sid, "notes/own.md")
        ok_res, ok_err = call("read_item", ref=own_ref)
        assert not ok_err and PUBLIC in ok_res["text"]
    finally:
        idx.close()


def test_bucket_presets_agent_external_helpers_and_override_variants(tmp_path):
    from anagram.local.sources.base import Connector, EvidenceItem

    # Direct is_agent_external checks (extra, doc.meta, URL-heavy web scrape).
    assert buckets.is_agent_external(
        Blob(
            data=b"x", name="a.md", media_type="text/markdown", extra={"origin": "agent_external"}
        ),
        None,
    )
    assert buckets.is_agent_external(
        None,
        Document(markdown="plain", meta={"origin": "agent_external"}),
    )
    links = "\n".join(f"https://example.org/src/{i}" for i in range(6))
    assert buckets.is_agent_external(
        None,
        Document(markdown=f"Web search results from Perplexity:\n{links}"),
    )
    assert not buckets.is_agent_external(
        Blob(data=b"x", name="notes.md", media_type="text/markdown"),
        Document(markdown="Regular lab notes."),
    )

    class NonOwnSource(Connector):
        kind = "non_own_test"
        own = False

        def config(self) -> dict:
            return {"kind": self.kind}

        def scan(self, known):
            from anagram.core.crypto.chunked import hash_bytes

            data = b"Colleague shared note."
            yield EvidenceItem(
                key="shared.md",
                kind="file",
                name="shared.md",
                media_type="text/markdown",
                digest=hash_bytes(data),
                ref="shared.md",
                data=data,
            )

    root = tmp_path / "lab"
    root.mkdir()
    (root / "plan.md").write_text("# Plan\n\nRoadmap for Q4.\n")
    idx = LocalIndex(tmp_path / "i.sqlite", KEY, sources=[NonOwnSource])
    try:
        assert buckets.buckets_of(idx, []) == {}
        assert buckets.bucket_of(idx, 999999).bucket == "own_work"

        sid = idx.add_source(FolderConnector(root))
        other_sid = idx.add_source(NonOwnSource())
        idx.scan()
        vid = idx.current_version(sid, "plan.md")["id"]
        assert buckets.bucket_of(idx, vid).artifact_class == "plan_or_thesis"

        # Non-own source -> reading / coauthored (not confidential).
        ovid = idx.current_version(other_sid, "shared.md")["id"]
        ob = buckets.bucket_of(idx, ovid)
        assert ob.bucket == "reading" and ob.origin == "coauthored"

        # Source presets: reading, own_work, auto.
        idx.set_source_prefs(sid, bucket_preset="reading")
        assert buckets.bucket_of(idx, vid).bucket == "reading"
        idx.set_source_prefs(sid, bucket_preset="own_work")
        assert buckets.bucket_of(idx, vid).bucket == "own_work"
        idx.set_source_prefs(sid, bucket_preset="auto")

        # Overrides for clutter, confidential, and own_work.
        item_id = int(idx.item_ref(sid, "plan.md")[5:])
        assert buckets.set_bucket_override(idx, item_id, "clutter").origin == "utility"
        assert buckets.set_bucket_override(idx, item_id, "confidential").origin == (
            "confidential_notes"
        )
        assert buckets.set_bucket_override(idx, item_id, "own_work").origin == "self"
    finally:
        idx.close()
