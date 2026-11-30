"""Plan P2 tests: local indexing hygiene, privacy guardrails, authorship,
foreign Git repo folder classification, deduplication, and `default_scope`."""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import date

import pytest
from indexkit import KEY

from anagram.local.index import media
from anagram.local.index.local import LocalIndex
from anagram.local.sources import FakeOrcid, FolderConnector, GitConnector, OrcidWorksConnector
from anagram.local.sources.git import git_env
from anagram.local.understanding import buckets
from anagram.local.understanding.profile import combine as comb
from anagram.local.understanding.profile.items import from_index
from anagram.local.understanding.profile.lens import ProfileLens
from anagram.local.understanding.profile.schema import LensItem
from anagram.models.embed import FakeEmbedder
from anagram.models.providers.fake import FakeTextModel
from anagram.shell.client import Client

pytestmark = pytest.mark.usefixtures("no_network")
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

TODAY = date(2026, 11, 20)


def _git(repo, *args):
    subprocess.run(  # noqa: S603
        [shutil.which("git"), "-C", str(repo), *args],
        env=git_env(),
        check=True,
        capture_output=True,
    )


def _write(path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


# ------------------------------------------------ FolderConnector & media.py


def test_folder_connector_skips_dev_caches_secret_files_and_venv_env_only(tmp_path):
    root = tmp_path / "workspace"
    # Research files that MUST survive (including `env/` without `pyvenv.cfg`).
    _write(root / "notes" / "protocol.md", "# Cryo-EM Protocol\n\nStep 1.\n")
    _write(root / "env" / "rl_gridworld.py", "# RL environment simulator\nx = 1\n")

    # Dev / dependency / cache dirs that MUST be skipped.
    for ignored_dir in (
        "node_modules/pkg/index.js",
        ".venv/lib/site.py",
        "venv/lib/site.py",
        "sub/.env/file.txt",
        ".conda/env.txt",
        "site-packages/foo.py",
        "build/out.txt",
        "dist/bundle.js",
        "target/debug/app.rs",
        ".next/cache.json",
        ".nuxt/cache.json",
        ".tox/py313/log.txt",
        ".pytest_cache/README.md",
        ".mypy_cache/index.json",
        ".ruff_cache/0.json",
        ".cache/data.txt",
        "vendor/lib.go",
        "Pods/pod.h",
        ".gradle/init.txt",
        ".idea/workspace.xml",
    ):
        _write(root / ignored_dir, "ignored dependency content")

    # `env/` WITH `pyvenv.cfg` MUST be skipped as a Python virtualenv.
    _write(root / "proj" / "env" / "pyvenv.cfg", "home = /usr/bin\n")
    _write(root / "proj" / "env" / "lib" / "pkg.py", "x = 1\n")

    # Secret files that MUST be skipped.
    for secret_file in (
        ".env",
        ".env.local",
        ".env.production",
        "certs/server.pem",
        "certs/private.key",
        "certs/store.p12",
        "certs/store.pfx",
        "certs/trust.jks",
        "ssh/id_rsa",
        "ssh/id_rsa.pub",
        "ssh/id_ed25519",
        "ssh/id_ed25519.pub",
        "credentials.json",
        ".netrc",
        ".npmrc",
        ".pypirc",
    ):
        _write(root / secret_file, "SECRET=do-not-index")

    # Case-insensitive ignored dir & `ENV/` virtualenv check.
    _write(root / "Node_Modules" / "dep.js", "ignored")
    _write(root / "proj2" / "ENV" / "pyvenv.cfg", "home = /usr/bin\n")
    _write(root / "proj2" / "ENV" / "site.py", "ignored")

    found = sorted(item.key for item in FolderConnector(root).scan({}))
    assert found == ["env/rl_gridworld.py", "notes/protocol.md"]


def test_media_sniffing_allows_research_extensions_and_blocks_secret_and_db_suffixes():
    # Legitimate research prose / Stata do-file extensions.
    for name in ("refs.bib", "notes.org", "paper.typ", "manual.adoc", "analysis.do"):
        assert media.sniff_bytes(b"research prose\n", name) == "text/plain", name

    # Legitimate research / scientific code extensions.
    for name in (
        "model.stan",
        "pipeline.nf",
        "Snakefile.smk",
        "header.hpp",
        "header.hh",
        "kernel.cc",
        "kernel.cxx",
        "solver.f90",
        "Main.java",
        "script.rb",
        "parse.pl",
    ):
        assert media.sniff_bytes(b"// code\n", name) == "text/x-code", name

    # Safe extensionless text files stay text/plain.
    for name in (
        "README",
        "NOTES",
        "CHANGELOG",
        "LICENSE",
        "AUTHORS",
        "CITATION",
        "Makefile",
        "Dockerfile",
    ):
        assert media.sniff_bytes(b"plain text content\n", name) == "text/plain", name

    # Secret, config, log, lock, and DB suffixes ALWAYS return OCTET (never sniffed as prose/html).
    for name in (
        ".env",
        ".env.local",
        "credentials.json",
        "cert.pem",
        "tls.key",
        "bundle.p12",
        "bundle.pfx",
        "trust.jks",
        "ca.crt",
        "app.cfg",
        "settings.ini",
        "nginx.conf",
        "run.log",
        "uv.lock",
        "dump.sql",
        "local.db",
        "store.sqlite",
    ):
        assert media.sniff_bytes(b"KEY=value\n", name) == media.OCTET, name
        assert media.sniff_bytes(b"<!doctype html><html></html>", name) == media.OCTET, name

    # Arbitrary unknown extensionless dotfiles or unknown extensions are not blindly sniffed.
    assert media.sniff_bytes(b"export TOKEN=abc\n", ".zsh_history") == media.OCTET
    assert media.sniff_bytes(b"some raw dump\n", "artifact.unknownext") == media.OCTET


# ----------------------------------------- CSV prose=False & secret screening


def test_csv_prose_false_never_enters_profile_lens_while_code_and_orcid_survive(tmp_path):
    root = tmp_path / "lab"
    _write(root / "measurements.csv", "sample,yield\nA1,We can share secret reagent XYZ\n")
    _write(root / "notes.md", "# Lab Note\n\nWe can share cryo-EM vitrification protocols.\n")
    _write(root / "align.stan", "// We can share Stan hierarchical calibration scripts.\n")

    fake_orcid = FakeOrcid()
    fake_orcid.add_work(
        "fake-0000-0001-0000-0001",
        42,
        "Published Cryo-EM Methods",
        2025,
        "10.5555/own.42",
        "Nature",
    )
    idx = LocalIndex(tmp_path / "i.sqlite", KEY, transport=fake_orcid)
    try:
        idx.add_source(FolderConnector(root))
        idx.add_source(OrcidWorksConnector("fake-0000-0001-0000-0001", transport=fake_orcid))
        idx.scan(process=True)

        items = from_index(idx)
        by_suffix = {it.id.split(":", 1)[1]: it for it in items}
        assert "measurements.csv" not in by_suffix
        assert "notes.md" in by_suffix and by_suffix["notes.md"].role == "doc"
        assert "align.stan" in by_suffix and by_suffix["align.stan"].role == "code"
        assert "42" in by_suffix and by_suffix["42"].role == "publication"
        assert by_suffix["42"].published is True
    finally:
        idx.close()


def test_sensitive_paths_and_anchored_content_screen_avoid_false_positives(tmp_path):
    root = tmp_path / "lab"
    # Assemble synthetic secrets dynamically so static secret scanners do not trip.
    pem_key = f"{'-----BEGIN'} RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n"
    openai_tok = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx"
    anth_tok = "sk-" + "ant-" + "0123456789abcdefghijKLMN"
    gh_tok = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    gh_pat = "github_" + "pat_" + "11ABCDEFG_0123456789abcdef"
    aws_tok = "AKIA" + "0123456789ABCDEF"
    slack_tok = "xox" + "b-" + "1234567890-abcdefghij"

    files = {
        # Sensitive folders / filename tokens -> confidential.
        "hr/onboarding.md": "New hire checklist.",
        "salary/2026.md": "Compensation table.",
        "legal/counsel.md": "Legal correspondence.",
        "patents/filing1.md": "Provisional patent draft.",
        "finance/accounts.md": "Lab account statement.",
        "medical-records/visit.md": "Clinic visit summary.",
        "phi/subjects.md": "Subject identifiers.",
        "offer-letter/postdoc.md": "Postdoc appointment offer.",
        "grant-review/panel_a.md": "Panel score notes.",
        "taxes/2025.md": "Tax return.",
        "passport_scan.md": "Passport details.",
        "ssn_form.md": "W9 form.",
        "hr_records_2026.md": "Employee reviews.",
        "phi_data_export.md": "Patient records export.",
        # Anchored content-screen matches -> confidential.
        "notes/leaked_pem.md": f"# Server notes\n\n{pem_key}",
        "notes/leaked_sk.md": f"# Config\n\nAPI token: {openai_tok}\n",
        "notes/leaked_sk_bare.md": f"# Config\n\nLegacy key: {'sk-' + 'AbCdEfGhIj1234567890'}\n",
        "notes/leaked_ant.md": f"# Config\n\nToken: {anth_tok}\n",
        "notes/leaked_ghp.md": f"# Script\n\nexport TOKEN={gh_tok}\n",
        "notes/leaked_pat.md": f"# Script\n\nPAT={gh_pat}\n",
        "notes/leaked_aws.md": f"# Cloud\n\nKey {aws_tok}\n",
        "notes/leaked_slack.md": f"# Bot\n\nHook {slack_tok}\n",
        "notes/doc_nda.md": "# NON-DISCLOSURE AGREEMENT\n\nBetween Party A and Party B.\n",
        "notes/doc_mutual.md": "# Mutual NDA\n\nConfidential exchange terms.\n",
        "notes/doc_strict.md": "STRICTLY CONFIDENTIAL\n\nInternal board memo.\n",
        "notes/doc_legal.md": "ATTORNEY-CLIENT PRIVILEGED\n\nIP advice.\n",
        "notes/doc_review.md": "# Peer Review Report\n\nReferee 2 comments on manuscript.\n",
        # Safe research docs that MUST NOT false-positive!
        "medical/imaging_pipeline.md": "# Medical Imaging\n\nMRI reconstruction benchmark.\n",
        "notes/disk_benchmark.md": (
            "# Disk-Based Indexing\n\nOur disk-based-indexing-benchmark-2026 improves throughput.\n"
        ),
        "notes/sklearn_grid.md": (
            "# Hyperparameter Tuning\n\n"
            "Ran sk-learn-hyperparameter-grid-search on cross-validation folds.\n"
        ),
        "notes/hr_tem_protocol.md": "# HR-TEM Protocol\n\nHigh-resolution TEM imaging settings.\n",
        "notes/24_hr_assay.md": (
            "# 24-Hour Assay\n\nEnzyme kinetics incubation results measured at 24 h.\n"
        ),
        "notes/phi_psi_angles.py": "# Ramachandran phi/psi dihedral angles\nphi = 1.0\n",
        "notes/physics_phase.md": "# Physics\n\nPhase angle physics simulation.\n",
    }
    safe_files = {
        "medical/imaging_pipeline.md",
        "notes/disk_benchmark.md",
        "notes/sklearn_grid.md",
        "notes/hr_tem_protocol.md",
        "notes/phi_psi_angles.py",
        "notes/physics_phase.md",
    }
    non_confidential_files = safe_files | {"notes/24_hr_assay.md"}
    for rel, text in files.items():
        _write(root / rel, text)

    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        sid = idx.add_source(FolderConnector(root))
        idx.scan(process=True)

        def bucket(rel: str) -> str:
            return buckets.bucket_of(idx, idx.current_version(sid, rel)["id"]).bucket

        for safe in safe_files:
            assert bucket(safe) == "own_work", safe
        # `24_hr_assay.md` must never be misclassified as `confidential` due to `hr`.
        assert bucket("notes/24_hr_assay.md") != "confidential"

        for rel in files:
            if rel in non_confidential_files:
                continue
            assert bucket(rel) == "confidential", rel
    finally:
        idx.close()


# ------------------------------- Authorship, foreign Git repos & own/3P PDFs


@needs_git
def test_owner_emails_from_local_client_and_foreign_git_folder_files(tmp_path, monkeypatch):
    # Bare LocalIndex.__init__ must NEVER read host ~/.gitconfig.
    bare = LocalIndex(tmp_path / "bare.sqlite", KEY)
    try:
        assert bare.owner_emails == frozenset()
        assert bare.owner_names == frozenset()
    finally:
        bare.close()

    # Client.owner_emails / owner_names flow into LocalIndex.for_client() without Google OAuth.
    monkeypatch.setattr(
        "anagram.local.index.local._git_user_identity",
        lambda: (frozenset(), frozenset()),
    )
    home = tmp_path / "home"
    client = Client.init(home)
    client.device.config["identity"] = {
        "display_name": "Elena Rostova",
        "email": "elena@uni.example",
    }
    client._owner_profile = None

    workspace = tmp_path / "workspace"
    own_repo = workspace / "my_solver"
    own_repo.mkdir(parents=True)
    _git(own_repo, "init", "-q")
    _write(own_repo / "solver.py", "# My PDE solver\nprint('ok')\n")
    _git(own_repo, "add", "solver.py")
    _git(
        own_repo,
        "-c",
        "user.name=Elena Rostova",
        "-c",
        "user.email=elena@uni.example",
        "commit",
        "-q",
        "-m",
        "Initial solver",
    )

    foreign_repo = workspace / "cloned_upstream"
    foreign_repo.mkdir(parents=True)
    _git(foreign_repo, "init", "-q")
    _write(foreign_repo / "lib.py", "# Upstream third-party library\nprint('upstream')\n")
    _git(foreign_repo, "add", "lib.py")
    _git(
        foreign_repo,
        "-c",
        "user.name=Upstream Dev",
        "-c",
        "user.email=maintainer@upstream.example",
        "commit",
        "-q",
        "-m",
        "Upstream release",
    )

    # Also test a second foreign repo indexed ONLY via FolderConnector (no GitConnector source).
    foreign_folder_only = workspace / "cloned_no_git_source"
    foreign_folder_only.mkdir(parents=True)
    _git(foreign_folder_only, "init", "-q")
    _write(foreign_folder_only / "tool.py", "# Another upstream tool\n")
    _git(foreign_folder_only, "add", "tool.py")
    _git(
        foreign_folder_only,
        "-c",
        "user.name=Other Dev",
        "-c",
        "user.email=other@external.example",
        "commit",
        "-q",
        "-m",
        "External commit",
    )

    idx = LocalIndex.for_client(client)
    try:
        assert "elena@uni.example" in idx.owner_emails
        assert "Elena Rostova" in idx.owner_names

        folder_sid = idx.add_source(FolderConnector(workspace))
        own_git_sid = idx.add_source(GitConnector(own_repo))
        foreign_git_sid = idx.add_source(GitConnector(foreign_repo))
        idx.scan(process=True)

        # `repo_is_foreign()` works purely via LocalClient.owner_emails (no Google OAuth).
        assert buckets.repo_is_foreign(idx, own_git_sid) is False
        assert buckets.repo_is_foreign(idx, foreign_git_sid) is True

        # FolderConnector indexes working-tree files of BOTH repos, and buckets.py classifies:
        # - own repo working-tree file -> own_work
        # - foreign repo working-tree files (both with & without GitConnector) -> reading!
        own_file_b = buckets.bucket_of(
            idx, idx.current_version(folder_sid, "my_solver/solver.py")["id"]
        )
        for_file_b = buckets.bucket_of(
            idx, idx.current_version(folder_sid, "cloned_upstream/lib.py")["id"]
        )
        for_only_b = buckets.bucket_of(
            idx, idx.current_version(folder_sid, "cloned_no_git_source/tool.py")["id"]
        )
        assert own_file_b.bucket == "own_work"
        assert for_file_b.bucket == "reading" and for_file_b.reason == "cloned repository file"
        assert for_only_b.bucket == "reading" and for_only_b.reason == "cloned repository file"

        # Enclosing `.git` fallback works even if `same_project` relation is absent.
        idx.store.x("DELETE FROM relation WHERE kind = 'same_project'")
        for_fallback = buckets.bucket_of(
            idx, idx.current_version(folder_sid, "cloned_no_git_source/tool.py")["id"]
        )
        assert for_fallback.bucket == "reading" and for_fallback.reason == "cloned repository file"
    finally:
        idx.close()
        client.close()


def test_bind_client_makes_zero_http_calls_and_caches_git_identity(tmp_path, monkeypatch):
    import anagram.local.index.local as local_mod

    home = tmp_path / "home"
    client = Client.init(home)
    # Simulate an HTTP-mode client with a token AND a locally cached profile in vault.
    client.device.config["node"] = {"mode": "http", "url": "https://node.example"}
    client.device.http.token = "session-token-test"  # noqa: S105
    client.account._cache_profile(display_name="Elena Rostova", email="elena@uni.example")

    def fail_http(*_args, **_kwargs):
        raise AssertionError("bind_client/owner_emails/owner_names must NEVER perform HTTP I/O")

    monkeypatch.setattr(client.device.http, "call", fail_http)

    # Verify `_git_user_identity()` caches by gitconfig mtimes (only spawns subprocesses once).
    git_calls: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        git_calls.append(list(cmd))
        key = cmd[-1]
        out = "gituser@uni.example\n" if key == "user.email" else "Git User\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(local_mod, "_GIT_ID_CACHE", None)
    monkeypatch.setattr(local_mod.subprocess, "run", fake_run)

    idx = LocalIndex.for_client(client)
    try:
        assert "elena@uni.example" in idx.owner_emails
        assert "gituser@uni.example" in idx.owner_emails
        assert "Elena Rostova" in idx.owner_names
        first_count = len(git_calls)
        assert first_count == 2  # user.email + user.name

        # Re-binding the client must NOT spawn git subprocesses again or make HTTP calls.
        idx.bind_client(client)
        assert len(git_calls) == first_count
    finally:
        idx.close()
        client.close()


def test_own_published_pdfs_stay_own_work_while_third_party_footer_doi_routes_to_reading(tmp_path):
    root = tmp_path / "docs"
    padding = "Detailed experimental section paragraph for length. " * 60  # > 2,500 chars

    # 1. Own published paper matched by ORCID DOI (even without author name in header).
    _write(
        root / "own_orcid_paper.md",
        "# Cryo-EM Tilt Series Alignment\n\n"
        "Abstract: We present a fast tilt-series solver.\n\n"
        f"{padding}\n\n"
        "Published in Journal of Structural Biology. DOI: 10.5555/own.2025.01\n",
    )

    # 2. Own published paper matched by `owner_names` in author header (including Unicode surname).
    _write(
        root / "own_author_paper.md",
        "# Phase-Plate Defocus Modeling\n\n"
        "E. Rostova, K. Patel\n\n"
        "Abstract: We derive a defocus correction model.\n\n"
        "DOI: 10.1038/s41592-025-0001\n",
    )
    _write(
        root / "own_unicode_author_paper.md",
        "# Electron Diffraction Analysis\n\n"
        "M. García, H. Müller\n\n"
        "Abstract: High-contrast diffraction analysis.\n\n"
        "DOI: 10.1038/s41592-025-0002\n",
    )

    # 3. Third-party paper with DOI ONLY in non-bibliography footer (last 1,500 chars) -> reading.
    _write(
        root / "third_party_footer_doi.md",
        "# Unrelated Ribosome Structure\n\n"
        "Jane Doe, Bob Jones\n\n"
        "Abstract: High-resolution ribosome maps.\n\n"
        f"{padding}\n\n"
        "Copyright 2025 Nature Portfolio. https://doi.org/10.1038/s41586-025-9999\n",
    )

    # 4. Third-party paper citing owner's name AND owner's ORCID DOI in References -> reading!
    _write(
        root / "third_party_citing_owner.md",
        "# Survey of Cryo-EM Tools\n\n"
        "Claire Wu, David Lin\n\n"
        "Abstract: A comparative survey of alignment algorithms.\n\n"
        "DOI: 10.1016/j.jsb.2025.108000\n\n"
        f"{padding}\n\n"
        "References:\n[1] Elena Rostova (2025). Cryo-EM Tilt Series Alignment. "
        "DOI: 10.5555/own.2025.01\n",
    )

    # 5. Own manuscript draft citing DOIs ONLY in References (no header DOI) -> own_work!
    _write(
        root / "own_draft_with_refs.md",
        "# Draft Manuscript on Denoising\n\n"
        "Abstract: We benchmark denoising kernels on low-dose images.\n\n"
        f"{padding}\n\n"
        "## References\n"
        "[1] Smith et al. DOI: 10.1038/s41586-024-1111\n"
        "[2] Jones et al. DOI: 10.1038/s41586-024-2222\n",
    )

    # 6. Third-party papers whose titles/headers contain "a white noise model" or
    #    "# A Smith-Waterman kernel" must NOT falsely match Alice White / Alice Smith!
    _write(
        root / "third_party_white_noise.md",
        "# A white noise model for detector readout\n\n"
        "We analyze a white noise model for CMOS sensors.\n\n"
        "Abstract: Sensor characterization.\n\n"
        "DOI: 10.1103/PhysRevApplied.2025.01\n",
    )
    _write(
        root / "third_party_smith_waterman.md",
        "# A Smith-Waterman kernel for GPUs\n\n"
        "K. Chen, R. Patel\n\n"
        "Abstract: Fast GPU sequence alignment.\n\n"
        "DOI: 10.1093/bioinformatics/2025.02\n",
    )

    fake_orcid = FakeOrcid()
    fake_orcid.add_work(
        "fake-0000-0001-0000-0001",
        101,
        "Cryo-EM Tilt Series Alignment",
        2025,
        "10.5555/own.2025.01",
        "Journal of Structural Biology",
    )

    idx = LocalIndex(
        tmp_path / "i.sqlite",
        KEY,
        owner_names=["Elena Rostova", "María García", "Alice White", "Alice Smith"],
        transport=fake_orcid,
    )
    try:
        fsid = idx.add_source(FolderConnector(root))
        idx.add_source(OrcidWorksConnector("fake-0000-0001-0000-0001", transport=fake_orcid))
        idx.scan(process=True)

        for own_doc in (
            "own_orcid_paper.md",
            "own_author_paper.md",
            "own_unicode_author_paper.md",
            "own_draft_with_refs.md",
        ):
            assert (
                buckets.bucket_of(idx, idx.current_version(fsid, own_doc)["id"]).bucket
                == "own_work"
            ), own_doc

        for reading_doc in (
            "third_party_footer_doi.md",
            "third_party_citing_owner.md",
            "third_party_white_noise.md",
            "third_party_smith_waterman.md",
        ):
            assert (
                buckets.bucket_of(idx, idx.current_version(fsid, reading_doc)["id"]).bucket
                == "reading"
            ), reading_doc
    finally:
        idx.close()


# ----------------------------------------- Deduplication & ProfileLens scope


def test_duplicate_of_surviving_components_and_versioned_draft_families(tmp_path):
    root = tmp_path / "lab"
    dup_text = "# Shared Protocol\n\nWe can share vitrification blotting parameters.\n"

    # Exact duplicates: both survive -> keep shortest path (`notes/proto.md`) when dates match.
    p_short = root / "notes" / "proto.md"
    p_long = root / "notes" / "archive" / "copy_of_proto.md"
    _write(p_short, dup_text)
    _write(p_long, dup_text)
    ts = 1_760_000_000
    os.utime(p_short, (ts, ts))
    os.utime(p_long, (ts, ts))

    # Duplicate whose target is confidential -> surviving own_work item MUST NOT be dropped!
    lone_text = "# Unique Analysis\n\nWe can share tilt-series calibration scripts.\n"
    _write(root / "interviews" / "dup_in_confidential.md", lone_text)
    _write(root / "notes" / "surviving_copy.md", lone_text)

    # Sibling versioned draft families in same parent folder -> keep latest revision only.
    _write(root / "drafts" / "manuscript_v1.md", "# Draft v1\n\nOld text v1.\n")
    _write(root / "drafts" / "manuscript_v2.md", "# Draft v2\n\nLatest text v2.\n")
    _write(root / "drafts" / "proposal_draft.md", "# Grant draft\n\nInitial outline.\n")
    _write(root / "drafts" / "proposal_final.md", "# Grant final\n\nFinal aims.\n")
    for p in (root / "drafts").iterdir():
        os.utime(p, (ts, ts))

    # Distinct numbered files & cross-folder files MUST NOT be collapsed.
    _write(root / "notes" / "note1.md", "# Note 1\n\nExperiment one.\n")
    _write(root / "notes" / "note2.md", "# Note 2\n\nExperiment two.\n")
    _write(root / "proj_a" / "report_v1.md", "# Project A Report\n\nAlpha.\n")
    _write(root / "proj_b" / "report_v2.md", "# Project B Report\n\nBeta.\n")

    idx = LocalIndex(tmp_path / "i.sqlite", KEY)
    try:
        idx.add_source(FolderConnector(root))
        idx.scan(process=True)

        keys = {it.id.split(":", 1)[1] for it in from_index(idx)}
        assert "notes/proto.md" in keys
        assert "notes/archive/copy_of_proto.md" not in keys
        assert "notes/surviving_copy.md" in keys
        assert "drafts/manuscript_v2.md" in keys
        assert "drafts/manuscript_v1.md" not in keys
        assert "drafts/proposal_final.md" in keys
        assert "drafts/proposal_draft.md" not in keys
        assert {"notes/note1.md", "notes/note2.md"} <= keys
        assert {"proj_a/report_v1.md", "proj_b/report_v2.md"} <= keys
    finally:
        idx.close()


def test_profile_lens_default_scope_validation_and_cache_key():
    def rules(req):
        if "research topics" in req.system:
            return {"topics": []}
        return {"kind": "offer", "class": "method"}

    items = [LensItem("d1", "doc", "2026-11-01", "We can share cryo-EM grid protocols.")]
    lens = ProfileLens(FakeTextModel(rules), FakeEmbedder())

    k_inside = lens.cache_key(items, TODAY, default_scope="inside")
    k_both = lens.cache_key(items, TODAY, default_scope="both")
    assert k_inside != k_both

    # Default Python behavior remains `inside` (preserving existing contract).
    v_default = lens.view(items, today=TODAY)
    assert all(ln.scope == "inside" for ln in v_default.offers + v_default.wants)

    v_both = lens.view(items, today=TODAY, default_scope="both")
    assert v_both is not v_default
    assert v_both.read == 0  # item signals were reused from cache, only combine/draft ran
    assert all(ln.scope == "both" for ln in v_both.offers + v_both.wants)

    with pytest.raises(ValueError, match="default_scope"):
        lens.view(items, today=TODAY, default_scope="outside")
    with pytest.raises(ValueError, match="default_scope"):
        comb.draft([], default_scope="invalid")
