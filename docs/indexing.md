# Indexing: buckets, local OCR, upgrades, and plug-ins

When you connect a folder, Git repository, Obsidian vault, Zotero library,
Google Drive, Gmail, Microsoft OneDrive, Outlook, or Notion workspace, Anagram
indexes everything **on your computer** inside an encrypted SQLCipher store. The full protocol and schema
rules are in [spec/index.md](../spec/index.md); this guide explains how Anagram
sorts your files into buckets, reads slides and scanned documents, handles app
upgrades, runs the background helper, and loads custom plug-ins.

## How Anagram organizes indexed files (4 buckets)

Research folders and connected accounts mix very different kinds of files: your
own notes and scripts, published papers you are reading, private interviews or
peer reviews, and system clutter. To keep priority proofs honest, matching
useful, and sensitive material strictly on your device, Anagram classifies every
indexed item into **one of four buckets**:

```mermaid
flowchart LR
    Sources["Connected sources<br/>Folders · Git · Obsidian · Zotero<br/>Google Drive · Gmail · OneDrive · Outlook · Notion"]
    Classify["Local 4-bucket classifier<br/>(synchronous on scan,<br/>refined after conversion)"]

    Own["Your work (own_work)<br/>Notes, code, data, slides,<br/>drafts, coauthored and<br/>agent-directed work"]
    Read["Reading (reading)<br/>Zotero, papers/, arXiv/DOI<br/>PDFs, cloned third-party repos"]
    Conf["Confidential (confidential)<br/>Received mail, other-owner Drive,<br/>AI web-research dumps,<br/>IRB/NDA/interview/review folders"]
    Clut["Clutter (clutter)<br/>OS temp files, build noise,<br/>admin logistics"]

    OutOwn["Priority proofs (auto-checkpointed)<br/>Complementarity matching<br/>Local search and Ask"]
    OutRead["Local search and Ask<br/>Light topic context only<br/>(no proofs, no offers)"]
    OutConf["Hard wall: local search only<br/>Blocked from proofs, matching,<br/>external models and MCP"]
    OutClut["Hidden by default<br/>(never checkpointed or matched)"]

    Sources --> Classify
    Classify --> Own --> OutOwn
    Classify --> Read --> OutRead
    Classify --> Conf --> OutConf
    Classify --> Clut --> OutClut
```

| Bucket ID | Library tab | What lands here by default | Priority proofs | Matching | Local search & Ask | External models & MCP |
| --- | --- | --- | --- | --- | --- | --- |
| `own_work` | **Your work** | Notes, code, datasets, slides, manuscripts, ORCID works, and coauthored or agent-directed work | Yes (auto-checkpointed) | Yes (drafts lines & inferred readings) | Yes | Only if you opt in |
| `reading` | **Reading** | Zotero exports & libraries, `papers/` / `literature/` / `reading/` / `references/` folders, PDFs with arXiv or DOI headers, and cloned third-party Git repos | No | Light topic context only (never offers or needs) | Yes | Only if you opt in |
| `confidential` | **Confidential** | Received mail, other-owner Drive files, web-scraped AI dumps (Perplexity, Deep Research), sensitive folders (`interviews/`, `IRB/`, `HIPAA/`, `NDA/`, `peer-review/`, `1on1/`, `private-notes/`), or items you mark Confidential | No | Never | Private local search only | **Hard wall (blocked)** |
| `clutter` | **Clutter** | OS & editor temp files, build/system noise, and administrative logistics | No | Never | Hidden by default | Blocked / skipped |

### How authorship and provenance are detected

Classification runs in two passes—first synchronously during scan (so priority
checkpoints know immediately what belongs to you) and then refined after
conversion and rules enrichment:

- **Zotero & bibliographies** (`zotero_file`, `zotero_web`, `.csl.json`,
  `zotero-export.json`): bibliographic paper entries (`zotero_item`) are always
  sorted into **Reading** (`literature`), never priority-checkpointed. Connected
  Zotero Web libraries (`zotero_web`) also index your own reading notes
  (`zotero_note`) and PDF annotation comments (`zotero_annotation`) as **Your
  work** (`own_work`), while strictly isolating highlighted excerpts copied from
  other authors' PDFs (`annotationText`) into `context_chunk` (pure highlights
  without your own comment are quarantined as third-party).
- **Local `.eml` archives vs. Gmail**: Gmail unpacks qualifying attachments into
  standalone `email_attachment` items with full third-party/forward quarantine.
  Local `.eml` files in a watched folder stay 1-file = 1-item for fast scanning,
  recording top-level attachment filenames in `document.meta["attachments"]` on
  own non-forwarded messages only.
- **Git & GitHub repositories**: inspects commit author emails and AI
  `Co-Authored-By:` trailers. Commits with an AI co-author trailer stay in
  **Your work** as `agent_directed`; collaborator commits in your repo stay in
  **Your work** as `coauthored`. When your owner emails are known and a cloned
  repository has zero commits authored by you, the whole repo is sorted into
  **Reading** (`literature`).
- **Google Drive, OneDrive & Notion**: your own files and shared-drive
  collaborations stay in **Your work**, while files owned solely by other people
  (including OneDrive items shared with you or without a matching owner ID/email)
  are marked third-party and quarantined into **Confidential**. Google Drive and
  OneDrive preserve selected folder names (`folder_path`, never stored for
  third-party files) so path-based privacy and reading rules (including
  space-separated names such as `Due Diligence/`, `Data Room/`, `Applications/`,
  `Papers/`, `IRB/`) work the same as on local folders.
- **Outlook & Gmail**: both mail connectors stay strictly private (never
  permitted in Team spaces, and `bucket_preset` refuses non-confidential overrides).
  Authorship is determined fail-closed from the provider's sent folder (`SENT`
  label in Gmail, `SentItems` folder in Outlook) rather than trusting the `From`
  header. Both reuse the same MIME/HTML quote-splitting, inline document
  attachment extraction, and forwarded/thread-duplicate attachment quarantine.
- **Meeting & interview transcripts (`.vtt`, `.srt`)**: extracted locally with
  timestamps stripped and speaker turns preserved, and classified synchronously
  into **Confidential** by default so third-party speech never leaks into
  matching, priority proofs, Team spaces, external models, or MCP (searchable
  locally; users may override a solo monologue explicitly).
- **Supported document formats**: built-in local converters read PDF, DOCX,
  PPTX, XLSX, HTML, EPUB, OpenDocument (`.odt`, `.ods`, `.odp`), Rich Text
  (`.rtf`), Markdown, LaTeX (`.tex`), Jupyter notebooks (`.ipynb`), CSV/TSV,
  WebVTT/SubRip transcripts (`.vtt`, `.srt`), `.eml`, Obsidian `.canvas`, and
  source code comments. Legacy OLE binaries (`.doc`, `.xls`, `.ppt`) remain
  evidence-hashed for priority proofs and are skipped for text conversion unless
  saved as OOXML, ODF, or PDF.
- **Received email, forwarded attachments, & web-scraped AI research dumps**:
  received messages, their attachments, attachments on forwarded `SENT` messages
  (including RFC 2047-encoded `Fwd:` subjects, forwarded body boundaries, nested
  `message/rfc822` forwards, and attachments whose digest matches a received
  attachment in the same thread), quoted replies (plain text and HTML-only
  fallback with fail-closed quote container stripping), and scraped reports
  (e.g. Perplexity or Deep Research dumps) are quarantined into **Confidential**
  and stored in `context_chunk` (separate from your own text), so they never
  feed priority proofs, matching drafts, external models, or MCP assistants.
  Document attachments sent with `Content-Disposition: inline` (common in Apple
  Mail and Outlook) are indexed without pulling in inline signature images. Own
  sent-email `To`/`Cc` recipients and Drive collaborator modifiers feed local
  hashed known-contact tags so matching avoids peers you already collaborate
  with.

### Folder roles and sticky overrides

You are always in control of how your files are sorted:

- **Folder role presets (per source):** In **Sources**, each source has a
  **Folder role** (`Auto-sort`, `Your work`, `Reading`, or `Confidential`). For
  example, you can set a `Shared-Literature` folder to **Reading** or an
  `IRB-Studies` folder to **Confidential** (`bucket_preset` on
  `POST/PATCH /api/sources`). Third-party text and web-scraped AI dumps always
  stay quarantined in **Confidential** regardless of folder preset.
- **Sticky per-item overrides:** On any item in **Library**, you can see why
  Anagram placed it in its bucket and move it to another bucket
  (`PUT /api/items/{ref}/bucket`). Your choice is stored in `bucket_override` so
  it survives file edits and index rebuilds. Moving an item to or from
  **Confidential** also updates your signed local `TrustPolicy` automatically so
  the confidential hard wall takes effect immediately.

### Onboarding roles and funder-safe confidential screening

Different roles have different confidentiality boundaries and different work
cadences. During onboarding (and anytime in **Account → Edit profile**), you can
choose one of three **100% local** roles — your role never leaves your computer
and never changes the sealed matching wire format (`anagram.pack.v2`) or
anonymity sets:

- **Researcher** *(default)*: treats your own grant applications, proposals, and
  `submissions/` folders as **Your work**, while keeping durable methods,
  assays, datasets, and negative results active for years.
- **Program director**: adapts local indexing for shifting funding theses, open
  RFPs, and diligence workflows, and automatically quarantines incoming grant
  applications, letters of inquiry, pitch decks, and diligence folders into
  **Confidential**.
- **Field strategist**: uses the fastest refresh cadence for evolving gap maps,
  tiling trees, feasibility hypotheses, and adoption-quorum work, with the same
  incoming-submission confidential safeguards.

Confidential screening is split into two layers so researchers never hit false
positives on their own grants while funders and strategists stay protected:

- **Global secrecy rules (all roles):** Unambiguous legal and deal-room markers
  always route to **Confidential**, including headers (`CONFIDENTIAL &
  PROPRIETARY`, `PROPRIETARY AND CONFIDENTIAL`, `DO NOT DISTRIBUTE`, `NOT FOR
  DISTRIBUTION`, `PRIVATE AND CONFIDENTIAL`, `CONFIDENTIAL MEMORANDUM`, NDA /
  peer-review / attorney-client headers) and folders (`data-room/`,
  `due-diligence/`, `deal-flow/`, `term-sheets/`, `cap-table/`, `pitch-decks/`,
  `rfp-responses/`, `fellows-applications/`, `grantee-reports/`, `nominees/`).
- **Role-scoped incoming-submission rules (`Program director` & `Field strategist`):**
  Evaluated *after* folder role presets so explicit **Your work** folder
  overrides still apply. Automatically routes incoming folders (`applications/`,
  `applicants/`, `submissions/`, `diligence/`, `letters-of-intent/`,
  `progress-reports/`, `board-decks/`) and incoming headers (`GRANT
  APPLICATION`, `LETTER OF INQUIRY`, `PITCH DECK`, or `APPLICANT:` /
  `SUBMITTED BY:` / `PRINCIPAL INVESTIGATOR:` / `SUBMITTED TO:`) to
  **Confidential** unless the author/applicant matches your own name (failing
  closed to **Confidential** when another person is named or your owner name is
  not configured).

Switching roles mirrors the selection into `IndexStore` immediately so Library
bucket counts, local search, Ask, and MCP assistant access re-classify already
indexed files with zero re-extraction. See
[Adaptive local indexing lenses](matching.md#adaptive-local-indexing-lenses)
for the per-role decay and slot settings.

---

## Run the background helper

The helper indexes your sources when the UI is closed. It watches your
folders, checks all sources every 15 minutes, and does a full check each night.

```sh
uv run anagram indexer            # runs until you press Ctrl+C
uv run anagram indexer --once     # one check and all work, then stop
uv run anagram indexer --no-embed # no local embedding model
```

- Join a community first (`anagram ui`). Until then, the helper waits.
- The log is `<home>/logs/indexer.log`. The UI shows progress and any files
  the helper could not read in **Sources**.
- The first run with embeddings downloads a small public model (about
  70 MB) into `<home>/models/`. No user data leaves your computer. Use
  `--no-embed` to skip this.
- Only one helper runs for each data directory.

To start the app and its background index helper automatically at login (via
`AppRuntime`), install the login service:

```sh
uv run anagram app install     # registers launchd (macOS), systemd/XDG (Linux), or Task Scheduler (Windows)
uv run anagram app status      # check running state and login service
uv run anagram app uninstall   # remove the login service and stop the app
```

---

## Optional local OCR with Datalab Indra (PDFs, images, and `.pptx` slides)

By default, Anagram converts PDFs and Office files with `markitdown` and its
built-in standard-library extractors (`basic`). Scanned PDFs, images with text,
and PowerPoint slide decks with figures or diagrams need optical character
recognition (OCR).

You can enable 100% local CPU and Apple Silicon OCR by installing **Datalab
Indra** (`indra-ocr`), a lightweight (~76 MB) ONNX Runtime pipeline that runs
without PyTorch or a GPU:

```sh
uv pip install indra-ocr
```

- **Local only:** `IndraConverter` (`name = "indra"`, `external = False`) decodes
  images in memory via Pillow and renders PDF pages in memory via `pypdfium2` —
  no plaintext files are written to `/tmp`, and no user document bytes leave
  your computer.
- **PowerPoint (`.pptx`) slide decks:** `IndraConverter` also reads `.pptx`
  archives directly in memory (with bounded ZIP decompression limits and `.rels`
  path-traversal protection), preserves slide order and `slide` spans,
  deduplicates repeated slide logos/icons, and lazily runs local ONNX OCR over
  embedded slide images so text inside figures and screenshots is indexed too.
- **Automatic routing and fallback:** Once `indra-ocr` is installed, the
  converter router tries `indra` ahead of `markitdown` and `basic` for PDFs,
  `.pptx` slide decks, and images (`PNG`, `JPEG`, `WebP`, `TIFF`), recording
  page/slide and bounding-box spans. If `indra-ocr` is not installed, fails on
  a file, or runs with `HF_HUB_OFFLINE=1` before its weights are cached locally,
  the router falls back automatically to `markitdown` and `basic`. You can
  override per-source order with
  `index.set_source_prefs(source_id, prefer=["markitdown"])`.
- **Weights and licence note:** The first online run downloads Indra's ~76 MB
  ONNX weights from Hugging Face (`datalab-to/indra-ocr`). Indra's code is
  Apache 2.0, while its model weights use a modified OpenRAIL-M licence — that
  is why `indra-ocr` is an optional user-installed package rather than a core
  dependency of Anagram.

> **Power-user note (Datalab Chandra VLM):** For heavily handwritten lab
> notebooks, dense multi-column scans, or complex scientific charts that benefit
> from a vision-language model, you can run **Datalab Chandra** behind a local
> vLLM or OpenAI-compatible server and connect it as a custom
> `anagram.converters` plug-in (see below).

---

## Native `.ipynb`, `.tex`, and research-format indexing

Anagram's built-in extractors handle common research formats out of the box
using only the Python standard library:

- **Jupyter notebooks (`.ipynb`):** Markdown cells are kept as Markdown headings
  and prose, code cells become language-tagged fenced code blocks, and concise
  plain-text cell outputs (`stream`, `text/plain`) are indexed while binary
  images (`image/png`) and large HTML/base64 payloads are skipped.
- **LaTeX manuscripts (`.tex`):** Extracts `\title`, `\author`, and the
  `abstract` environment, drops preambles before `\begin{document}` and unescaped
  `%` comments (preserving `\%`), converts `\section` through `\paragraph` into
  Markdown headings, unwraps inline formatting macros, and keeps compact math
  expressions readable.
- **Quarto (`.qmd`), R Markdown (`.rmd`), Stata (`.do`), and slide decks
  (`.pptx`):** Recognized as research prose/drafts rather than skipped as
  generic code, so the understanding pass extracts claims, methods, negative
  results, and titles from them.

---

## Versioned upgrades and re-indexing

Anagram tracks the app version (`app_version`) and three independent stage
epochs inside `index.sqlite`:

- `convert_epoch` — bumped when file converters improve (for example, new slide
  OCR or format extractors).
- `enrich_epoch` — bumped when deterministic rules or keyword enrichers change.
- `understand_epoch` — bumped when local understanding prompts or taxonomies
  change.

When you open Anagram after an update, it checks those epochs atomically:

- **Targeted background refresh:** If an epoch increased, Anagram queues
  background jobs only for the affected stage (and only the affected media types
  when targeted) and shows live progress in the **Library** banner. Brand-new
  empty indexes stamp the current epochs immediately with zero queued jobs.
- **Proofs and overrides stay untouched:** Automatic or manual re-indexing
  refreshes only derived text, chunks, facts, and embeddings. It **never**
  alters your evidence hashes, priority salts, stream checkpoints, findings, or
  sticky bucket/kind overrides.
- **Manual rebuild:** You can trigger a refresh anytime from **Sources → Refresh
  index**, or from the command line:

```sh
uv run python -m anagram.shell.cli.index rebuild --stage all --run
uv run python -m anagram.shell.cli.index rebuild --stage convert --source <source_id> --run
```

Valid `--stage` values are `all`, `convert`, `enrich`, and `understand`.

---

## Write a plug-in (Python SDK)

A plug-in is a Python package with an entry point. There are three groups:

| Group | Base class | You write |
| --- | --- | --- |
| `anagram.sources` | `anagram.local.sources.Connector` | `kind`, `from_config`, `config`, `scan`, `describe`, and optional `discover` |
| `anagram.converters` | `anagram.local.index.convert.Converter` | `name`, `version`, `accepts`, `cost`, `convert(blob) -> Document` |
| `anagram.enrichers` | `anagram.local.index.enrich.Enricher` | `name`, `version`, `enrich(doc, ctx) -> list[Fact]` |

Example: a converter for LaTeX files.

```python
# my_plugin/latex.py
from anagram.local.index.convert import Blob, ConversionError, Converter, Document, blocks_from_markdown


class LatexConverter(Converter):
    name = "latex"
    version = "1"
    cost = "cheap"
    accepts = frozenset({"text/x-tex"})

    def convert(self, blob: Blob) -> Document:
        try:
            text = blob.data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ConversionError("not UTF-8") from exc
        md = text.replace("\\section{", "# ").replace("}", "")
        return Document(markdown=md, blocks=blocks_from_markdown(md))
```

```toml
# pyproject.toml of your package
[project.entry-points."anagram.converters"]
latex = "my_plugin.latex:LatexConverter"
```

Rules:

- Do not change the evidence. A converter reads bytes and returns a document.
- Raise `ConversionError` when the bytes do not read. Then the next converter
  tries, or the file goes into the skipped list with the reason.
- Put third-party text (for example quoted email) in `Document.quoted`, not in
  `markdown`.
- If your plug-in sends data off the computer, set `external = True`, set
  `recipient` to the name of the party that reads the data, and set `paid`.
  The index then uses it only for the sources where the user turns it on, and
  never runs it on `confidential` items. See
  [the disclosure recipient pattern](design/disclosure-recipient.md).
- A built-in name always wins. Use a new name.
- Plug-ins come after the built-ins. If a built-in reads the same type (here
  `basic` reads `text/x-tex`), the user can put your converter first for a
  source: `index.set_source_prefs(source_id, prefer=["latex"])`.
- Tests use no network. Give your plug-in a local fake for tests.
