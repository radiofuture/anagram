<p>
  <a href="https://radiofuture.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://radiofuture.com/assets/radiofuture/radiofuture-primary-white.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://radiofuture.com/assets/radiofuture/common-form/assets/wordmark.svg">
      <img alt="Radiofuture" src="https://radiofuture.com/assets/radiofuture/common-form/assets/wordmark.svg" height="22">
    </picture>
  </a>
</p>

# Anagram

[![Discord](https://img.shields.io/badge/Discord-Join%20the%20community-5865F2?logo=discord&logoColor=white)](https://discord.gg/P4rza8v9rn)
[![Radiofuture](https://img.shields.io/badge/Radiofuture-radiofuture.com-DEF34C?labelColor=26312E)](https://radiofuture.com/transmissions/undertone/02-anagram/)

**Find the few researchers, program directors, and field strategists whose work fits with your own—without exposing unpublished plans.**

Built by [Radiofuture](https://radiofuture.com), a coordination systems lab. Free, open source, and vendor-neutral.

> **Hardware-attested matching is live on GCP Confidential Space (`gcp-cs`).**
> Production matching runs inside Intel TDX confidential VMs with hardware
> attestation verified to Google's pinned Confidential Space Root CA—see
> [docs/network-operator-gcp.md](docs/network-operator-gcp.md) and
> [docs/consortium.md](docs/consortium.md). The 2-minute local demo below uses
> the `simulated` test profile (no hardware privacy). See
> [Privacy and security model](#privacy-and-security-model).

## Table of Contents

- [What is Anagram?](#what-is-anagram)
- [Who is it for?](#who-is-it-for)
- [Try the 2-minute demo](#try-the-2-minute-demo)
- [How to set it up](#how-to-set-it-up)
  - [Researchers](#researchers)
  - [Teams & labs](#teams--labs)
  - [Consortia networks](#consortia-networks)
  - [Developers](#developers)
- [How it works](#how-it-works)
- [Privacy and security model](#privacy-and-security-model)
- [Documentation](#documentation)
- [Community, Contributing, Security and License](#community-contributing-security-and-license)

## What is Anagram?

Researchers routinely sit on unfinished work—methods they are debugging,
datasets they need, instruments with spare capacity, or early hypotheses—that
they cannot broadcast publicly yet. Because nobody broadcasts works-in-progress,
potential collaborators working on complementary pieces rarely find each other
until after publication.

Anagram is an open-source system that makes private collaborator discovery
possible while work is still unfinished:

- **Local-first indexing:** An app on your own computer reads your folders,
  repos, notes, and papers locally and drafts short summaries of what you need
  and can offer. Raw files never leave your machine.
- **Blind community nodes:** Teams, labs, departments, or organizers host invite-only
  servers (*nodes*) that store only encrypted backups and relay sealed messages
  they cannot read.
- **Hardware-attested matching:** Approved summaries are encrypted to a
  confidential matching enclave (Intel TDX on GCP Confidential Space) that
  compares needs and offers across communities. Neither side learns a name
  unless both people say yes.
- **Priority proofs:** Sign and timestamp cryptographic proofs that you had a
  result or file by a given date, revealing only what you choose later.

Nothing in Anagram is tied to Radiofuture—you control where your files,
community node, and matching network live.

## Who is it for?

| Audience | What Anagram gives you |
| --- | --- |
| **Researchers, program directors & field strategists** | Discover collaborators who have the method, dataset, reagent, or instrument you need—or need what you offer—without broadcasting unpublished plans or uploading raw files. |
| **Teams & labs** | Run an invite-only community node for your team, lab, department, or institute in one small Docker container, and connect your members to a matching network. |
| **Consortia networks** | Operate a completely independent matching network for a university alliance, research institute, or funding initiative—with your own transparency log, partner-hosted witnesses, roster, and Intel TDX enclave. |
| **Developers** | Extend local source connectors, improve indexing and matching, audit the confidential-computing protocol, or build and package the desktop app. |

## Try the 2-minute demo

Requires [uv](https://docs.astral.sh/uv/) (0.7.20+; installs Python 3.13
automatically). No account, AI model, or Docker needed:

```sh
git clone https://github.com/radiofuture/anagram
cd anagram
uv sync
uv run anagram demo up --dir /tmp/anagram-demo --ready --day-seconds 60
```

Open Mei-Lin Chen's printed link, join, save the recovery kit, open **Network
matching**, and click **Approve and start matching**. A proposal arrives in 60
seconds, and the introduction follows after you say yes. Stop anytime with:

```sh
uv run anagram demo down --dir /tmp/anagram-demo
```

For the full multi-researcher, multi-node walkthrough, see
[docs/demo.md](docs/demo.md).

## How to set it up

### Researchers

Join an invite-only community node run by your team, lab, consortium, or Radiofuture:

1. **Install and start the local app.** Use `Anagram.dmg` from your organizer
   (macOS) or run directly from source with [uv](https://docs.astral.sh/uv/):

   ```sh
   git clone https://github.com/radiofuture/anagram
   cd anagram
   uv sync
   uv run anagram
   ```

2. **Join your community.** Open the invite link from your organizer (or paste
   it into Anagram) and save your **recovery kit** somewhere off your computer.
3. **Connect your work locally.** Add folders, Git repos, Obsidian vaults,
   Zotero libraries, Google Drive, Gmail, or Notion. Anagram auto-detects local
   models on your computer ([Ollama](https://ollama.com), LM Studio, or
   `llama-server`, plus any local OpenAI-compatible server or optional API key
   behind a spend cap)—and works out of the box in zero-setup basic mode if no
   model is installed—sorting files into **Your work**, **Reading**,
   **Confidential**, and **Clutter**.
4. **Approve summaries and match.** Review and edit the short need/offer
   summaries drafted from **Your work**, verify your matching network's
   fingerprint in **Network matching**, and turn matching on.

Want **priority proofs** from the command line without joining a node?

```sh
uv run anagram init && uv run anagram commit data.csv --claim "X binds Y"
```

- Guides: [Install and setup](docs/install.md) · [Indexing and buckets](docs/indexing.md) · [Matching rules](docs/matching.md) · [Google Drive and Gmail](docs/google-client.md) · [CLI priority proofs](docs/priority-proofs.md)

### Teams & labs

A team, lab, department, or research organizer can host an invite-only community node
on one small Linux server with Docker and a domain name (~30 minutes):

1. **Configure the node:**

   ```sh
   git clone https://github.com/radiofuture/anagram
   cd anagram/deploy
   cp anagram.env.example anagram.env
   chmod 600 anagram.env
   ```

   Set `ANAGRAM_DOMAIN` and `ANAGRAM_COMMUNITY` (plus your target matching
   network's `pins.json` and public log URL).
2. **Start the node:** Run one Docker Compose stack (`anagram node start` behind
   Caddy with automatic Let's Encrypt TLS and SQLite—no external database).
3. **Connect and invite members:** Request admission to an existing matching
   network (Radiofuture's or your consortium's) and generate invite links for
   your researchers.

- Guides: [Run a community node](docs/deploy.md) · [Local Docker test](docs/local-test.md) · [System architecture](docs/architecture.md)

### Consortia networks

A university alliance, institute, or funding program can operate a completely
independent matching network so member nodes match strictly within that
consortium—with no dependency on Radiofuture:

1. **Initialize the network:** Generate the network manifest, `pins.json`, and
   signing keys for your consortium (`anagram enclave network init`), defaulting
   to the real Intel TDX `gcp-cs` profile.
2. **Deploy the control plane and matching enclave:** Follow the two-part GCP
   Confidential Space playbook—**Part A** stands up the transparency log,
   roster, and node admission lifecycle; **Part B** builds and launches the
   Intel TDX Confidential Space matching enclave with encrypted GCS snapshots
   and zero-state-loss rolling upgrades. Starts cheap on CPU-only Intel TDX
   (measured **~14 s/pair** on `c3-standard-4` with `CPU_SIMD=avx512`, plus
   daytime background pre-judging—see
   [measured benchmarks & scale buckets](docs/consortium.md#living-performance-buckets-cpu-first-daily-2300-utc-sweep))
   and flips to Confidential H100 GPU when needed.
3. **Add independent witnesses and rebuilders:** Have partner institutions run
   standalone witnesses (`deploy/compose.witness.yaml`) and independently
   reproduce and sign enclave image releases so no single operator can rewrite
   history or swap the enclave.
4. **Onboard member teams & labs:** Share your `pins.json` and 128-bit network
   fingerprint with member node organizers so their researchers can discover and
   verify the consortium automatically.

- Guides: [Run a consortium network](docs/consortium.md) · [GCP Confidential Space operator guide](docs/network-operator-gcp.md) · [Local enclave guide](docs/enclave.md)

### Developers

Requires [uv](https://docs.astral.sh/uv/) (0.7.20+; installs Python 3.13
automatically):

```sh
git clone https://github.com/radiofuture/anagram
cd anagram
uv sync --all-extras
uv run pre-commit install
uv run anagram
```

Run the same checks CI runs before opening a pull request:

```sh
uv run ruff check src tests && uv run ruff format --check src tests
uv run mypy
HF_HUB_OFFLINE=1 uv run pytest -q -p no:randomly
biome ci .
```

Browser end-to-end tests also use Chromium (`uv run playwright install chromium`).

- Guides: [Contributing and codebase layout](CONTRIBUTING.md) · [System architecture](docs/architecture.md) · [Design notes](docs/design/README.md) · [Protocol specs](spec/README.md)

## How it works

1. **Your app reads and sorts your work locally.** Connect folders, Git repos,
   Obsidian vaults, Zotero libraries, Google Drive, Gmail, or Notion. Anagram
   indexes them locally into four buckets (**Your work**, **Reading**,
   **Confidential**, and **Clutter**)—keeping confidential items off external
   models, proofs, and matching—and drafts short summaries of what you need and
   offer from your own work. You review, edit, and approve them and pick match
   types (such as method help, data sharing, or instrument access). See
   [docs/indexing.md](docs/indexing.md).
2. **You join an invite-only community.** A lab, university, or organizer runs a
   small server (a *node*) that stores only encrypted backups and relays sealed
   messages it cannot read.
3. **A private matching service proposes pairs.** Your approved summaries are
   sealed to the matching service (an *enclave*), which compares people across
   communities and sends proposals showing only the match type and your own
   summaries.
4. **Mutual consent only.** Answer yes, not now, or no. Only when both people
   say yes do you see each other's name, affiliation, and contact details;
   otherwise neither side learns anything. See
   [docs/matching.md](docs/matching.md) for default matching rules.

## Privacy and security model

Verified today on GCP Confidential Space (`gcp-cs`):

- **Files stay local.** Only summaries you approve leave your computer, and the
  app lists every outbound flow.
- **Community servers stay blind.** Nodes store encrypted backups and relay
  fixed-size sealed messages.
- **Hardware-attested matching.** Approved summaries are HPKE-sealed to an Intel
  TDX Confidential Space VM whose Google-signed PKI attestation (image digest,
  launch policy, TDX TCB, and GCP project/zone) is verified by clients and nodes
  before uploading. Snapshots and archive blobs in GCS are AEAD-sealed inside
  the enclave.
- **Auditable, mutual-only reveals.** The enclave logs every state change to a
  witness-cosigned transparency log, and names reveal on both sides or neither.

Current caveats to know:

- **Local demo is `simulated`.** `anagram demo up` runs in the `simulated` test
  profile with dev keys and deterministic demo matchers (no hardware privacy).
  Never use a `simulated` network for unpublished research plans.
- **Witness independence is an operator choice.** If a single operator hosts all
  three witnesses on one VM, hardware encryption still hides packs and matches
  in RAM, but you trust that operator not to rewrite log history. For full
  multi-party auditability, have partner institutions run independent witnesses.
- **Cloud hardware trust base.** On `gcp-cs`, Google's Confidential Space
  firmware, launcher, and Intel TDX hardware are in the trusted base.

Details: [docs/network-operator-gcp.md](docs/network-operator-gcp.md),
[docs/consortium.md](docs/consortium.md), [docs/enclave.md](docs/enclave.md),
and [SECURITY.md](SECURITY.md).

## Documentation

| Audience | Guides |
| --- | --- |
| **Researchers** | [Install and setup](docs/install.md) · [Demo guide](docs/demo.md) · [Indexing and buckets](docs/indexing.md) · [Matching rules](docs/matching.md) · [CLI priority proofs](docs/priority-proofs.md) · [Google Drive and Gmail](docs/google-client.md) |
| **Teams, labs & network operators** | [System architecture](docs/architecture.md) · [Run a community node](docs/deploy.md) · [Run a consortium network](docs/consortium.md) · [GCP Confidential Space operator guide](docs/network-operator-gcp.md) · [Local enclave guide](docs/enclave.md) · [Local Docker test](docs/local-test.md) |
| **Developers** | [Contributing and layout](CONTRIBUTING.md) · [Indexer and plug-ins](docs/indexing.md) · [Design notes](docs/design/README.md) · [Protocol specs](spec/README.md) |

## Community, Contributing, Security and License

- **Radiofuture:** Learn more at [radiofuture.com](https://radiofuture.com) and
  read the [Anagram overview](https://radiofuture.com/transmissions/undertone/02-anagram/).
- **Community:** Join the conversation on
  [Discord](https://discord.gg/P4rza8v9rn).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md),
  [Code of Conduct](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities privately via GitHub's **Security** tab
  (3-working-day reply); see [SECURITY.md](SECURITY.md). Simulated-enclave
  visibility is a known limit, not a vulnerability.
- **License:** Code under MIT ([LICENSE](LICENSE), [NOTICE](NOTICE));
  specifications in `spec/` under [CC BY 4.0](spec/LICENSE.md).
