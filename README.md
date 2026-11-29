# Anagram

[![Discord](https://img.shields.io/badge/Discord-Join%20the%20community-5865F2?logo=discord&logoColor=white)](https://discord.gg/P4rza8v9rn)

Anagram helps researchers find the few people whose work fits with their own,
without exposing unpublished plans.

You run a local app on your own files, join an invite-only research community,
and let a private matching service compare what people need and can offer across
communities. Nobody learns a name unless both people say yes. Anagram also
creates **priority proofs**: signed, timestamped proofs that you had a result by
a date, revealing only what you choose.

> **Hardware-attested matching is live on GCP Confidential Space (`gcp-cs`).**
> Real matching runs inside Intel TDX confidential VMs with hardware attestation
> verified to Google's pinned Confidential Space Root CA—see
> [docs/network-operator-gcp.md](docs/network-operator-gcp.md) and
> [docs/consortium.md](docs/consortium.md). The 2-minute local demo below uses
> the `simulated` test profile (no hardware privacy). See
> [Privacy: how it works and current caveats](#privacy-how-it-works-and-current-caveats).

## Try the demo (~2 minutes)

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
seconds, and the introduction follows after you say yes. Stop anytime with
`uv run anagram demo down --dir /tmp/anagram-demo`.

- **Full demo guide** (all 4 researchers, multiple nodes): [docs/demo.md](docs/demo.md)
- **Run your own local app:** `uv run anagram` -> [docs/install.md](docs/install.md)
- **Timestamp a file from the CLI (priority proofs):**
  `uv run anagram init && uv run anagram commit data.csv --claim "X binds Y"`
  -> [docs/priority-proofs.md](docs/priority-proofs.md)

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

Anagram is free and open source, using a local model via
[Ollama](https://ollama.com) by default or your own API key behind a spend cap.

## Three ways to run it (no vendor lock-in)

Nothing in Anagram is tied to Radiofuture—you control where your files, community,
and matching network live:

- **Join as a researcher:** run the local app (`uv run anagram`) and join an
  invite-only community node.
- **Host a community node:** a lab, department, or organizer runs one small
  container ([docs/deploy.md](docs/deploy.md)) and requests admission to an
  existing matching network.
- **Run your own consortium network:** a university alliance, institute, or
  research consortium can operate a completely independent matching network
  (its own transparency log, partner-hosted witnesses, roster, and Intel TDX
  Confidential Space enclave via [docs/consortium.md](docs/consortium.md) and
  [docs/network-operator-gcp.md](docs/network-operator-gcp.md)) so member nodes
  match strictly within that consortium.

## Privacy: how it works and current caveats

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
  multi-party auditability, have two partner institutions run Witnesses 2 and 3.
- **Cloud hardware trust base.** On `gcp-cs`, Google's Confidential Space
  firmware, launcher, and Intel TDX hardware are in the trusted base.

Details: [docs/network-operator-gcp.md](docs/network-operator-gcp.md), [docs/consortium.md](docs/consortium.md), [docs/enclave.md](docs/enclave.md), and [SECURITY.md](SECURITY.md).

## Documentation

| Audience | Guides |
| --- | --- |
| **Researchers** | [Install & setup](docs/install.md) · [Demo guide](docs/demo.md) · [Indexing & buckets](docs/indexing.md) · [Matching rules](docs/matching.md) · [CLI priority proofs](docs/priority-proofs.md) · [Google Drive & Gmail](docs/google-client.md) |
| **Server & network operators** | [System architecture](docs/architecture.md) · [Run a community node](docs/deploy.md) · [Run a consortium network](docs/consortium.md) · [GCP Confidential Space operator guide](docs/network-operator-gcp.md) · [Local enclave guide](docs/enclave.md) · [Local Docker test](docs/local-test.md) |
| **Contributors** | [Contributing & layout](CONTRIBUTING.md) · [Indexer & plug-ins](docs/indexing.md) · [Design notes](docs/design/README.md) · [Protocol specs](spec/README.md) |

## Contributing, Security & License

- **Community:** Join the conversation on [Discord](https://discord.gg/P4rza8v9rn).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md),
  [Code of Conduct](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md).
- **Security:** Report vulnerabilities privately via GitHub's **Security** tab
  (3-working-day reply); see [SECURITY.md](SECURITY.md). Simulated-enclave
  visibility is a known limit, not a vulnerability.
- **License:** Code under MIT ([LICENSE](LICENSE), [NOTICE](NOTICE));
  specifications in `spec/` under [CC BY 4.0](spec/LICENSE.md).
