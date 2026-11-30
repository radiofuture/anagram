# Operating a Multi-Institution Consortium Network

Any research consortium, university alliance, or institute can run its own
completely independent Anagram matching network—with zero dependency on
Radiofuture or any external service. Member institutions run their own
community nodes, match strictly within the consortium, and split witness trust
across independent organizations.

This guide explains the consortium architecture, how partner institutions host
independent witnesses with true local key custody, how to publish your
trust-root fingerprint, and how researchers join in one click.

For the hands-on GCP deployment commands, see
[network-operator-gcp.md](network-operator-gcp.md). For running a single
community node, see [deploy.md](deploy.md).

---

## 1. Who runs what

A consortium network splits responsibilities cleanly across three roles:

| Role | Who runs it | What it holds & sees |
| --- | --- | --- |
| **Network control plane & matching enclave** | Lead institution / consortium IT | Transparency log (`log`), roster (`roster`), Witness 1, Intel TDX Confidential Space enclaves (writer + standby), and GCS ciphertext bucket. Sees **no** plaintext research packs or proposals—only sealed fixed-size ciphertext and signed log entries. |
| **Independent Witnesses 2 and 3** | Two separate partner institutions (e.g., University B and University C) | One lightweight container each ([deploy/compose.witness.yaml](../deploy/compose.witness.yaml)), holding **only** that partner's witness key (`key.json`), public `pins.json`, and its own `witness.sqlite`. Prevents the lead operator from rewriting log history or silently authorising a rogue enclave line. |
| **Member community nodes** | Each participating university, department, or lab | Standard Anagram community node ([deploy.md](deploy.md)) admitted to the consortium roster. Stores encrypted member backups, relays sealed matching messages, and advertises `pins.json` + the public HTTPS log URL to authenticated members. |

---

## 2. True partner-local witness key custody

The transparency log requires a quorum of witnesses to cosign checkpoints, and
every enclave line authorisation or failover requires cosignatures from **both**
independent witnesses (Witness 2 and Witness 3).

If the lead institution holds all three witness keys on one VM, Intel TDX
hardware encryption still hides research packs and matches in RAM, but partners
must trust the lead operator not to rewrite log history or approve an
unreviewed enclave release.

To eliminate that trust assumption, **Witness 2 and Witness 3 run on servers
controlled by two separate partner institutions**, with private key custody
that never leaves each partner's host:

### Step 1: Private overlay transport (WireGuard, Tailscale, or mTLS)

Never expose a witness HTTP port (`8781`) to `0.0.0.0` on the public Internet.
Connect the consortium's transparency log VM and the two partner witness hosts
over a private authenticated tunnel:

- **WireGuard or Tailscale** (recommended): assign each partner witness a
  private overlay IP (for example `100.64.0.2` for Partner B, `100.64.0.3` for
  Partner C) and allow TCP `8781` only from the log VM's overlay IP and the
  designated operator tunnel.
- **mTLS reverse proxy**: keep the witness container bound to `127.0.0.1:8781`
  behind Caddy/nginx requiring a client certificate pinned to the log service
  and operator.

### Step 2: Key handoff or partner-generated key ceremony

During network initialization ([network-operator-gcp.md](network-operator-gcp.md#a4-network-key-ceremony)):

- Each partner receives **only** its own `key.json` (or generates its Ed25519
  cosign + entry keys locally in the `anagram.enclave.network-keys.v1` JSON
  format with keys `"witness-N-cosign"` and `"witness-N-entry"` and contributes
  its public `cosign` vkey and `entry_key` hex under a witness name starting
  with `witness-N.` in `pins.json`) plus the public `pins.json`.
- If the lead operator initialized the bundle, securely deliver
  `keys/witness-2/key.json` to Partner B and `keys/witness-3/key.json` to
  Partner C, then permanently delete those two key files from the lead
  operator's machines.

### Step 3: Start the partner witness container

On Partner B's server (Witness 2) and Partner C's server (Witness 3), place
only `pins.json`, `key.json`, `witness.env`, and
[deploy/compose.witness.yaml](../deploy/compose.witness.yaml) in a directory:

```sh
sudo chown 10001:10001 ./key.json
chmod 600 ./key.json
```

Create `witness.env`:

```dotenv
ANAGRAM_NODE_IMAGE=us-docker.pkg.dev/anagram-prod-example/anagram/node:v1
WITNESS_NUMBER=2
ANAGRAM_LOG_URL=https://log.consortium.org
WITNESS_BIND_IP=100.64.0.2
```

Start the witness:

```sh
docker compose -f compose.witness.yaml --env-file witness.env up -d
```

Then configure the consortium's `log` service (`deploy/compose.gcp-infra.yaml`)
to pass the partner witness URLs in order (`--witness http://witness-1:8781
--witness http://100.64.0.2:8781 --witness http://100.64.0.3:8781`), and remove
the local `witness-2` and `witness-3` containers from the lead VM.

### Critical rule: never wipe `witness.sqlite`

Each witness stores its last cosigned checkpoint size and tree head in
`witness.sqlite` inside the persistent `witness-data` Docker volume. **Never
delete, reset, or `docker compose down -v` the `witness-data` volume.** If a
witness forgets its previous tree head, a compromised log could present a
forked history and obtain a conflicting cosignature. Back up `witness.sqlite`
using SQLite's online backup API and preserve it across container upgrades.

---

## 3. Publishing the consortium's 128-bit trust-root fingerprint

A member's community server is **not** trusted to choose the matching network
silently—a compromised community node could otherwise try to point researchers
at a fake network or a `simulated` test server.

Instead, every `pins.json` has a deterministic, domain-separated **128-bit
trust-root fingerprint** printed by `anagram enclave network init` (and
recomputable anytime):

```sh
uv run python -c "from anagram.network.matching.trust.pins import Pins; \
  print(Pins.read('network/pins.json').short_fingerprint())"
```

Example output:

```text
4F9A-1B2C-8D3E-7A01-C5E2-9104-B7D8-3A6F
```

Publish this fingerprint in at least two out-of-band places that researchers
already trust:

- The consortium's official HTTPS webpage (for example
  `https://consortium.org/anagram`).
- The member onboarding email or lab handbook sent alongside community node
  invites.

---

## 4. Connecting member universities' community nodes

Each participating lab or university deploys a standard community node
([deploy.md](deploy.md)) and adds the consortium's enclave settings to its
environment (or runs `anagram node enclave setup`):

```dotenv
ANAGRAM_ENCLAVE_URLS=https://enclave-a.consortium.org,https://enclave-b.consortium.org
ANAGRAM_ENCLAVE_LOG_URL=https://log.consortium.org
ANAGRAM_ENCLAVE_PUBLIC_LOG_URL=https://log.consortium.org
ANAGRAM_ENCLAVE_PINS=/network/pins.json
ANAGRAM_ENCLAVE_AFFILIATION=University B Biochemistry
ANAGRAM_ENCLAVE_ADMIN=it-admin@univ-b.edu
```

1. Mount the consortium's public `pins.json` read-only at `/network/pins.json`.
2. Restart the community node and export its node record:

   ```sh
   docker compose exec -T node anagram node enclave record > univ-b-record.json
   ```

3. Send `univ-b-record.json` to the consortium roster operator, who verifies
   the institution's domain and admits it with `anagram roster admit`
   ([network-operator-gcp.md](network-operator-gcp.md#a6-admitting-and-removing-community-nodes)).
4. Confirm live attestation from the member node:

   ```sh
   docker compose exec -T node anagram node enclave status
   # expects: log: ok, enclave: attested
   ```

---

## 5. One-click researcher onboarding (with fingerprint verification)

Once a community node is configured with `ANAGRAM_ENCLAVE_PUBLIC_LOG_URL` (or a
public `https://` `ANAGRAM_ENCLAVE_LOG_URL` whose host matches `pins.origin`),
researchers never need to copy and paste JSON files:

1. The researcher joins their university's community node with an invite link
   in the local Anagram desktop app.
2. When they open **Network matching**, the app fetches `GET /enclave/network`
   from their community node (strictly bounded, non-redirecting, and validated
   against every schema, URL, and origin-host invariant).
3. The app computes the **128-bit trust-root fingerprint locally** from the
   received pins and displays a confirmation panel showing:
   - the network ID (`net.consortium.org`),
   - the hardware protection level (`Hardware enclave (Intel TDX)`),
   - the matching log URL (`https://log.consortium.org`),
   - the witness count (`3 total (2 independent)`), and
   - the locally computed trust-root fingerprint (`XXXX-XXXX-...`).
4. The researcher compares the displayed fingerprint with the consortium's
   published fingerprint and clicks **Connect to this network**.
5. The app pins those roots permanently (refusing silent overwrites once
   enrolled) and verifies every future enclave attestation bundle and
   transparency-log checkpoint directly against them.

Manual entry of the log URL and `pins.json` always remains available under
**Enter network details manually** for air-gapped or custom setups.

---

## 6. Customizing models, hardware & expected performance by scale

A consortium is **not** locked into Radiofuture's default models, matching
thresholds, or VM size. You can size your network for a 30-person pilot on
CPU-only Intel TDX VMs or scale up to larger models and hardware as your
consortium grows—while every member client and witness automatically verifies
the exact code, settings, and model weights running inside the enclave.

### Configurable build-time knobs (baked into the measured image)

Under [spec/enclave-trust.md](../spec/enclave-trust.md) **Rule 1** (full image,
command, and environment measurement) and **Rule 3**
(`tee.launch_policy.allow_cmd_override="false"`,
`tee.launch_policy.allow_env_override=""`), matching parameters are **Docker
`--build-arg` values baked read-only into the measured enclave image's `ENV`**—never
runtime `tee-env-*` GCE metadata overrides. That way an operator cannot quietly
swap models or weaken thresholds without publishing a new measured release.

| Build arg | Default | Baked `ENV` / effect |
| --- | --- | --- |
| `EMBED_MODEL` / `EMBED_DIM` | `BAAI/bge-small-en-v1.5` / `384` | `ANAGRAM_ENCLAVE_EMBED_MODEL` / `ANAGRAM_ENCLAVE_EMBED_DIM` (`1..16384`). Any ONNX model supported by `fastembed` (e.g., `BAAI/bge-base-en-v1.5` at `768`-dim or `BAAI/bge-large-en-v1.5` at `1024`-dim). |
| `SCREEN_MODEL` / `SCREEN_TOP_K` | *(disabled)* / `12` | `ANAGRAM_ENCLAVE_SCREEN_MODEL` / `ANAGRAM_ENCLAVE_SCREEN_TOP_K` (`1..200`). Optional Stage-1.5 CPU ONNX cross-encoder reranker (e.g., `Xenova/ms-marco-MiniLM-L-6-v2` with `SCREEN_MODEL_SHA256`) that narrows Stage-1 candidates before the Stage-2 LLM judge; pinned as a `role: "screen"` model descriptor in the release manifest when enabled. |
| `JUDGE_MODEL` / `JUDGE_CTX` | `Qwen2.5-3B-Instruct-Q4_K_M` / `8192` | `ANAGRAM_ENCLAVE_JUDGE_MODEL` / `ANAGRAM_ENCLAVE_JUDGE_CTX` (`512..131072`). Any `llama.cpp`-compatible GGUF judge (`JUDGE_MODEL_URL` + `JUDGE_MODEL_SHA256`), using GBNF-constrained JSON (`coffeehouse.v3`) for zero-malformed-JSON decisions, or a loopback-only local OpenAI-compatible daemon packaged inside the same attested VM (`ANAGRAM_ENCLAVE_JUDGE_URL`; custom entrypoints must themselves load the exact fingerprinted `ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH`). |
| `MIN_SCORE` | `0.30` | `ANAGRAM_ENCLAVE_MIN_SCORE` (`0.0..1.0`). Minimum Stage-1 cosine similarity required before a candidate pair reaches the Stage-2 LLM judge. |
| `STAGE1_MAX_PEERS` | `30` | `ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS` (`1..500`). Maximum Stage-1 candidate peers forwarded per researcher to the Stage-2 judge. |
| `JUDGE_TIMEOUT` | `60.0` | `ANAGRAM_ENCLAVE_JUDGE_TIMEOUT` (`1.0..600.0` seconds). Per-pair Stage-2 judge timeout before failing closed on that pair. |
| `CPU_SIMD` | `avx2` | Compile-time `llama-cpp-python` x86-64 SIMD target (`portable`, `avx2`, or `avx512`). Use `avx512` on Intel TDX C3 (Sapphire Rapids) VMs to enable AVX-512 + AVX-512 VNNI (verified to cross-build cleanly on AVX2 hosts such as `e2-standard-2`); `portable` is the conservative fallback. |
| VM shape / `ACCEL` | `c3-standard-*` / `cpu` | Swap freely between Intel TDX CPU shapes (`c3-standard-4`, `c3-standard-8`, `c3-standard-22`, `c3-standard-44`) using the **same image digest with zero rebuild or release change**. For Confidential GPU, rebuild with `--build-arg ACCEL=cuda` (`ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS=-1`) and launch Intel TDX + Confidential H100 (`cc_mode="ON"`, not L4) with `--gpu`, `--gpu-driver`, and `--gpu-vbios` (`submods.nvidia_gpu` is verified inside the same Google PKI token; unit-tested against Google's token schema, so smoke-test your target GPU zone, driver, and VBIOS before going live). |

- **Rolling upgrades for baked knobs, code, or Confidential GPU (zero state loss):**
  To change any baked `--build-arg` (models, `JUDGE_CTX`, `MIN_SCORE`,
  `STAGE1_MAX_PEERS`, `JUDGE_TIMEOUT`, `CPU_SIMD`, or `ACCEL`) or deploy a new
  enclave build without resetting active proposals, decline history, or Tier-2
  archives:
  1. Log the V2 release with `--successor-of ./network/release.json` (which
     inherits the live `line_id` and defaults to `--max-instances 4` and safe
     production anonymity minimums `--min-people 15 --min-nodes 3`; pass
     `--allow-small-anonymity-set` only for small staging/pilot networks).
  2. Wait out the 14-day `NOTICE` window and collect both independent
     rebuilder records.
  3. Run `anagram enclave upgrade-check --network-dir ./network --log-url ... --release ./network/release-v2.json`
     to verify readiness.
  4. Boot the V2 VM with GCE metadata `anagram-upgrade-from=<V1_WRITER_URL>`
     (or `--upgrade-from` on the CLI). V1 verifies V2's attestation and
     `successor_of`, seals the final `next_writer=V2` state epoch, and retires
     cleanly while V2 takes over as `writer` with zero state loss.
  See the full step-by-step playbook in
  [network-operator-gcp.md](network-operator-gcp.md#b8-rolling-enclave-upgrade-playbook-zero-state-loss).
  Scaling between Intel TDX CPU VM shapes (e.g., `c3-standard-8` →
  `c3-standard-22`) with the same image still requires no new release.
- **Non-GCP confidential hardware:** [spec/enclave-trust.md](../spec/enclave-trust.md)
  and `trust/profiles/` also implement verifiers for cloud VLEK-bound AMD
  SEV-SNP (`raw-snp`, where on-prem VCEK attestation is refused by Rule 9) and
  dev-only Intel TDX (`raw-tdx`, refused in production by Rule 9), but **GCP
  Confidential Space (`gcp-cs`) is the only turnkey deployment path today**.

### Living performance buckets (CPU-first, daily 23:00 UTC sweep)

> **Living benchmark (measured on GCP `c3-standard-4`, 2026-11-30):** Measured
> directly inside the sealed `deploy/Dockerfile.enclave` image (`CPU_SIMD=avx512`,
> `JUDGE_CTX=8192`, `coffeehouse.v3` GBNF JSON) on Intel Xeon Platinum 8481C
> (Sapphire Rapids, 4 vCPU, AVX-512 + VNNI):
> - **ONNX embedder (`BAAI/bge-small-en-v1.5`):** `0.84 s` cold load, **`7.73 ms/card`**
> - **Vectorized NumPy Stage 1 (`100` changed × `5,000` peers, `400 × 20,000 × 384`):** **`59.0 ms`**
> - **Stage-2 LLM judge (`Qwen2.5-3B-Instruct-Q4_K_M`, GBNF):** **`13.91 s/pair`** warm average (`12.65–14.64 s/pair`, 0 JSON/timeout errors; ~`14.5–15 s/pair` including ~5% Intel TDX memory-encryption overhead)
>
> Live Intel TDX verification on `c3-standard-4` also confirmed 42 consecutive
> public HTTPS relay polls across 11 minutes (spanning background pre-judging
> and 10-minute GCS state epochs) with `0` errors (`1.29 s` median, `1.60 s` max).

Most consortia do **not** need a Confidential GPU. Because matching only
re-judges pairs where at least one side's pack changed, **crash-safe background
pre-judging** works through changed pairs across the ~22-hour daytime window
(while still emitting zero proposals until the 23:00 UTC cut), and both sweeps
and pre-judging execute off the HTTP state lock, CPU-only Intel TDX VMs handle
thousands of active researchers comfortably while keeping uploads and slot
fetches responsive throughout.

**Recommended Intel TDX CPU baseline settings** (Docker `--build-arg`s):
`EMBED_MODEL=BAAI/bge-small-en-v1.5`, `EMBED_DIM=384`,
`JUDGE_MODEL=Qwen2.5-3B-Instruct-Q4_K_M`, `JUDGE_CTX=8192`, `MIN_SCORE=0.30`,
`STAGE1_MAX_PEERS=30`, `JUDGE_TIMEOUT=60.0`, `CPU_SIMD=avx512`, `ACCEL=cpu`
*(add `SCREEN_MODEL` + `SCREEN_TOP_K=12` for optional Stage-1.5 cross-encoder
reranking, or upgrade to `Qwen2.5-7B-Instruct-Q4_K_M` on `c3-standard-8` /
`c3-standard-22` for higher nuanced matching recall beyond the fast 3B baseline)*.

| Scale bucket | Active researchers | Recommended hardware (`gcp-cs`) | Effective pair latency / capacity* | Models & tuning | Expected daily sweep & notes |
| --- | --- | --- | --- | --- | --- |
| **Small Pilot** | 20–250 | `c3-standard-4` (4 vCPU / 16 GB) Intel TDX (`CPU_SIMD=avx512`) | **Measured:** `~14–15 s/pair`<br>~180 pairs / 45-min cut, or **~5,000+ pairs/day** with daytime pre-judging | Baseline `bge-small` + `Qwen2.5-3B`, `STAGE1_MAX_PEERS=30` | Steady-state 23:00 UTC cut finishes in **seconds to ~5 min** (most changed pairs pre-judged during the day); Day-1 cold start ~1–2 h on `c3-standard-4`. |
| **Medium Consortium** | 250–1,500 | `c3-standard-8` (8 vCPU / 32 GB) or `c3-standard-22` (22 vCPU / 88 GB) Intel TDX (`CPU_SIMD=avx512`) | `c3-std-8`: ~7–9 s/pair (~8,500–11,000 pairs/day)<br>`c3-std-22`: ~3–4 s/pair (~20,000+ pairs/day) | `Qwen2.5-3B` (or `Qwen2.5-7B-Instruct-Q4_K_M` + optional `SCREEN_MODEL`, `SCREEN_TOP_K=12`) | Steady-state 23:00 UTC cut **~1–15 min**; relay HTTP traffic stays responsive throughout (lock-free sweep & pre-judge). |
| **Large Consortium / Higher-Accuracy Models** | 1,500–5,000+ | `c3-standard-22` / `c3-standard-44` Intel TDX (`CPU_SIMD=avx512`) **or** optional Confidential H100 (`ACCEL=cuda`) | `c3-std-44`: ~2–3 s/pair (~25,000+ pairs/day)<br>H100 seq (`3B`): ~0.64 s/pair (~4,200 pairs / 45 min)<br>H100 seq (`14B`–`32B`): ~1.8–3.6 s/pair (~750–1,500 pairs / 45 min) | CPU: `SCREEN_MODEL` + `SCREEN_TOP_K=12` (or tighter `STAGE1_MAX_PEERS=15–20`); Confidential H100: `Qwen2.5-14B` or `32B` GGUF | Lifted **256 MiB hot-snapshot** and **256 KiB per-member archive** caps plus vectorized NumPy Stage 1 (`59 ms` for 100×5,000) support up to **~5,000–10,000 active researchers** on a single line. |
| **Scale-Out *(upcoming)*** | 10,000+ | Batched GPU inference & multi-shard lines *(planned)* | — | — | Multi-shard lines (`V1_SHARDS > 1`) and batched CUDA inference are planned once consortia outgrow a single 256 MiB hot snapshot. |

*\*45-minute window reflects the comfortable SLA between the 23:00 UTC cut and 00:00 UTC slot delivery; daytime capacity assumes continuous background pre-judging across the ~22-hour non-cut window (GCP PKI token renewal and 10-minute state epochs continue uninterrupted because both sweeps and pre-judging run off the HTTP lock).*

### Why matching runs on a daily cadence (23:00 UTC)

Anagram runs one matching sweep per day at the **23:00 UTC cut**
([spec/matching.md](../spec/matching.md),
[spec/enclave-messages.md](../spec/enclave-messages.md)) rather than hourly or
continuously. That daily rhythm is a core privacy invariant, not an arbitrary
delay:

- **Traffic-analysis cover:** Every active member sends a fixed-size daily
  upload (or indistinguishable cover traffic) and receives a fixed-size daily
  slot (a sealed proposal or indistinguishable cover), so an observer watching
  the network or community node cannot tell who matched, when a match formed, or
  whether a researcher's pack changed.
- **Anti-probing protection:** A single daily cut prevents a malicious account
  from rapidly editing its pack and watching immediate match/non-match feedback
  to probe another researcher's private notes or negative results.

### Scope of v1 matching: 1:1 pairs and lab/group packs

Version 1 evaluates **1:1 pairs** of packs. That works both for individual
researchers and for **lab or group packs** (for example, a core facility or
research group advertising an instrument, dataset, or assay matching with
another researcher or lab). Multi-party 3–4+ person matching is intentionally
deferred from v1.

See [network-operator-gcp.md](network-operator-gcp.md#b7-customizing-matching-models-context-length-and-vm-hardware)
for exact build arguments, validation ranges, and release flags.
