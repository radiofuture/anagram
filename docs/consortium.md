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
