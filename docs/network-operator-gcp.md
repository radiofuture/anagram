# Network Operator Guide: Google Cloud & Confidential Space (`gcp-cs`)

This guide walks you step by step through operating an independent Anagram
matching network on **Google Cloud** with **Intel TDX Confidential Space**
enclaves (`gcp-cs` profile). For multi-institution governance and partner-run
witnesses, see [consortium.md](consortium.md). For the protocol and trust
model, see [spec/enclave-trust.md](../spec/enclave-trust.md) and
[enclave.md](enclave.md).

The guide is split into two parts:

- **[Part A — Network Control Plane & Node Lifecycle](#part-a--network-control-plane--node-lifecycle):**
  keyless GCP deployer setup, network key ceremony, the single-VM control plane
  (log, roster, witnesses, node, Caddy), admitting/removing community nodes,
  and SQLite backups.
- **[Part B — Matching Enclave on GCP Confidential Space (Intel TDX)](#part-b--matching-enclave-on-gcp-confidential-space-intel-tdx):**
  native x86-64 enclave image build and short-lived OAuth push, local operator
  key commands over SSH tunnel, booting writer + standby Intel TDX VMs against
  GCS, live verification checklist, pausing idle VMs, switching to Confidential
  GPU, customizing models/hardware, and rolling enclave upgrades with zero state
  loss.

## Architecture at a glance

You run four pieces inside one Google Cloud project:

1. **One small control-plane VM** (for example `e2-medium`) running
   [deploy/compose.gcp-infra.yaml](../deploy/compose.gcp-infra.yaml) and
   [deploy/Caddyfile.gcp-infra](../deploy/Caddyfile.gcp-infra): Caddy (HTTPS),
   the community node, the transparency log, the roster, and witnesses 1–3.
   For multi-party auditability, have partner institutions run independent
   witnesses 2 and 3 using
   [deploy/compose.witness.yaml](../deploy/compose.witness.yaml) (see
   [consortium.md](consortium.md)).
2. **One Google Cloud Storage bucket** (`gs://anagram-snapshots-...`) holding
   sealed Tier-1 snapshots and sealed Tier-2 archive blobs. Both the writer and
   standby enclaves share it; all contents are AEAD-sealed inside the enclave so
   GCS sees only padded ciphertext.
3. **Two Intel TDX Confidential Space VMs** (writer + standby, for example
   `c3-standard-8` with `--confidential-compute-type=TDX`), both running the
   exact same container image built from
   [deploy/Dockerfile.enclave](../deploy/Dockerfile.enclave) with **no**
   `tee-cmd` or `tee-env-*` overrides.
4. **Cloudflare DNS-only records** (or equivalent direct A records) pointing
   your public domains to the control-plane VM so Caddy can issue Let's Encrypt
   TLS certificates directly.

> **Why Intel TDX only?** Under [spec/enclave-trust.md](../spec/enclave-trust.md)
> section 4.5, `gcp-cs` requires memory integrity and Intel TDX TCB claims
> (`swversion`, `tcb_evaluation_data_number`, and `tcb_status`). `GCP_AMD_SEV`
> and `GCP_AMD_SEV_ES` omit those claims and are refused at both release
> creation and attestation verification time.

---

## Part A — Network Control Plane & Node Lifecycle

### A.1 Keyless GCP deployer setup

Many university and enterprise GCP organizations enforce the
`iam.disableServiceAccountKeyCreation` org policy, blocking static JSON
service-account keys. Use **short-lived service-account impersonation** instead
of static keys:

```sh
export PROJECT_ID="anagram-prod-example"
export PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
export REGION="us-central1"
export ZONE="us-central1-a"
export BUCKET="anagram-snapshots-${PROJECT_NUMBER}"
export REPO="anagram"
```

Create a deployer service account and allow your human operator identity to
impersonate it (no JSON key files created anywhere):

```sh
export DEPLOYER_SA="anagram-deployer@${PROJECT_ID}.iam.gserviceaccount.com"
export OPERATOR_USER="you@example.org"

gcloud iam service-accounts create anagram-deployer \
  --display-name="Anagram Keyless Deployer" \
  --project="$PROJECT_ID"

gcloud iam service-accounts add-iam-policy-binding "$DEPLOYER_SA" \
  --member="user:${OPERATOR_USER}" \
  --role="roles/iam.serviceAccountTokenCreator" \
  --project="$PROJECT_ID"
```

Pass `--impersonate-service-account="$DEPLOYER_SA"` on `gcloud` commands (or
set `export CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT="$DEPLOYER_SA"` in your
shell session).

### A.2 Enable APIs, Artifact Registry, GCS bucket, enclave SA, and firewall

```sh
gcloud services enable \
  compute.googleapis.com \
  confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com \
  storage.googleapis.com \
  --project "$PROJECT_ID"

gcloud artifacts repositories create "$REPO" \
  --repository-format=docker \
  --location="$REGION" \
  --project="$PROJECT_ID"

gcloud storage buckets create "gs://${BUCKET}" \
  --location="$REGION" \
  --uniform-bucket-level-access \
  --project="$PROJECT_ID"
```

Create a least-privilege service account for the Confidential Space VMs:

```sh
export ENCLAVE_SA="anagram-enclave@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud iam service-accounts create anagram-enclave \
  --display-name="Anagram Confidential Space Enclave" \
  --project="$PROJECT_ID"

gcloud storage buckets add-iam-policy-binding "gs://${BUCKET}" \
  --member="serviceAccount:${ENCLAVE_SA}" \
  --role="roles/storage.objectAdmin"

gcloud artifacts repositories add-iam-policy-binding "$REPO" \
  --location="$REGION" \
  --member="serviceAccount:${ENCLAVE_SA}" \
  --role="roles/artifactregistry.reader" \
  --project="$PROJECT_ID"

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:${ENCLAVE_SA}" \
  --role="roles/confidentialcomputing.workloadUser"
```

Create VPC firewall rules so only the control-plane VM (`anagram-infra`) and
the enclave VMs (`anagram-enclave`) can talk over internal ports:

- Public ports `80` and `443` open to the control-plane VM (`anagram-infra`).
- Internal ports `8780` (log write API) and `8782` (roster API) open **only**
  from `--source-tags=anagram-enclave` to `--target-tags=anagram-infra`.
- Internal port `8790` (enclave HTTP relay, standby & rolling upgrade handoff) open **only**
  from `--source-tags=anagram-infra,anagram-enclave` to
  `--target-tags=anagram-enclave`.

```sh
gcloud compute firewall-rules create anagram-public-https \
  --allow=tcp:80,tcp:443 \
  --target-tags=anagram-infra \
  --project="$PROJECT_ID"

gcloud compute firewall-rules create anagram-enclave-to-infra \
  --allow=tcp:8780,tcp:8782 \
  --source-tags=anagram-enclave \
  --target-tags=anagram-infra \
  --project="$PROJECT_ID"

gcloud compute firewall-rules create anagram-infra-to-enclave \
  --allow=tcp:8790 \
  --source-tags=anagram-infra,anagram-enclave \
  --target-tags=anagram-enclave \
  --project="$PROJECT_ID"
```

### A.3 Configure DNS records

Create three **DNS-only** (grey cloud, **Proxy status: Off**) `A` records
pointing to the external static IP of your control-plane VM:

| Record | Type | Target | Proxy status |
| --- | --- | --- | --- |
| `node.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |
| `log.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |
| `roster.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |

DNS-only mode lets Caddy terminate TLS directly with Let's Encrypt and avoids
buffering or altering signed log responses.

### A.4 Network key ceremony

On your operator workstation (or a dedicated key-ceremony host), generate the
public pins (`pins.json`) and per-service key files. `anagram enclave network init`
defaults to `--profile gcp-cs`:

```sh
uv run anagram enclave network init \
  --dir ./network \
  --keys ./keys \
  --network net.example.org \
  --origin log.example.org/enclave
```

Verify the output:

- `./network/pins.json` has `"schema": "anagram.enclave.network.v1"`,
  `"profile": "gcp-cs"`, and `"dev_root": null`.
- `./keys/enclave/` was **not** created (there is no development root key in
  `gcp-cs`).
- Record the printed 128-bit **Trust-root fingerprint** (`XXXX-XXXX-...`). Publish
  this fingerprint on your consortium's public site so researchers can confirm
  it in their local app before connecting.
- Keep `./keys/operator/key.json` strictly on your operator workstation (and
  backed up offline). Never copy `./keys/operator/` to the control-plane VM or
  the enclave VMs.

### A.5 Start the single-VM control plane

Create the control-plane VM (`anagram-infra` tag) and copy
`deploy/compose.gcp-infra.yaml`, `deploy/Caddyfile.gcp-infra`,
`./network/pins.json`, and only the per-service keys that run on this VM
(`log`, `roster`, `witness-1`, and if single-operator, `witness-2` and
`witness-3`). For a multi-institution consortium where partners host Witnesses 2
and 3, see [consortium.md](consortium.md).

Set ownership and strict permissions on `./keys` so only the unprivileged
container user (UID `10001`) can read each service's mounted key file, and
create the dedicated `./public` directory that Caddy serves read-only:

```sh
sudo chown -R 10001:10001 ./keys
sudo chmod 700 ./keys ./keys/*
sudo chmod 600 ./keys/*/key.json
mkdir -p ./public
```

Create `gcp-infra.env` next to `compose.gcp-infra.yaml`:

```dotenv
INTERNAL_BIND_IP=10.128.0.2
ANAGRAM_NODE_IMAGE=us-docker.pkg.dev/anagram-prod-example/anagram/node:v1
ANAGRAM_DOMAIN=node.example.org
ANAGRAM_LOG_DOMAIN=log.example.org
ANAGRAM_ROSTER_DOMAIN=roster.example.org
ANAGRAM_COMMUNITY=Example Research Network
ANAGRAM_ENCLAVE_URLS=http://10.128.0.10:8790,http://10.128.0.11:8790
ANAGRAM_ENCLAVE_AFFILIATION=Example Institute
ANAGRAM_ENCLAVE_ADMIN=admin@example.org
```

Note that `deploy/compose.gcp-infra.yaml` sets both:

- `ANAGRAM_ENCLAVE_LOG_URL: http://log:8780` (internal Docker URL used by the
  node to write member credentials), and
- `ANAGRAM_ENCLAVE_PUBLIC_LOG_URL: https://${ANAGRAM_LOG_DOMAIN}` (public HTTPS
  URL advertised to authenticated member apps at `GET /enclave/network`).

If you omit `ANAGRAM_ENCLAVE_PUBLIC_LOG_URL` when `ANAGRAM_ENCLAVE_LOG_URL` is
internal (`http://log:8780` or an RFC1918 VPC IP), the node refuses to leak the
internal URL and returns `404` on `/enclave/network`.

Start the stack:

```sh
docker compose -f compose.gcp-infra.yaml --env-file gcp-infra.env up -d
```

### A.6 Admitting and removing community nodes

Every community node (including the one on the control-plane VM and any partner
institution's node) must be admitted to the roster before its members' packs are
accepted by the enclave:

```sh
# 1. On the community node, export its signed node record:
docker compose -f compose.gcp-infra.yaml exec -T node \
  anagram node enclave record > node-record.json

# 2. Verify the node's domain, affiliation, and admin contact out of band, then admit:
docker compose -f compose.gcp-infra.yaml exec -T roster \
  anagram roster admit --network-dir /network --key /key/key.json \
  --state /data/roster --log-url http://log:8780 - < node-record.json
```

To remove a compromised or abusive node (the enclave erases its members' packs
immediately):

```sh
docker compose -f compose.gcp-infra.yaml exec -T roster \
  anagram roster remove --network-dir /network --key /key/key.json \
  --state /data/roster --log-url http://log:8780 NODE_ID --reason abuse
```

### A.7 SQLite backups & witness state safety

Back up the SQLite volumes (`log-data`, `roster-data`, `witness-*-data`,
`node-data`) regularly using SQLite's online backup API (never raw `cp` of live
WAL databases):

```sh
for svc in log roster witness-1 witness-2 witness-3; do
  docker compose -f compose.gcp-infra.yaml exec -T "$svc" \
    python -c "import pathlib, sqlite3; \
      [sqlite3.connect(str(p)).backup(sqlite3.connect(f'/tmp/{p.name}.bak')) \
       for p in pathlib.Path('/data').rglob('*.sqlite')]"
done
```

> **Never wipe `witness.sqlite`:** A witness records the highest checkpoint size
> and root hash it has cosigned. Deleting `witness.sqlite` resets its memory and
> weakens split-view protection against a compromised log operator.

---

## Part B — Matching Enclave on GCP Confidential Space (Intel TDX)

### B.1 Build natively on an x86-64 VM & push with short-lived OAuth

Building `llama-cpp-python` and baking the ONNX/GGUF weights is much faster and
more reliable natively on an x86-64 Linux VM (e.g. `c3-standard-8` or an
ephemeral build VM) than under QEMU emulation on ARM laptops.

1. Pin your GGUF judge weights and target Artifact Registry image:

   ```sh
   export JUDGE_URL="https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf"
   export JUDGE_SHA256="<64-hex-sha256-of-gguf-file>"
   export IMAGE_REF="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave:v1"
   ```

2. Copy `./network/pins.json` (public pins only — never any private keys!) into
   the repo checkout on the build VM and build the reproducible CPU image:

   ```sh
   docker build -f deploy/Dockerfile.enclave \
     --platform linux/amd64 \
     --build-arg ACCEL=cpu \
     --build-arg PINS_FILE=network/pins.json \
     --build-arg EMBED_MODEL_SHA256="${EMBED_MODEL_SHA256:-}" \
     --build-arg JUDGE_MODEL=Qwen2.5-3B-Instruct-Q4_K_M \
     --build-arg JUDGE_MODEL_URL="$JUDGE_URL" \
     --build-arg JUDGE_MODEL_SHA256="$JUDGE_SHA256" \
     -t "$IMAGE_REF" \
     .
   ```

   On a first discovery build, omit `EMBED_MODEL_SHA256` to read the printed
   `embed_digest`, then pass `--build-arg EMBED_MODEL_SHA256=sha256:...` on
   every production rebuild so both models are verified fail-closed.

3. Push using a **short-lived OAuth access token** (zero persistent credentials
   stored on the build VM):

   ```sh
   gcloud auth print-access-token \
     --impersonate-service-account="$DEPLOYER_SA" \
     | docker login -u oauth2accesstoken --password-stdin "https://${REGION}-docker.pkg.dev"

   docker push "$IMAGE_REF"
   docker logout "https://${REGION}-docker.pkg.dev"
   ```

4. Capture the immutable digest, exact OCI image config (`Entrypoint + Cmd` and
   full inherited `Env`), and model weight fingerprints, then copy
   `image-config.json` and `model-digests.json` back to your local operator
   workstation:

   ```sh
   export IMAGE_DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "$IMAGE_REF" | cut -d'@' -f2)"
   docker image inspect "$IMAGE_REF" > image-config.json

   docker run --rm --entrypoint anagram "$IMAGE_REF" \
     enclave fingerprint \
     --embed-path /models/embed \
     --judge-path /models/judge/model.gguf \
     --json > model-digests.json
   ```

### B.2 Log the `gcp-cs` release & authorise the line (local key over SSH tunnel)

> **Important:** Apps verify every release against the 14-day `NOTICE` window in
> `accept_release()`. Never weaken or bypass `NOTICE` in code.

Keep `./keys/operator/key.json` strictly on your local operator workstation and
forward the control plane's internal log port (`INTERNAL_BIND_IP`, e.g.
`10.128.0.2:8780`) and loopback witness ports (`127.0.0.1:8783`, `8784`) over
SSH:

```sh
gcloud compute ssh anagram-infra --zone="$ZONE" --project="$PROJECT_ID" -- \
  -N -L 8780:10.128.0.2:8780 -L 8783:127.0.0.1:8783 -L 8784:127.0.0.1:8784
```

In another local terminal, export the model digests and log the release:

```sh
export EMBED_DIGEST="$(python3 -c 'import json; print(json.load(open("model-digests.json"))["embed"])')"
export JUDGE_DIGEST="$(python3 -c 'import json; print(json.load(open("model-digests.json"))["judge"])')"

uv run anagram enclave release \
  --profile gcp-cs \
  --network-dir ./network \
  --key ./keys/operator/key.json \
  --log-url http://127.0.0.1:8780 \
  --out ./network/release.json \
  --image-digest "$IMAGE_DIGEST" \
  --image-config ./image-config.json \
  --project-number "$PROJECT_NUMBER" \
  --zone "$ZONE" \
  --hwmodel GCP_INTEL_TDX \
  --swversion 251100 \
  --tcb-eval-number 19 \
  --tcb-status UpToDate \
  --tcb-status SWHardeningNeeded \
  --embed-model BAAI/bge-small-en-v1.5 \
  --embed-digest "$EMBED_DIGEST" \
  --judge-model Qwen2.5-3B-Instruct-Q4_K_M \
  --judge-digest "$JUDGE_DIGEST" \
  --commit "$(git rev-parse HEAD)"
```

> **Safe production defaults (`gcp-cs`):** `anagram enclave release --profile gcp-cs`
> defaults to `--min-people 15`, `--min-nodes 3`, and `--max-instances 4` (room
> for V1 writer + V1 standby + V2 writer + V2 standby during a rolling upgrade).
> Passing `--min-people < 15` or `--min-nodes < 3` on `gcp-cs` is refused unless
> you explicitly pass `--allow-small-anonymity-set` (for a small staging or
> pilot network only).
>
> **First bring-up tip:** The verifier automatically excludes the per-VM
> containerd default `HOSTNAME=<submods.gce.instance_name>` so writer and
> standby VMs share one Rule 1 measurement — do **not** add `HOSTNAME` to
> `image-config.json`.

Copy `./network/release.json` into `./public/release.json` on the control-plane
VM (`./public` is mounted read-only into Caddy at `/srv/network`, keeping
`./network` and `./keys` completely outside Caddy's root, and allowing atomic
upgrades via `mv release-v2.json ./public/release.json` without stale bind-mount
inodes). Caddy then serves it at `https://log.example.org/release.json` (the
enclave still cryptographically verifies its signature against the baked
`/app/pins.json` on startup).

After the 14-day notice period passes, authorise the first line (cosigned by
independent witnesses 2 and 3):

```sh
uv run anagram enclave line \
  --network-dir ./network \
  --key ./keys/operator/key.json \
  --log-url http://127.0.0.1:8780 \
  --release ./network/release.json \
  --witness http://127.0.0.1:8783 \
  --witness http://127.0.0.1:8784
```

(In a multi-institution consortium, point `--witness` at each partner's
WireGuard/Tailscale or mTLS witness endpoint instead of localhost.)

#### Staging genesis bootstrap (`-15d`, empty staging log only)

For a brand-new **staging** network with zero users and an empty log, you can
satisfy the real 14-day notice check immediately without touching
`accept_release()` and without ever setting a dev clock on the enclave VM:

1. Write `-1296000` (`-15 days` in seconds) into a temporary file
   `/tmp/staging-clock` and start **only** the staging log + witnesses with
   `ANAGRAM_DEV_CLOCK_FILE=/tmp/staging-clock`.
2. Run `anagram enclave release --profile gcp-cs ...` with
   `ANAGRAM_DEV_CLOCK_FILE=/tmp/staging-clock`.
3. **Stop** the staging log + witnesses, **delete** `/tmp/staging-clock`, and
   restart them at real UTC time (without `ANAGRAM_DEV_CLOCK_FILE`).
4. Run `anagram enclave line ...` at real UTC time.
5. Launch the real `gcp-cs` Confidential Space VMs (`anagram enclave serve
   --profile gcp-cs` always ignores `ANAGRAM_DEV_CLOCK_FILE`).

Never use `-15d` on a network that already has users or existing log entries.

### B.3 Boot Intel TDX writer and standby VMs against GCS

Both VMs run the exact same image digest (`@sha256:...`) and **zero**
`tee-cmd` / `tee-env-*` overrides. Per-VM wiring is passed via non-`tee-*`
custom GCE metadata attributes (`anagram-*`).

Reserve two internal VPC IPs (for example `10.128.0.10` for the writer and
`10.128.0.11` for the standby), then launch the **writer**:

```sh
export PINNED_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave@${IMAGE_DIGEST}"

gcloud compute instances create anagram-enclave-a \
  --project="$PROJECT_ID" \
  --zone="$ZONE" \
  --machine-type=c3-standard-8 \
  --confidential-compute-type=TDX \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot \
  --image-project=confidential-space-images \
  --image-family=confidential-space \
  --service-account="$ENCLAVE_SA" \
  --scopes=cloud-platform \
  --tags=anagram-enclave \
  --private-network-ip=10.128.0.10 \
  --metadata="tee-image-reference=${PINNED_IMAGE},tee-restart-policy=Never,anagram-snapshots=gs://${BUCKET}/line-1,anagram-log-url=http://10.128.0.2:8780,anagram-roster-url=http://10.128.0.2:8782,anagram-release-url=https://log.example.org/release.json,anagram-first-line=true"
```

Wait until the writer's `/healthz` reports `"role": "writer"`, then launch the
**standby** with the identical image and `anagram-standby-of`:

```sh
gcloud compute instances create anagram-enclave-b \
  --project="$PROJECT_ID" \
  --zone="$ZONE" \
  --machine-type=c3-standard-8 \
  --confidential-compute-type=TDX \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot \
  --image-project=confidential-space-images \
  --image-family=confidential-space \
  --service-account="$ENCLAVE_SA" \
  --scopes=cloud-platform \
  --tags=anagram-enclave \
  --private-network-ip=10.128.0.11 \
  --metadata="tee-image-reference=${PINNED_IMAGE},tee-restart-policy=Never,anagram-snapshots=gs://${BUCKET}/line-1,anagram-log-url=http://10.128.0.2:8780,anagram-roster-url=http://10.128.0.2:8782,anagram-release-url=https://log.example.org/release.json,anagram-standby-of=http://10.128.0.10:8790"
```

> **Note:** Use `--image-family=confidential-space` (production `STABLE` image,
> **not** `confidential-space-debug`). Rule 3 rejects debug images with
> `policy_refused` / `image_not_stable`.

### B.4 Live verification checklist

Run these checks after booting the writer and standby:

1. **Enclave health & roles** (from the control-plane VM):

   ```sh
   curl -sf http://10.128.0.10:8790/healthz   # expects "role": "writer"
   curl -sf http://10.128.0.11:8790/healthz   # expects "role": "holder"
   ```

2. **Full hardware attestation check via the community node:**

   ```sh
   docker compose -f compose.gcp-infra.yaml exec -T node \
     anagram node enclave status
   ```

   Expected output:

   ```text
   profile: gcp-cs
   network: net.example.org
   node: node-...
   log: ok
   log_size: ...
   enclave: attested
   instance_id: ...
   ```

   `enclave: attested` confirms that the live Confidential Space PKI JWT chains
   to Google's pinned Confidential Space Root CA and satisfies Rules 1–9 (Intel
   TDX TCB floor, `STABLE` image, Secure Boot, zero launch overrides, pinned GCP
   project number and zone, exact image measurement, and logged instance key).

3. **Public log write API is blocked externally:**

   ```sh
   curl -i -X POST https://log.example.org/log/write/entries -d '{}'
   # Expect HTTP 404 from Caddy (write API is VPC-only on port 8780)
   ```

4. **GCS bucket holds only padded ciphertext blobs and sealed snapshots:**

   ```sh
   gcloud storage ls -l "gs://${BUCKET}/line-1/**"
   ```

5. **Member discovery endpoint returns the public HTTPS log URL and pins:**

   Authenticated member apps querying `GET /enclave/network` on
   `https://node.example.org` receive `{"log_url": "https://log.example.org",
   "pins": ...}` and verify the 128-bit trust-root fingerprint locally.

### B.5 Failover & stopping idle TDX VMs to control cost

- **Failover to the standby:** If the writer VM is lost, wait until its leases
  expire (24 hours after its last epoch), then run `anagram enclave failover`
  locally over the SSH tunnel:

  ```sh
  uv run anagram enclave failover \
    --network-dir ./network \
    --key ./keys/operator/key.json \
    --log-url http://127.0.0.1:8780 \
    --release ./network/release.json \
    --witness http://127.0.0.1:8783 \
    --witness http://127.0.0.1:8784 \
    --writer "<STANDBY_INSTANCE_ID>"
  ```

- **Stopping idle staging TDX VMs:** Confidential Space VMs use
  `EphemeralSeal` (their instance key lives only in encrypted TDX RAM). If you
  stop a writer VM, you cannot resume that same instance ID from disk—keep the
  standby VM running if you need continuity, or for a staging/test network you
  can stop both TDX VMs when idle (`gcloud compute instances stop
  anagram-enclave-a anagram-enclave-b --zone="$ZONE"`) and authorise a fresh
  line when you resume testing.

### B.6 Switching to Confidential GPU later

When you are ready to move the LLM judge from Intel TDX CPU to an NVIDIA
Confidential GPU (such as an H100 Confidential Space VM):

1. Rebuild the enclave image with `--build-arg ACCEL=cuda` (this selects the
   CUDA runtime stage and sets `ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS=-1`):

   ```sh
   docker build -f deploy/Dockerfile.enclave \
     --platform linux/amd64 \
     --build-arg ACCEL=cuda \
     --build-arg PINS_FILE=network/pins.json \
     --build-arg EMBED_MODEL_SHA256="$EMBED_DIGEST" \
     --build-arg JUDGE_MODEL=Qwen2.5-3B-Instruct-Q4_K_M \
     --build-arg JUDGE_MODEL_URL="$JUDGE_URL" \
     --build-arg JUDGE_MODEL_SHA256="$JUDGE_SHA256" \
     -t "${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave:v2-cuda" \
     .
   ```

2. Push the new image with a short-lived OAuth token, capture its new
   `IMAGE_DIGEST` and `image-config-cuda.json`, and log a successor `gcp-cs`
   release with `--successor-of ./network/release.json` (preserving your live
   `line_id` and defaulting to `--max-instances 4`), `--gpu`, `--gpu-driver`,
   and `--gpu-vbios`:

   ```sh
   uv run anagram enclave release \
     --profile gcp-cs \
     --network-dir ./network \
     --key ./keys/operator/key.json \
     --log-url http://127.0.0.1:8780 \
     --out ./network/release-v2.json \
     --successor-of ./network/release.json \
     --image-digest "$GPU_IMAGE_DIGEST" \
     --image-config ./image-config-cuda.json \
     --project-number "$PROJECT_NUMBER" \
     --zone "$GPU_ZONE" \
     --hwmodel GCP_INTEL_TDX \
     --gpu \
     --gpu-driver 550.90.07 \
     --gpu-vbios 96.00.89.00.01 \
     --embed-digest "$EMBED_DIGEST" \
     --judge-digest "$JUDGE_DIGEST" \
     --commit "$(git rev-parse HEAD)"
   ```

3. Wait out the 14-day `NOTICE` period and collect independent rebuilder
   records, confirm readiness with `anagram enclave upgrade-check`, and boot
   your Confidential Space GPU VM (Intel TDX + Confidential H100 with NVIDIA
   Confidential Computing enabled) using `anagram-upgrade-from` pointed at the
   live CPU writer as described in
   [B.8 Rolling enclave upgrade playbook](#b8-rolling-enclave-upgrade-playbook-zero-state-loss).
   Google embeds the NVIDIA GPU attestation inside `submods.nvidia_gpu` of the
   same PKI token, so `GcpConfidentialSpacePlatform` requires zero code changes
   and the live line migrates from CPU to Confidential GPU with **zero state
   loss**.

### B.7 Customizing matching models, context length, and VM hardware

Every network operator or consortium can choose its own embedding model, LLM
judge, matching thresholds, SIMD build target, and Confidential Space machine
size without changing any protocol code. Under
[spec/enclave-trust.md](../spec/enclave-trust.md) **Rule 1** and **Rule 3**
(`tee.launch_policy.allow_cmd_override="false"`,
`tee.launch_policy.allow_env_override=""`), every setting below is a Docker
`--build-arg` baked read-only into the measured image's `ENV` (never a runtime
`tee-env-*` GCE metadata override), and both model weights are pinned by SHA-256
in the release manifest so clients and witnesses verify them automatically.

For recommended VM shapes, models, and expected daily sweep times by consortium
size, see the living Performance Buckets table in
[consortium.md](consortium.md#living-performance-buckets-cpu-first-daily-2300-utc-sweep).

| Build arg / setting | Default | What it controls |
| --- | --- | --- |
| `EMBED_MODEL` | `BAAI/bge-small-en-v1.5` | Baked into `ANAGRAM_ENCLAVE_EMBED_MODEL`. Any ONNX embedding model supported by `fastembed` (e.g., `BAAI/bge-base-en-v1.5` or `BAAI/bge-large-en-v1.5`). |
| `EMBED_DIM` | `384` | Baked into `ANAGRAM_ENCLAVE_EMBED_DIM` (valid `1..16384`; `768` for `bge-base`, `1024` for `bge-large`). Verified fail-closed during `docker build` and at runtime. |
| `EMBED_MODEL_SHA256` | *(required in prod)* | Deterministic directory fingerprint (`sha256:...`) of `/models/embed`. |
| `SCREEN_MODEL` / `SCREEN_MODEL_SHA256` | *(disabled)* | Optional Stage-1.5 CPU ONNX cross-encoder reranker (e.g., `Xenova/ms-marco-MiniLM-L-6-v2`) baked into `/models/screen` and pinned via `--screen-model` / `--screen-digest` on `anagram enclave release`. |
| `SCREEN_TOP_K` | `12` | Baked into `ANAGRAM_ENCLAVE_SCREEN_TOP_K` (valid `1..200`). Maximum candidate peers per researcher retained by the Stage-1.5 reranker before the Stage-2 LLM judge (used only when `SCREEN_MODEL` is set). |
| `JUDGE_MODEL` | `Qwen2.5-3B-Instruct-Q4_K_M` | Baked into `ANAGRAM_ENCLAVE_JUDGE_MODEL`. Release descriptor name for the stage-2 LLM judge (e.g., `Qwen2.5-7B-Instruct-Q4_K_M`, `Qwen2.5-14B-Instruct-Q4_K_M`, or `Qwen2.5-32B-Instruct-Q4_K_M`). |
| `JUDGE_MODEL_URL` / `JUDGE_MODEL_SHA256` | Qwen2.5 3B GGUF | HTTPS URL and 64-hex SHA-256 of any `llama.cpp`-compatible GGUF model file. |
| `JUDGE_CTX` | `8192` | Baked into `ANAGRAM_ENCLAVE_JUDGE_CTX` (valid `512..131072`). Context window for the stage-2 LLM judge; increase (e.g., `16384`) on larger RAM/GPU VMs if packs include rich archive context. |
| `MIN_SCORE` | `0.30` | Baked into `ANAGRAM_ENCLAVE_MIN_SCORE` (valid `0.0..1.0`). Minimum Stage-1 cosine similarity required before a candidate pair can reach the Stage-2 LLM judge. |
| `STAGE1_MAX_PEERS` | `30` | Baked into `ANAGRAM_ENCLAVE_STAGE1_MAX_PEERS` (valid `1..500`). Maximum Stage-1 candidate peers forwarded per subject to the Stage-2 judge; tighten (e.g., `15`–`20`) to shorten sweeps on larger CPU-only consortia. |
| `JUDGE_TIMEOUT` | `60.0` | Baked into `ANAGRAM_ENCLAVE_JUDGE_TIMEOUT` (valid `1.0..600.0` seconds). Per-pair Stage-2 judge timeout before failing closed on that pair. |
| `CPU_SIMD` | `avx2` | Compile-time `llama-cpp-python` x86-64 SIMD target (`portable`, `avx2`, or `avx512`). Pass `--build-arg CPU_SIMD=avx512` on Intel TDX C3 (Sapphire Rapids) VMs for AVX-512 + AVX-512 VNNI (builds cleanly even on AVX2 build hosts such as `e2-standard-2`); `portable` disables AVX2/FMA/F16C. Ignored when `ACCEL=cuda` or on non-x86-64 dev builds. |
| `ACCEL` | `cpu` | `cpu` for Intel TDX CPU VMs (`ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS=0`), or `cuda` for NVIDIA Confidential H100 GPU VMs (`ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS=-1`). |

Example build with a larger embedding model (`bge-large-en-v1.5`, 1024-dim), a
14B GGUF judge, and an 8192-token context window on Confidential GPU:

```sh
docker build -f deploy/Dockerfile.enclave \
  --platform linux/amd64 \
  --build-arg ACCEL=cuda \
  --build-arg PINS_FILE=network/pins.json \
  --build-arg EMBED_MODEL=BAAI/bge-large-en-v1.5 \
  --build-arg EMBED_DIM=1024 \
  --build-arg EMBED_MODEL_SHA256="$EMBED_DIGEST" \
  --build-arg JUDGE_MODEL=Qwen2.5-14B-Instruct-Q4_K_M \
  --build-arg JUDGE_MODEL_URL="$JUDGE_URL" \
  --build-arg JUDGE_MODEL_SHA256="$JUDGE_SHA256" \
  --build-arg JUDGE_CTX=8192 \
  -t "${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave:v2-14b-cuda" \
  .
```

Then pass the matching `--embed-model`, `--embed-digest`, `--judge-model`, and
`--judge-digest` flags to `anagram enclave release` (and rebuild/cosign with
your independent rebuilders).

Operational notes:

- **Scaling TDX CPU VMs:** Switching between `c3-standard-4`, `c3-standard-8`,
  `c3-standard-22`, or `c3-standard-44` with the same image digest requires no
  image rebuild or release change—all Intel TDX C3 shapes satisfy
  `hwmodel=GCP_INTEL_TDX` and preserve writer ↔ standby handoff.
- **Changing baked build args or moving to Confidential GPU:** Because Rule 1
  measures the image digest and baked `ENV` (and Rule 3 forbids runtime
  `tee-env-*` overrides), changing any baked `--build-arg` (`EMBED_MODEL`,
  `EMBED_DIM`, `JUDGE_MODEL`, `JUDGE_CTX`, `MIN_SCORE`, `STAGE1_MAX_PEERS`,
  `JUDGE_TIMEOUT`, `CPU_SIMD`, or `ACCEL`) requires logging a successor release
  with `--successor-of ./network/release.json`, waiting out the 14-day `NOTICE`
  period with independent rebuilds, and performing a rolling upgrade handoff
  (see [B.8 Rolling enclave upgrade playbook](#b8-rolling-enclave-upgrade-playbook-zero-state-loss))—preserving
  all enrolled subjects, open proposals, decline history, and Tier-2 archives
  with zero state loss.
- **Alternative local inference server:** Advanced operators building a custom
  image can also run a loopback-only OpenAI-compatible server inside the same
  attested VM and set `ANAGRAM_ENCLAVE_JUDGE_URL=http://127.0.0.1:<port>`
  (external URLs are refused fail-closed). Because release attestation pins
  `ANAGRAM_ENCLAVE_JUDGE_MODEL_PATH` on disk, the custom image's entrypoint must
  itself guarantee that the loopback daemon loads that exact fingerprinted file.
- **Non-GCP confidential hardware:** [spec/enclave-trust.md](../spec/enclave-trust.md)
  and `trust/profiles/` also implement verifiers for cloud VLEK-bound AMD
  SEV-SNP (`raw-snp`, where on-prem VCEK is refused by Rule 9) and dev-only
  Intel TDX (`raw-tdx`, refused in production by Rule 9), but `gcp-cs` is the
  only turnkey deployment path today.

### B.8 Rolling enclave upgrade playbook (zero state loss)

When upgrading code, models, matching parameters, or moving from CPU to
Confidential GPU on a live `gcp-cs` network, perform a cryptographic
successor-release handoff so every enrolled subject, open proposal, decline
record, and Tier-2 archive survives intact with zero `total_loss`:

1. **Build and push the V2 enclave image** following [B.1](#b1-build-natively-on-an-x86-64-vm--push-with-short-lived-oauth),
   recording `$IMAGE_DIGEST_V2`, `image-config-v2.json`, and
   `model-digests-v2.json`.

2. **Log the V2 successor release** over your local SSH tunnel using
   `--successor-of ./network/release.json`. Passing the prior `release.json`
   file automatically extracts `successor_of` (V1's entry digest) and inherits
   the live `line_id`, runs `check_successor()` pre-flight before appending,
   and defaults to `--max-instances 4` (room for V1 writer + V1 standby + V2
   writer + V2 standby) and safe production anonymity minimums
   (`--min-people 15 --min-nodes 3`):

   ```sh
   uv run anagram enclave release \
     --profile gcp-cs \
     --network-dir ./network \
     --key ./keys/operator/key.json \
     --log-url http://127.0.0.1:8780 \
     --out ./network/release-v2.json \
     --successor-of ./network/release.json \
     --max-instances 4 \
     --image-digest "$IMAGE_DIGEST_V2" \
     --image-config ./image-config-v2.json \
     --project-number "$PROJECT_NUMBER" \
     --zone "$ZONE" \
     --hwmodel GCP_INTEL_TDX \
     --swversion 251100 \
     --tcb-eval-number 19 \
     --tcb-status UpToDate \
     --tcb-status SWHardeningNeeded \
     --embed-model BAAI/bge-small-en-v1.5 \
     --embed-digest "$EMBED_DIGEST_V2" \
     --judge-model Qwen2.5-3B-Instruct-Q4_K_M \
     --judge-digest "$JUDGE_DIGEST_V2" \
     --commit "$(git rev-parse HEAD)"
   ```

   *(If you pass a raw 64-hex digest to `--successor-of` instead of a file path,
   you must also pass `--line-id <32-hex>` explicitly. For a small staging/pilot
   network with `--min-people < 15` or `--min-nodes < 3`, add
   `--allow-small-anonymity-set`.)*

   Copy `./network/release-v2.json` to `./public/release-v2.json` on the
   control-plane VM so Caddy serves it at
   `https://log.example.org/release-v2.json` without disturbing V1's
   `release.json`.

3. **Wait out the 14-day `NOTICE` period and independent rebuilds.** Both
   pinned rebuilders must log matching `enclave_rebuild` entries at or before
   `not_before`, and signed log time must pass `not_before`.

4. **Run the read-only pre-flight check** before booting V2:

   ```sh
   uv run anagram enclave upgrade-check \
     --network-dir ./network \
     --log-url http://127.0.0.1:8780 \
     --release ./network/release-v2.json
   ```

   `upgrade-check` verifies the 14-day `NOTICE` window, both rebuilders,
   `successor_of` continuity against the live writer's release, and
   `max_instances` headroom—exiting non-zero if anything is not yet ready.

5. **Boot the V2 successor VM** with `anagram-upgrade-from` pointed at the live
   V1 writer (mutually exclusive with `anagram-first-line` and
   `anagram-standby-of`), sharing the **same** GCS bucket prefix
   (`gs://${BUCKET}/line-1`):

   ```sh
   export PINNED_IMAGE_V2="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave@${IMAGE_DIGEST_V2}"

   gcloud compute instances create anagram-enclave-v2-a \
     --project="$PROJECT_ID" \
     --zone="$ZONE" \
     --machine-type=c3-standard-8 \
     --confidential-compute-type=TDX \
     --maintenance-policy=TERMINATE \
     --shielded-secure-boot \
     --image-project=confidential-space-images \
     --image-family=confidential-space \
     --service-account="$ENCLAVE_SA" \
     --scopes=cloud-platform \
     --tags=anagram-enclave \
     --private-network-ip=10.128.0.12 \
     --metadata="tee-image-reference=${PINNED_IMAGE_V2},tee-restart-policy=Never,anagram-snapshots=gs://${BUCKET}/line-1,anagram-log-url=http://10.128.0.2:8780,anagram-roster-url=http://10.128.0.2:8782,anagram-release-url=https://log.example.org/release-v2.json,anagram-upgrade-from=http://10.128.0.10:8790"
   ```

   *(For manual non-metadata launches, pass `--upgrade-from http://10.128.0.10:8790`
   to `anagram enclave serve`.)*

6. **Verify clean cutover and retire V1:**
   - V2 registers its attested instance key, requests the state key from V1 at
     `POST /v1/handoff/upgrade` (V1 verifies V2's attestation, `successor_of`,
     14-day `NOTICE`, and rebuilders, cancels any in-flight sweep, and enters
     `draining`), accepts the sealed state key, and posts its signed `ready`
     note to `POST /v1/handoff/upgrade/ready` (automatically retried on
     transient network errors).
   - V1 seals the final state epoch naming `next_writer=<V2_INSTANCE_ID>` and
     transitions to `retired` (wiping keys and vectors from RAM).
   - Once the transparency log cosigns that epoch, V2 loads the latest snapshot
     from GCS, rebuilds its in-RAM Tier-2 archive index, and promotes to
     `writer`:

   ```sh
   curl -sf http://10.128.0.10:8790/healthz   # expects "role": "retired"
   curl -sf http://10.128.0.12:8790/healthz   # expects "role": "writer"
   ```

7. **Boot a V2 standby** with `anagram-standby-of=http://10.128.0.12:8790` and
   `anagram-release-url=https://log.example.org/release-v2.json`, update
   `ANAGRAM_ENCLAVE_URLS` on community nodes to point at the V2 VMs, confirm
   `anagram node enclave status` reports `enclave: attested`, atomically move
   `./public/release-v2.json` to `./public/release.json` if desired, and delete
   the retired V1 VMs.
