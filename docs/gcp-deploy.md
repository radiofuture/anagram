# Deploying the Matching Enclave on Google Confidential Space (`gcp-cs`)

This guide walks you step by step through deploying an Anagram matching
network on **Google Cloud Confidential Space** using Intel TDX confidential
VMs (`gcp-cs` profile). For the protocol and trust model, see
[spec/enclave-trust.md](../spec/enclave-trust.md) and
[enclave.md](enclave.md).

## Architecture at a glance

You run four pieces inside one Google Cloud project:

1. **One small control-plane VM** (for example `e2-medium`) running
   [deploy/compose.gcp-infra.yaml](../deploy/compose.gcp-infra.yaml) and
   [deploy/Caddyfile.gcp-infra](../deploy/Caddyfile.gcp-infra): Caddy (HTTPS),
   the community node, the transparency log, the roster, and witnesses 1–3.
   In a full multi-party production network, independent witnesses 2 and 3
   should be run by separate organizations on separate hosts.
2. **One Google Cloud Storage bucket** (`gs://anagram-snapshots-example`)
   holding sealed Tier-1 snapshots and sealed Tier-2 archive blobs. Both the
   writer and standby enclaves share it; all contents are AEAD-sealed inside
   the enclave so GCS sees only fixed-size ciphertext.
3. **Two Intel TDX Confidential Space VMs** (writer + standby, for example
   `c3-standard-8` with `--confidential-compute-type=TDX`), both running the
   exact same container image built from
   [deploy/Dockerfile.enclave](../deploy/Dockerfile.enclave) with **no**
   `tee-cmd` or `tee-env-*` overrides.
4. **Cloudflare DNS-only records** pointing your public domains to the
   control-plane VM so Caddy can issue Let's Encrypt TLS certificates directly.

> **Why Intel TDX only?** Under [spec/enclave-trust.md](../spec/enclave-trust.md)
> section 4.5, `gcp-cs` requires memory integrity and Intel TDX TCB claims
> (`swversion`, `tcb_evaluation_data_number`, and `tcb_status`). `GCP_AMD_SEV`
> and `GCP_AMD_SEV_ES` omit those claims and are refused at both release
> creation and attestation verification time.

---

## 1. Set up the GCP project, bucket, registry, and firewall

Pick your project ID, region, and zone (Intel TDX `c3-standard-*` machines
are available in zones such as `us-central1-a` and `us-east1-b`):

```sh
export PROJECT_ID="anagram-prod-example"
export PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
export REGION="us-central1"
export ZONE="us-central1-a"
export BUCKET="anagram-snapshots-${PROJECT_NUMBER}"
export REPO="anagram"
```

Enable the required APIs:

```sh
gcloud services enable \
  compute.googleapis.com \
  confidentialcomputing.googleapis.com \
  artifactregistry.googleapis.com \
  storage.googleapis.com \
  --project "$PROJECT_ID"
```

Create the Artifact Registry repository and GCS snapshot bucket:

```sh
gcloud artifacts repositories create "$REPO" \
  --repository-format=docker \
  --location="$REGION" \
  --project="$PROJECT_ID"

gcloud storage buckets create "gs://${BUCKET}" \
  --location="$REGION" \
  --uniform-bucket-level-access \
  --project="$PROJECT_ID"
```

Create a least-privilege service account for the Confidential Space VMs and
grant it object access to the snapshot bucket, read access to Artifact
Registry, and `roles/confidentialcomputing.workloadUser` (required by the
Confidential Space launcher to obtain hardware attestation tokens):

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
- Internal port `8790` (enclave HTTP relay & standby handoff) open **only**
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

---

## 2. Configure Cloudflare DNS-only records

Create three **DNS-only** (grey cloud, **Proxy status: Off**) `A` records
pointing to the external static IP of your control-plane VM:

| Record | Type | Target | Proxy status |
| --- | --- | --- | --- |
| `node.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |
| `log.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |
| `roster.example.org` | `A` | `<CONTROL_PLANE_EXTERNAL_IP>` | DNS only (grey cloud) |

DNS-only mode lets Caddy terminate TLS directly with Let's Encrypt and avoids
buffering or altering signed log responses.

---

## 3. Initialize `gcp-cs` network pins and keys

On your operator workstation (or a secure key-ceremony host), generate the
network pins and per-service key files with `--profile gcp-cs`:

```sh
uv run anagram enclave devnet init \
  --profile gcp-cs \
  --dir ./network \
  --keys ./keys \
  --network net.example.org \
  --origin log.example.org/enclave
```

Verify that `./network/devnet.json` has `"profile": "gcp-cs"`,
`"dev_root": null`, and that `./keys/enclave/` was **not** created (there is
no development root key in `gcp-cs`).

Keep `./keys/operator/key.json` offline on the operator workstation; never
copy the operator key to the enclave VMs.

---

## 4. Build and push the CPU enclave image

1. Download or inspect the SHA-256 of your GGUF judge weights (default
   `Qwen2.5-3B-Instruct-Q4_K_M`):

   ```sh
   export JUDGE_URL="https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf"
   export JUDGE_SHA256="<64-hex-sha256-of-gguf-file>"
   export IMAGE_REF="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave:v1"
   ```

2. Build the reproducible CPU image with `./network/devnet.json` baked into
   `/app/pins.json` (for fully reproducible rebuilds, pin both
   `EMBED_MODEL_SHA256` and `JUDGE_MODEL_SHA256`; on a first discovery build
   you may omit `EMBED_MODEL_SHA256` to read the printed `embed_digest`, then
   pass it on every production build):

   ```sh
   docker build -f deploy/Dockerfile.enclave \
     --platform linux/amd64 \
     --build-arg ACCEL=cpu \
     --build-arg PINS_FILE=network/devnet.json \
     --build-arg EMBED_MODEL_SHA256="${EMBED_MODEL_SHA256:-}" \
     --build-arg JUDGE_MODEL=Qwen2.5-3B-Instruct-Q4_K_M \
     --build-arg JUDGE_MODEL_URL="$JUDGE_URL" \
     --build-arg JUDGE_MODEL_SHA256="$JUDGE_SHA256" \
     -t "$IMAGE_REF" \
     .
   ```

3. Push the image and capture its immutable digest and exact OCI config
   (`Entrypoint + Cmd` and full inherited `Env`):

   ```sh
   gcloud auth configure-docker "${REGION}-docker.pkg.dev"
   docker push "$IMAGE_REF"

   export IMAGE_DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "$IMAGE_REF" | cut -d'@' -f2)"
   docker image inspect "$IMAGE_REF" > image-config.json
   ```

4. Read the exact model weight fingerprints from inside the built image:

   ```sh
   docker run --rm --entrypoint anagram "$IMAGE_REF" \
     enclave fingerprint \
     --embed-path /models/embed \
     --judge-path /models/judge/model.gguf \
     --json > model-digests.json

   export EMBED_DIGEST="$(python3 -c 'import json; print(json.load(open("model-digests.json"))["embed"])')"
   export JUDGE_DIGEST="$(python3 -c 'import json; print(json.load(open("model-digests.json"))["judge"])')"
   ```

---

## 5. Start the single-VM control plane

Create the control-plane VM (`anagram-infra` tag) and copy `deploy/compose.gcp-infra.yaml`,
`deploy/Caddyfile.gcp-infra`, `./network/devnet.json`, and the per-service keys
(`log`, `roster`, `witness-1`, `witness-2`, `witness-3`) onto it. Never copy
`keys/operator/` onto the control-plane VM if you run operator commands over an
SSH tunnel.

Set ownership on `./keys` so the unprivileged container user (UID `10001`) can
read each service's mounted key file:

```sh
sudo chown -R 10001:10001 ./keys
```

`compose.gcp-infra.yaml` binds `witness-2` to `127.0.0.1:8783` and `witness-3`
to `127.0.0.1:8784` on the control-plane VM (loopback-only) so your SSH tunnel
can reach the log (`8780`) and both independent witnesses (`8783`, `8784`).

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

Start the stack:

```sh
docker compose -f compose.gcp-infra.yaml --env-file gcp-infra.env up -d
```

Admit your community node to the roster:

```sh
docker compose -f compose.gcp-infra.yaml exec -T node \
  anagram node enclave record > node-record.json

docker compose -f compose.gcp-infra.yaml exec -T roster \
  anagram roster admit --devnet /network --key /key/key.json \
  --state /data/roster --log-url http://log:8780 - < node-record.json
```

---

## 6. Log the `gcp-cs` release and authorise the line

> **Important:** Apps verify every release against the 14-day `NOTICE` window
> in `accept_release()`. Never weaken or bypass `NOTICE` in code.

### Production path (standard 14-day notice)

Log the release with your offline operator key (for example over an SSH tunnel
forwarding `127.0.0.1:8780`, `8783`, and `8784` to the control-plane VM).
`--image-config` is required for `--profile gcp-cs` so the logged measurement
captures the image's exact `Entrypoint + Cmd` and inherited `Env` map:

```sh
uv run anagram enclave release \
  --profile gcp-cs \
  --devnet ./network \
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

> **First bring-up tip:** On your first staging bring-up, inspect the live
> Confidential Space PKI token's `submods.container.args` and
> `submods.container.env` claims to confirm they match `./image-config.json`
> exactly. The verifier automatically excludes the per-VM containerd default
> `HOSTNAME=<submods.gce.instance_name>` so writer and standby VMs share one
> Rule 1 measurement—do **not** add `HOSTNAME` to `image-config.json`.

Copy `./network/release.json` to the control-plane VM so Caddy serves it at
`https://log.example.org/release.json` (the enclave still cryptographically
verifies its signature against the baked `/app/pins.json` on startup).

After the 14-day notice period passes, authorise the first line (cosigned by
independent witnesses 2 and 3):

```sh
uv run anagram enclave line \
  --devnet ./network \
  --key ./keys/operator/key.json \
  --log-url http://127.0.0.1:8780 \
  --release ./network/release.json \
  --witness http://127.0.0.1:8783 \
  --witness http://127.0.0.1:8784
```

### Staging genesis bootstrap (`-15d`, empty staging log only)

For a brand-new **staging** network with zero users and an empty log, you can
satisfy the real 14-day notice check immediately without touching
`accept_release()` and without ever setting a dev clock on the enclave VM:

1. Write `-1296000` (`-15 days` in seconds) into a temporary file
   `/tmp/staging-clock` and start **only** the staging log + witnesses with
   `ANAGRAM_DEV_CLOCK_FILE=/tmp/staging-clock`.
2. Run the exact `anagram enclave release --profile gcp-cs ...` command above
   with `ANAGRAM_DEV_CLOCK_FILE=/tmp/staging-clock`. The log records the
   genesis release and both rebuild entries at `T - 15d` with
   `not_before = T - 1d + 1h`.
3. **Stop** the staging log + witnesses, **delete** `/tmp/staging-clock`, and
   restart them at real UTC time (without `ANAGRAM_DEV_CLOCK_FILE`).
4. Run `anagram enclave line ...` at real UTC time.
5. Launch the real `gcp-cs` Confidential Space VMs: `anagram enclave serve
   --profile gcp-cs` always ignores `ANAGRAM_DEV_CLOCK_FILE` and verifies all
   timestamps at real UTC.

Never use `-15d` on a network that already has users or existing log entries.

---

## 7. Launch Intel TDX Confidential Space writer and standby VMs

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

---

## 8. Verify live hardware attestation

On the control-plane VM, check that both enclave VMs are healthy and that the
node verifies the writer's hardware attestation bundle under the `gcp-cs` pins:

```sh
curl -s http://10.128.0.10:8790/healthz
curl -s http://10.128.0.11:8790/healthz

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
to Google's pinned Confidential Space Root CA, satisfies Rules 1–9 (Intel TDX
TCB floor, `STABLE` image, Secure Boot, zero launch overrides, pinned GCP
project number and zone, exact image measurement, and logged instance key).

---

## 9. Flipping to Confidential GPU later

When you are ready to move the LLM judge from Intel TDX CPU to an NVIDIA
Confidential GPU (such as an H100 Confidential Space VM):

1. Rebuild the enclave image with `--build-arg ACCEL=cuda` (this selects the
   CUDA runtime stage and sets `ANAGRAM_ENCLAVE_JUDGE_GPU_LAYERS=-1`):

   ```sh
   docker build -f deploy/Dockerfile.enclave \
     --platform linux/amd64 \
     --build-arg ACCEL=cuda \
     --build-arg PINS_FILE=network/devnet.json \
     --build-arg JUDGE_MODEL=Qwen2.5-3B-Instruct-Q4_K_M \
     --build-arg JUDGE_MODEL_URL="$JUDGE_URL" \
     --build-arg JUDGE_MODEL_SHA256="$JUDGE_SHA256" \
     -t "${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/enclave:v2-cuda" \
     .
   ```

2. Push the new image, capture its new `IMAGE_DIGEST` and `image-config.json`,
   and log a new `gcp-cs` release with `--gpu`, `--gpu-driver`, and
   `--gpu-vbios`:

   ```sh
   uv run anagram enclave release \
     --profile gcp-cs \
     --devnet ./network \
     --key ./keys/operator/key.json \
     --log-url http://127.0.0.1:8780 \
     --out ./network/release-v2.json \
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

3. Launch Confidential Space GPU VMs (Intel TDX + Confidential H100) using the
   new pinned image digest and `release-v2.json`. Google embeds the NVIDIA GPU
   attestation inside `submods.nvidia_gpu` of the same PKI token, so
   `GcpConfidentialSpacePlatform` requires zero code changes.
