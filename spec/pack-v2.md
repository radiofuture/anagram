# Pack v2 (`anagram.pack.v2`) and two-tier enclave archive store

Status: draft (2026-11-29).
Licence: CC BY 4.0.
Schema: [schemas/pack-v2.schema.json](schemas/pack-v2.schema.json). Vectors:
[vectors/pack-v2.json](vectors/pack-v2.json). Implementation:
`src/anagram/network/formats/pack_v2.py` (format checks) and
`src/anagram/network/matching/enclave/archive.py` (two-tier sealed archive store);
the vector generator `src/anagram/vectors/pack_v2.py` calls them.

Related documents: [pack.md](pack.md) (`anagram.pack.v1` and `anagram.known.v1`,
schema migration in section 10), [enclave-messages.md](enclave-messages.md) (sealed
65,536-byte upload envelope, receipts, slots, `LINE_REF`, error codes),
[enclave-trust.md](enclave-trust.md) (sealed snapshots, anti-rollback, tombstones,
deletion), [matching.md](matching.md) (the match protocol and release check),
[network.md](network.md) (member credentials and roster).

## 1. Purpose

`anagram.pack.v2` extends [pack.md](pack.md) (`anagram.pack.v1`) so a person or a
group (lab) can delta-sync an evergreen archive of structured cards (up to 2,000
cards for a person, 5,000 cards for a group) inside the **exact existing
65,536-byte (`0x01`) daily upload envelope** ([enclave-messages.md](enclave-messages.md)
section 3.1).

Design invariants:

- **Fixed-size traffic-analysis resistance:** every upload still travels in the
  65,536-byte `0x01` HPKE envelope. No new envelope class, no compression
  (`zstd` is not used, avoiding decompression bombs), and no new error codes in
  [enclave-messages.md](enclave-messages.md) section 10.
- **Tier-1 anchor preserved:** every `anagram.pack.v2` still carries at least one
  Tier-1 active line (`lines.offers` + `lines.wants` >= 1), so existing anonymity
  sets and release checks hold unchanged.
- **Two-tier enclave persistence:** Tier-1 packs and compact archive metadata
  (`archive_id`, `archive_seq`, `archive_root`, `archive_subkey`) live in the Hot
  Ledger snapshot; Tier-2 archive cards live on untrusted host disk as immutable,
  power-of-2 bucket-padded AEAD blobs keyed only by a random `archive_id` and
  sequence number (zero subject-key traces on disk).
- **Crash-before-cosign safety and $O(1)$ cryptographic erasure:** blobs are never
  overwritten in place, old sequences are garbage-collected only after epoch
  cosign, abandoned future sequences are cleaned on restart, and withdrawal,
  removal, or expiry wipes `archive_subkey` and `archive_id` from the Hot Ledger
  and deletes the archive blobs.

## 2. Words and encoding

All primitives — **Must**, **must not**, **canonical JSON**, **hex**, **times**,
`u32`, `u64`, `tagged_hash`, `tagged_message`, **text** (Unicode NFC, no Cc/Cs,
no leading/trailing whitespace), **concept**, **subject**, and **day** — are as
in [pack.md](pack.md) section 2 and [formats.md](formats.md) sections 2 and 3.1.

## 3. Pack v2 document (`anagram.pack.v2`)

### 3.1 Fields

An `anagram.pack.v2` document has **exactly 20 required fields**: all 19 fields of
[pack.md](pack.md) section 3.1 (with `"schema": "anagram.pack.v2"`), plus
`"archive_delta"`. A receiver must refuse a pack with any missing or extra field
(`bad_message`).

| Field | Difference from `anagram.pack.v1` |
| --- | --- |
| `schema` | `anagram.pack.v2`; must be listed in `accepted_schemas` of the release's `matching` descriptor (`unsupported_schema`) |
| `charter` | Both `person` and `group` packs may name all 6 match types (`co_supervision`, `data_material_share`, `instrument_access`, `method_help`, `replication`, `research_fit`) |
| `lines` | Same count limits (0..10 each for `person`, 0..20 each for `group`; at least 1 line in total). Both `person` and `group` packs may tag lines with all 6 match types |
| `archive_delta` | `null` when the archive is unchanged (or unused), or an `ArchiveDelta` object (section 3.2) |

All other fields (`block`, `consent`, `created`, `credential`, `deny`, `expires`,
`facts`, `kind`, `readings`, `reply_key`, `signature`, `subject`, `teasers`,
`topics`, `version`, `vocab`) obey the exact rules of [pack.md](pack.md) sections
3 to 6. `block.hide[].line` continues to reference Tier-1 line IDs present in
`lines`.

### 3.2 Archive delta (`archive_delta`)

When non-null, `archive_delta` is a JSON object with **exactly 5 required fields**:

```json
{
  "archive_root": "<hex32>",
  "base_seq": 0,
  "deletes": [],
  "seq": 1,
  "upserts": [
    {
      "class": "method",
      "concepts": [101, 2044],
      "id": "a0123456789abcdef",
      "kind": "solved_problem",
      "scope": "both",
      "text": "Mitigated cryo-EM preferred orientation with graphene oxide grids",
      "types": ["method_help"],
      "year": 2025
    }
  ]
}
```

| Field | Rule |
| --- | --- |
| `archive_root` | 64 lowercase hex characters (`hex32`): expected `archive_root` of the full archive after applying this delta (section 3.4) |
| `base_seq` | Integer `0` to `2^53 - 1`. `0` means a full idempotent replace; `> 0` means an incremental delta from the subject's current `archive_seq` |
| `seq` | Integer `1` to `2^53 - 1`. When `base_seq == 0`, `seq >= 1` (typically `1`). When `base_seq > 0`, `seq` must equal `base_seq + 1` (`bad_message`) |
| `deletes` | Ascending list of unique archive card IDs (`^a[0-9a-f]{16}$`) to remove. Must be empty when `base_seq == 0` (`bad_message`). Length at most the kind's cardinality cap (`too_large`). Must be disjoint from the `id`s of `upserts` (`bad_message`) |
| `upserts` | List of `ArchiveCard` objects (section 3.3), sorted in strictly ascending `id` order with no duplicate `id`s (`bad_message`). Length at most the kind's cardinality cap (`too_large`) |

The `archive_delta` is uncompressed canonical JSON. It must not use compression.

### 3.3 Archive card (`ArchiveCard`)

Each entry of `archive_delta.upserts` is an object with **exactly 8 required
fields**:

| Field | Rule |
| --- | --- |
| `id` | Matches `^a[0-9a-f]{16}$` (prefix `a` followed by 16 lowercase hex characters) |
| `kind` | One of: `dataset`, `instrument`, `negative_result`, `resource`, `solved_problem`, `tacit_skill` |
| `class` | Same enum as Tier-1 lines ([pack.md](pack.md) section 3.4): `data`, `instrument`, `material`, `method`, `problem`, `replication`, `skill`, `supervision` |
| `concepts` | 0 to 4 concepts (`0` to `2^32 - 1`), ascending, no repeats |
| `scope` | `both`, `inside`, or `outside` |
| `text` | Text ([pack.md](pack.md) section 2) of 1 to 160 code points |
| `types` | 1 to 6 match types, ascending, no repeats (all 6 types allowed for both `person` and `group`) |
| `year` | Integer from `1900` to `2100` inclusive |

### 3.4 Archive root (`archive_root`)

Given the map `cards` from card ID to `ArchiveCard` object:

```
archive_root = tagged_hash(
    "anagram/v1/enclave/archive-root",
    canonical_json([cards[k] for k in sorted(cards)])
).hex()
```

For an empty archive (`{}`), the input payload is `b"[]"`.

When `base_seq == 0`, the resulting card set is completely determined by `upserts`,
so a receiver verifies `archive_root` statelessly before consulting ledger state.

### 3.5 Delta application and resync semantics

When applying a validated `archive_delta` to a subject's current state
`(current_cards, current_seq)`:

1. **Idempotent full replace (`base_seq == 0`):** ignore `current_cards` and
   `current_seq`; start from `{}` and insert `upserts`.
2. **Incremental delta (`base_seq > 0`):** require `base_seq == current_seq`, else
   refuse with existing code **`old_version`**. Remove each ID in `deletes` (a
   missing ID is ignored), then insert/replace each card in `upserts`.
3. **Cardinality cap:** require the resulting archive size to be at most **2,000
   cards** (`person`) or **5,000 cards** (`group`), else refuse with existing code
   **`too_large`**.
4. **Root verification:** compute `archive_root` over the resulting archive and
   require equality with `delta.archive_root`, else refuse with existing code
   **`bad_message`**.

No new error codes are added to [enclave-messages.md](enclave-messages.md) section
10.

## 4. Signature, size budget, and order of checks

- **Signature:** identical to [pack.md](pack.md) section 4:
  `Ed25519(subject private key, tagged_message("anagram/v1/pack/sign", canonical_json(pack without "signature")))`.
  Because `"schema": "anagram.pack.v2"` and `"archive_delta"` are inside the signed
  canonical JSON, signatures cannot cross between v1 and v2.
- **Total pack size cap:** **`PACK_MAX_V2 = 65,383` bytes** (`too_large`), the
  exact maximum unpadded body that fits inside the 65,536-byte `0x01` upload
  envelope (`65,536 - 101 header - 32 enc - 16 AEAD tag - 4 u32 length`).
  `anagram.pack.v1` keeps its 49,152-byte cap unchanged.
- **Per-field budgets:** the 9 budgeted fields of [pack.md](pack.md) section 7
  (`block`, `charter`, `credential`, `deny`, `facts`, `lines`, `readings`,
  `teasers`, `topics`) keep their exact v1 per-field byte budgets (`too_large`).
  `archive_delta` may use the remaining bytes up to `PACK_MAX_V2 = 65,383`.
- **Order of checks:** follows [pack.md](pack.md) section 7.1, substituting
  `65,383` at step 1, validating `anagram.pack.v2` against `accepted_schemas` at
  step 3, validating the 20 fields and `archive_delta` at steps 4–6, checking the
  9 per-field budgets at step 7, checking signature and credential at steps 8–9,
  and applying ledger and `archive_delta` state checks at step 10.

## 5. Two-tier sealed enclave archive store

### 5.1 Hot Ledger metadata

For each subject, the Hot Ledger (`Subject`) stores only compact Tier-2 metadata
alongside the Tier-1 pack (with `archive_delta` stripped to `null` in the stored
Hot Ledger pack copy so snapshots remain small):

- `archive_id`: random 16-byte lowercase hex string (`32` hex chars), unlinkable
  to the subject key (or `null`).
- `archive_seq`: non-negative integer sequence number (`0` when no archive exists).
- `archive_root`: `hex32` canonical archive root (or `null`).
- `archive_subkey`: random 32-byte lowercase hex AEAD key (or `null`).

Material change detection (`line_digest`) includes `archive_root` when present, so
a daily backfill upload that changes only `archive_delta` still marks the subject
changed and triggers matching sweeps.

### 5.2 Immutable sealed blobs on untrusted host disk

Each applied archive state is written as an immutable blob keyed by
`f"{archive_id}.{seq:012d}"` (on disk: `<snapshots>/blobs/<archive_id>.<seq:012d>.blob`):

1. Serialize the sorted card list: `raw = canonical_json([cards[k] for k in sorted(cards)])`.
2. Choose the smallest power-of-2 bucket `B` in `{4 KiB, 8 KiB, 16 KiB, 32 KiB, 64 KiB, 128 KiB, 256 KiB, 512 KiB, 1 MiB, 2 MiB, 4 MiB, 8 MiB, 16 MiB}` such that `4 + len(raw) <= B`. Refuse with `too_large` if no bucket fits.
3. Pad: `padded = u32(len(raw)) || raw || zero bytes` to exact length `B`.
4. Build unambiguous AEAD associated data:
   ```
   aad = tagged_message(
       "anagram/v1/enclave/archive",
       canonical_json({"archive_id": archive_id, "archive_root": archive_root, "seq": seq})
   )
   ```
5. Encrypt with ChaCha20-Poly1305 under `archive_subkey` and a fresh random 96-bit
   nonce: `blob = nonce (12) || ciphertext (B + 16)`.

On every load, the enclave verifies bucket size, AEAD tag under `(archive_subkey,
aad)`, zero padding, canonical JSON structure, and `compute_archive_root(cards) ==
subject.archive_root`. Any missing blob, disk corruption, tampering, or rollback
fails closed.

### 5.3 Crash-before-cosign, failover, and $O(1)$ cryptographic erasure

- **Never overwrite in place:** incremental deltas write `seq = current_seq + 1`
  to a new key; `base_seq == 0` full replaces allocate a fresh random `archive_id`
  and `archive_subkey` so the committed `(old_archive_id, old_seq)` blob remains
  untouched until cosign.
- **Cosign garbage collection:** after an epoch is cosigned (`Journal.cosign`),
  blobs with `seq < committed_seq` for an active `archive_id`, and blobs for
  unreferenced `archive_id`s no longer present in the committed or working ledger,
  are deleted.
- **Restart cleanup:** on restart from the latest cosigned epoch (`Journal.restart`),
  abandoned blobs not referenced by the committed snapshot (or any retained pending
  snapshot) are deleted.
- **$O(1)$ cryptographic erasure:** on `withdrawal`, `removed`, or `expired`
  (`Ledger.erase`), `archive_subkey`, `archive_id`, `archive_root`, and
  `archive_seq` are wiped from the Hot Ledger and all blobs for the erased
  `archive_id` are deleted. Even a host-retained copy of the ciphertext blob is
  cryptographically unreadable once `archive_subkey` is gone.

### 5.4 Proposal reason references (`slot_release`)

In [enclave-messages.md](enclave-messages.md) section 6.4, proposal `reasons`
accepts both Tier-1 line IDs (`^[ow](0[1-9]|1[0-9]|20)$`) and Tier-2 archive card
IDs (`^a[0-9a-f]{16}$`). Before sealing a proposal slot, the enclave release check
(`slot_release.py`) verifies every `a*` reason ID against the recipient's
root-verified `ArchiveStore` cards and refuses (`ReleaseDenied`) on any missing ID
or root/authentication failure.

## 6. Tags

| Tag | Use |
| --- | --- |
| `anagram/v1/pack/sign` | Pack signature (shared with `anagram.pack.v1`, section 4) |
| `anagram/v1/enclave/archive-root` | Canonical archive root digest (section 3.4) |
| `anagram/v1/enclave/archive-card-id` | Deterministic archive card ID helper |
| `anagram/v1/enclave/archive` | AEAD associated data prefix for sealed Tier-2 archive blobs (section 5.2) |

## 7. Test vectors

[vectors/pack-v2.json](vectors/pack-v2.json) holds deterministic vectors built by
`uv run python -m anagram.vectors.pack_v2 spec/vectors`:

- descriptor set enabling `anagram.pack.v2`;
- valid `person` packs with `archive_delta = null`, initial `base_seq = 0` delta,
  and incremental `base_seq = 1, seq = 2` delta (including upserts and deletes);
- valid `group` pack exercising `method_help`, `research_fit`, and `replication`;
- canonical `archive_root` test cases (including empty archive and multi-card
  archive);
- stateless refusal cases (`too_large`, `bad_message`, `unsupported_schema`,
  `bad_signature`, zero Tier-1 lines, invalid card ID, bad year, overlapping
  deletes/upserts, unsorted upserts, `archive_root` mismatch on `base_seq == 0`);
- stateful delta application cases (`old_version` on stale `base_seq > 0`,
  idempotent `base_seq == 0` reset, `too_large` on person 2,000-card cap overflow,
  and `bad_message` on root mismatch).
