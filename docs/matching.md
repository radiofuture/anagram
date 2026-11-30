# Matching rules

Anagram matches researchers across invite-only community nodes through a
matching enclave. Nobody learns another person's name or contact details unless
both sides say yes.

## How a match flows

```
 your computer            your node                 matching enclave
+--------------+  sealed  +-------------+  sealed   +-------------------+
| Anagram app  | -------> | lab / uni / | --------> | compares people   |
| (your files, |          | person      |           | across all nodes  |
|  your model) | <------- | invite only | <-------- | proposes pairs    |
+--------------+ proposal +-------------+           +-------------------+
        |
        v
  both say yes  -> each sees the other's name and contact details
  anything else -> nobody sees anything
```

1. Your local app reads your **Your work** bucket (never **Confidential** or
   **Clutter**) to draft short statements of what you need and what you can
   offer, alongside inferred complementarity readings—what you are stuck on,
   tacit skills you use repeatedly, negative or null results, and your project
   stage/trajectory. Items in your **Reading** bucket contribute only light
   topic context (never offers, needs, or priority claims). You review, edit,
   and approve your lines, and choose which match types you want: method help,
   data or material sharing, instrument access, replication, co-supervision, or
   research fit. See [How indexing & buckets work](indexing.md#how-anagram-organizes-indexed-files-4-buckets)
   for how files are sorted.
2. Your app seals your approved pack to the matching enclave's key and
   sends fixed-size messages through your community node. Your node cannot read
   them.
3. The enclave compares researchers across all participating nodes along three
   complementary tracks—capability bridges (needs matched with offers),
   complementary subproblems in the same area, and negative-result bridges—and
   sends proposals showing only the match type and your own approved
   statements, never the other person's identity.
4. You answer **yes**, **not now**, or **no**. If both people answer **yes**,
   each receives the other's contact card (name, affiliation, and how to reach
   them).

## Adaptive local indexing lenses

Anagram adapts how your local profile lens weighs recency, fills offer/need
slots, and frames offers vs. needs based on the role you pick in onboarding or
**Account → Edit profile**. This choice stays strictly on your computer—every
member still produces the same fixed-size sealed `anagram.pack.v2` message in
the same anonymity set.

| Setting | Researcher *(default)* | Program director | Field strategist |
| --- | --- | --- | --- |
| Active half-life | `90d` | `60d` | `45d` |
| Durable half-life (`tacit_skill`, `working_asset`, `published_record`) | `365d` | `240d` | `240d` |
| Active recency window | `180d` | `120d` | `90d` |
| Evergreen floor on `plan_or_thesis` / `synthesis_draft` offers | `0.35` *(all offers)* | `0.0` *(old theses/RFPs fade)* | `0.0` *(old tiling branches fade)* |
| Evergreen floor on `working_asset` / `published_record` offers and `tacit_skill` / `negative_result` | `0.35` | `0.35` | `0.35` |
| Active / evergreen offer & need slots | `5` / `5` | `7` / `3` | `8` / `2` |
| Recent-item LLM triage quota | `50%` | `75%` | `80%` |
| Trajectory horizon | `8` completed quarters | `4` quarters *(incl. active)* | `4` quarters *(incl. active)* |
| Weekly time-decay ambient tick | Off | On *(ISO week)* | On *(ISO week)* |
| Strictly-guarded pivot suppression (`superseded`) | Off | On *(`plan_or_thesis` / `synthesis_draft` only, newer date, cos ≥ `0.85`)* | On *(`plan_or_thesis` / `synthesis_draft` only, newer date, cos ≥ `0.85`)* |

- **Role switches are non-blocking:** In manual mode, Network matching shows a
  subtle banner prompting you to refresh your draft with your new lens. If you
  have opted into ambient mode, Anagram automatically schedules a coalesced
  background refresh.
- **Funder-safe confidentiality:** Program directors and field strategists also
  get automatic incoming-submission confidential screening; see
  [Onboarding roles and funder-safe confidential screening](indexing.md#onboarding-roles-and-funder-safe-confidential-screening).

## Default rules

The matching enclave enforces these defaults to keep proposals focused, private,
and resistant to spam:

- **Weekly proposal cap:** You receive at most **3 proposals a week** by
  default. You can adjust your cap from **1 to 10** per week in the app.
- **21-day answer window:** You have **21 days** to respond to a proposal before
  it expires.
- **365-day cooldown per match type:** Answering **"no"** prevents the enclave
  from proposing the same pair again for **that match type** for **365 days**.
  The same pair can still be matched for a different match type.
- **Anti-sybil node quota:** Any single community node can generate at most
  **1 proposal per 50 of its matching members every 4 weeks** (minimum 1) toward
  you. This cap limits a malicious node that creates fake members to flood
  proposals.
- **Private answers:** Your answer is never disclosed unless both sides say yes.
  The other person sees the exact same outcome for **"no"**, **"not now"**, and
  **no answer**.

## Privacy status and specifications

- Today, matching runs only in a `simulated` development profile without
  hardware confidentiality. Read [enclave.md](enclave.md) before using matching
  for sensitive work.
- To see the matching flow end to end on your own computer in ~2 minutes, follow
  [demo.md](demo.md).
- For a system diagram of the app, community nodes, witnesses, and matching
  enclave, see [architecture.md](architecture.md).
- For the wire formats, scheduling, and queue rules, see
  [spec/matching.md](../spec/matching.md) and
  [spec/enclave-messages.md](../spec/enclave-messages.md).
