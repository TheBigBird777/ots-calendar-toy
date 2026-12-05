# ots-calendar-toy

An OpenTimestamps-style **local aggregation calendar**, in stdlib-only
Python. It demonstrates the core aggregation idea behind
[OpenTimestamps](https://opentimestamps.org/): instead of timestamping
every document separately, a calendar collects **many digests into one
batch**, builds **one Merkle tree** over them, and publishes a single
**calendar root**. Anyone with a document and its inclusion proof can
show the document's digest was in that batch — by recomputing the root
from the proof alone.

## How it works

1. `submit` computes the SHA-256 digest of each file (or accepts raw
   digests) and appends them as leaves to the pending batch in a JSON
   state file.
2. `seal` builds one Merkle tree over all pending digests, records the
   sealed batch `{batch_id, root, leaves, timestamp}` in the state
   file, clears pending, and writes a **proofs bundle**:
   `proofs-<batch_id>.json` next to the state file. (This is the one
   proof format this toy uses — a single bundle per batch, rather than
   one file per document, so duplicate names and digest-only
   submissions cannot collide.)
3. `verify` recomputes a file's digest (or takes `--digest`), loads the
   matching proof from a bundle (or a single-proof file), and checks
   that folding the proof's auth path reproduces the calendar root.

Each proof looks like:

```json
{
  "file_digest": "<sha256 hex of the file>",
  "leaf_index": 2,
  "leaf_count": 5,
  "auth_path": [{"hash": "<hex>", "side": "left"}, {"hash": "<hex>", "side": "right"}],
  "calendar_root": "<hex>",
  "batch_id": "batch-0001",
  "name": "notes.txt"
}
```

`side` says where the sibling subtree root sits relative to the node
being folded. Verification also checks that the path's length and sides
are exactly those implied by `leaf_index` / `leaf_count`, and compares
the recomputed root with `hmac.compare_digest` — so a proof replayed at
the wrong index, with a tampered path element, or against another
batch's root fails.

State file format:

```json
{
  "pending": [{"digest": "<hex>", "name": "notes.txt"}],
  "batches": [{"batch_id": "batch-0001", "root": "<hex>",
               "leaves": ["<hex>", "..."], "timestamp": "2026-01-01T00:00:00Z"}]
}
```

## Merkle construction (exact spec)

RFC 9162 style, over the submitted SHA-256 digests:

- **Leaf hash:** `SHA256(0x00 || digest)` — the digest is the raw
  32-byte SHA-256 of the file's contents.
- **Interior node:** `SHA256(0x01 || left || right)`.
- **Split rule:** for `n > 1` leaves, split at `k`, the largest power
  of two strictly less than `n`; the root is
  `node(root(leaves[0:k]), root(leaves[k:n]))`, recursively.
  **There is no duplicate-last padding** — odd leaf counts are handled
  by the uneven split, never by copying a leaf.
- **Single leaf:** the root is the leaf hash itself; the auth path is
  empty.
- **Auth path (inclusion proof):** the sibling subtree root at each
  level of the recursion, leaf level first — exactly the RFC 9162
  inclusion-proof shape, with an explicit `side` per element.

Submitting the same file twice is allowed: it occupies two leaves, and
each of its two proofs (with different `leaf_index` values) verifies.

## Usage

```bash
# start a calendar and submit some files
python3 ots_calendar.py --state cal.json submit report.pdf notes.txt photo.jpg

# raw digests can be submitted too (repeatable)
python3 ots_calendar.py --state cal.json submit --digest 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08

# seal the pending batch into one calendar root + proofs bundle
python3 ots_calendar.py --state cal.json seal
# sealed batch-0001: 4 leaves
# calendar_root 3b7f...c41a
# proofs written to proofs-batch-0001.json

# verify a file against the bundle (the matching proof is selected)
python3 ots_calendar.py --state cal.json verify --proof proofs-batch-0001.json report.pdf
# OK: 5d41402a... is included in batch-0001 at leaf 0/4; calendar_root 3b7f...c41a

# or verify a digest directly (no file needed)
python3 ots_calendar.py verify --proof proofs-batch-0001.json --digest 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

`verify` exits `0` on success and `1` with a `FAIL:` message otherwise
(wrong file, modified file, tampered proof, wrong batch). Sealing an
empty batch is a clear error. `verify` does not need the state file —
the proof and the root in it are self-contained.

## Tests

```bash
python3 test_ots_calendar.py   # plain asserts, no pytest needed
```

Covers batch sizes 1, 2, 3, 5, 7 (every proof verifies), duplicate
submission, wrong/tampered/wrong-index proofs, cross-batch proofs,
files modified after sealing, empty-batch sealing, and a CLI
end-to-end run.

## Honest limits

**This is a local demonstration — the calendar root is only as
trustworthy as whoever keeps it; real timestamping needs an outside
anchor you cannot rewrite (RFC 3161 timestamp authority, or
OpenTimestamps anchoring into the Bitcoin blockchain). A local root
proves inclusion in the batch, not that the batch existed at the
claimed time.**

Whoever holds the state file can rewrite history: change a leaf,
rebuild the tree, and every "proof" still verifies against the new
root. The timestamp in a batch is just a string the calendar operator
wrote. What this toy *does* prove — soundly — is the cryptography of
aggregation: given a root you already trust, a short proof ties one
digest to that root. Getting a root you can trust is the part that
requires an external, append-only anchor, and that part is
deliberately out of scope here.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
