#!/usr/bin/env python3
"""ots-calendar-toy: an OpenTimestamps-style local aggregation calendar.

Many file digests are collected into a pending batch; sealing the batch
builds one RFC 9162-style Merkle tree over them and records its root.
Each submitted item gets an inclusion proof: folding the proof's auth
path reproduces the calendar root, proving inclusion in that batch.

Stdlib only. See README.md for the construction spec and honest limits.
"""
import argparse
import hashlib
import hmac
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# --- hashing / Merkle tree (RFC 9162 style) ---------------------------------

def file_digest(path):
    """SHA-256 hex digest of a file's bytes."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def leaf_hash(digest_bytes):
    return hashlib.sha256(b"\x00" + digest_bytes).digest()

def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()

def _split(n):
    """Largest power of two strictly less than n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k

def _leaf_hashes(digests):
    return [leaf_hash(bytes.fromhex(d)) for d in digests]

def _mth(hashes):
    """Merkle Tree Hash of a non-empty list of leaf hashes."""
    if len(hashes) == 1:
        return hashes[0]
    k = _split(len(hashes))
    return _node(_mth(hashes[:k]), _mth(hashes[k:]))

def merkle_root(digests):
    """Calendar root (hex) for a non-empty list of digest hex strings."""
    if not digests:
        raise ValueError("cannot build a Merkle tree over zero leaves")
    return _mth(_leaf_hashes(digests)).hex()

def _auth_path(index, hashes):
    if len(hashes) == 1:
        return []
    k = _split(len(hashes))
    if index < k:
        return _auth_path(index, hashes[:k]) + [
            {"hash": _mth(hashes[k:]).hex(), "side": "right"}]
    return _auth_path(index - k, hashes[k:]) + [
        {"hash": _mth(hashes[:k]).hex(), "side": "left"}]

def _expected_sides(index, count):
    if count == 1:
        return []
    k = _split(count)
    if index < k:
        return _expected_sides(index, k) + ["right"]
    return _expected_sides(index - k, count - k) + ["left"]

def build_proof(digests, index, batch_id):
    hashes = _leaf_hashes(digests)
    return {
        "file_digest": digests[index],
        "leaf_index": index,
        "leaf_count": len(digests),
        "auth_path": _auth_path(index, hashes),
        "calendar_root": _mth(hashes).hex(),
        "batch_id": batch_id,
    }

def verify_proof(digest_hex, proof):
    """True iff `digest_hex` is proven included by `proof`.

    Checks the digest matches the proof, the auth path's length and
    sides are exactly those implied by leaf_index/leaf_count, and
    folding the path reproduces calendar_root.
    """
    try:
        digest = bytes.fromhex(digest_hex)
        root = bytes.fromhex(proof["calendar_root"])
        claimed = proof["file_digest"]
        index, count = proof["leaf_index"], proof["leaf_count"]
        path = proof["auth_path"]
        if len(digest) != 32 or len(root) != 32:
            return False
        if not isinstance(index, int) or not isinstance(count, int):
            return False
        if count < 1 or not 0 <= index < count:
            return False
        if not hmac.compare_digest(digest_hex.lower(), str(claimed).lower()):
            return False
        if [s["side"] for s in path] != _expected_sides(index, count):
            return False
        cur = leaf_hash(digest)
        for step in path:
            sibling = bytes.fromhex(step["hash"])
            if len(sibling) != 32:
                return False
            cur = _node(sibling, cur) if step["side"] == "left" else _node(cur, sibling)
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
    return hmac.compare_digest(cur, root)

# --- state file ---------------------------------------------------------------
# {"pending": [{"digest": hex, "name": str|None}, ...],
#  "batches": [{"batch_id": str, "root": hex, "leaves": [hex, ...],
#               "timestamp": iso8601-utc}, ...]}

def load_state(path):
    p = Path(path)
    if not p.exists():
        return {"pending": [], "batches": []}
    return json.loads(p.read_text())

def save_state(path, state):
    Path(path).write_text(json.dumps(state, indent=2) + "\n")

def submit(state_path, files=(), digests=()):
    """Append digests of `files` (and raw hex `digests`) to pending."""
    state = load_state(state_path)
    added = []
    for name in files:
        d = file_digest(name)
        state["pending"].append({"digest": d, "name": str(name)})
        added.append(d)
    for d in digests:
        raw = bytes.fromhex(d)  # raises ValueError on bad hex
        if len(raw) != 32:
            raise ValueError(f"digest must be 32 bytes (64 hex chars): {d!r}")
        state["pending"].append({"digest": d.lower(), "name": None})
        added.append(d.lower())
    save_state(state_path, state)
    return added

def seal(state_path, proofs_out=None):
    """Seal pending into a batch. Returns (batch, proofs list).

    Writes one proofs bundle file: `proofs-<batch_id>.json` next to the
    state file (or `proofs_out` if given), containing every proof.
    """
    state = load_state(state_path)
    if not state["pending"]:
        raise ValueError("empty batch: nothing pending to seal")
    digests = [e["digest"] for e in state["pending"]]
    batch_id = f"batch-{len(state['batches']) + 1:04d}"
    batch = {
        "batch_id": batch_id,
        "root": merkle_root(digests),
        "leaves": digests,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    proofs = []
    for i, entry in enumerate(state["pending"]):
        proof = build_proof(digests, i, batch_id)
        proof["name"] = entry.get("name")
        proofs.append(proof)
    state["batches"].append(batch)
    state["pending"] = []
    save_state(state_path, state)
    out = Path(proofs_out) if proofs_out else (
        Path(state_path).parent / f"proofs-{batch_id}.json")
    out.write_text(json.dumps({"batch_id": batch_id,
                               "calendar_root": batch["root"],
                               "proofs": proofs}, indent=2) + "\n")
    return batch, proofs, out

def load_proof(path, digest_hex):
    """Load a single proof object, or select by digest from a bundle."""
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict) and "file_digest" in data:
        return data
    proofs = data["proofs"] if isinstance(data, dict) else data
    for proof in proofs:
        if hmac.compare_digest(proof["file_digest"].lower(), digest_hex.lower()):
            return proof
    # No matching proof in the bundle: return the first so verification
    # fails on the digest check with a clear mismatch, not a crash.
    return proofs[0] if proofs else {}

# --- CLI ----------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ots_calendar.py",
        description="OpenTimestamps-style local aggregation calendar (toy).")
    ap.add_argument("--state", default="cal.json",
                    help="calendar state file (default: cal.json)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("submit", help="add files/digests to the pending batch")
    p.add_argument("files", nargs="*", help="files to digest and submit")
    p.add_argument("--digest", action="append", default=[],
                   metavar="HEX", help="raw SHA-256 digest (repeatable)")

    p = sub.add_parser("seal", help="seal the pending batch into one root")
    p.add_argument("--proofs-out", help="proofs bundle path "
                   "(default: proofs-<batch_id>.json next to the state file)")

    p = sub.add_parser("verify", help="verify a file/digest against a proof")
    p.add_argument("--proof", required=True, help="proof file or proofs bundle")
    p.add_argument("--digest", metavar="HEX", help="digest to verify")
    p.add_argument("file", nargs="?", help="file to digest and verify")

    args = ap.parse_args(argv)

    if args.cmd == "submit":
        if not args.files and not args.digest:
            ap.error("submit needs at least one FILE or --digest")
        try:
            added = submit(args.state, args.files, args.digest)
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        for d in added:
            print(f"submitted {d}")
        print(f"pending: {len(load_state(args.state)['pending'])}")
        return 0

    if args.cmd == "seal":
        try:
            batch, proofs, out = seal(args.state, args.proofs_out)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(f"sealed {batch['batch_id']}: "
              f"{len(proofs)} {'leaf' if len(proofs) == 1 else 'leaves'}")
        print(f"calendar_root {batch['root']}")
        print(f"timestamp {batch['timestamp']}")
        print(f"proofs written to {out}")
        return 0

    # verify (does not need the state file)
    if bool(args.digest) == bool(args.file):
        ap.error("verify needs exactly one of FILE or --digest HEX")
    try:
        digest = args.digest.lower() if args.digest else file_digest(args.file)
        if len(bytes.fromhex(digest)) != 32:
            raise ValueError("digest must be 32 bytes (64 hex chars)")
        proof = load_proof(args.proof, digest)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"FAIL: could not load proof/digest: {e}")
        return 1
    if verify_proof(digest, proof):
        print(f"OK: {digest} is included in {proof['batch_id']} "
              f"at leaf {proof['leaf_index']}/{proof['leaf_count']}; "
              f"calendar_root {proof['calendar_root']}")
        return 0
    print(f"FAIL: {digest} does not verify against proof "
          f"(batch {proof.get('batch_id')}, root {proof.get('calendar_root')})")
    return 1

if __name__ == "__main__":
    sys.exit(main())
