#!/usr/bin/env python3
"""Plain-assert tests for ots_calendar. Run: python3 test_ots_calendar.py"""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ots_calendar as ots

passed = 0

def check(cond, msg):
    global passed
    assert cond, msg
    passed += 1
    print(f"ok {passed}: {msg}")

def make_files(d, contents):
    files = []
    for i, c in enumerate(contents):
        p = Path(d) / f"file{i}.txt"
        p.write_bytes(c)
        files.append(str(p))
    return files

def seal_batch(d, contents):
    """Submit + seal in a fresh state; return (state, batch, proofs)."""
    state = Path(d) / "cal.json"
    files = make_files(d, contents)
    ots.submit(state, files)
    batch, proofs, _ = ots.seal(state)
    return state, files, batch, proofs

with tempfile.TemporaryDirectory() as d:
    # Batch of 5 files -> seal -> all 5 proofs verify.
    _, files, batch, proofs = seal_batch(
        d, [b"alpha", b"beta", b"gamma", b"delta", b"epsilon"])
    check(len(proofs) == 5, "batch of 5 yields 5 proofs")
    for f, p in zip(files, proofs):
        check(ots.verify_proof(ots.file_digest(f), p),
              f"5-batch: proof verifies for leaf {p['leaf_index']}")
    check(batch["root"] == proofs[0]["calendar_root"],
          "batch root matches proof calendar_root")
    check(batch["leaves"] == [p["file_digest"] for p in proofs],
          "batch leaves match proof digests in order")

with tempfile.TemporaryDirectory() as d:
    # Batch sizes 1, 2, 3, 7: every proof verifies.
    for n in (1, 2, 3, 7):
        sub = Path(d) / f"n{n}"
        sub.mkdir()
        _, files, _, proofs = seal_batch(
            str(sub), [f"content-{n}-{i}".encode() for i in range(n)])
        check(len(proofs) == n, f"size {n}: {n} proofs")
        for f, p in zip(files, proofs):
            check(ots.verify_proof(ots.file_digest(f), p),
                  f"size {n}: leaf {p['leaf_index']} verifies")

with tempfile.TemporaryDirectory() as d:
    # Single-file batch: root = leaf hash, empty auth path.
    _, files, batch, proofs = seal_batch(d, [b"only one"])
    digest = bytes.fromhex(ots.file_digest(files[0]))
    expected = hashlib.sha256(b"\x00" + digest).hexdigest()
    check(batch["root"] == expected, "single leaf: root == leaf hash")
    check(proofs[0]["auth_path"] == [], "single leaf: empty auth path")

with tempfile.TemporaryDirectory() as d:
    _, files, _, proofs = seal_batch(d, [b"a", b"b", b"c"])
    # Wrong file against a proof fails.
    check(not ots.verify_proof(ots.file_digest(files[1]), proofs[0]),
          "wrong file against a proof fails")
    # Tampered auth-path element fails.
    bad = copy.deepcopy(proofs[2])
    bad["auth_path"][0]["hash"] = hashlib.sha256(b"tampered").hexdigest()
    check(not ots.verify_proof(ots.file_digest(files[2]), bad),
          "tampered auth-path element fails")
    # Wrong leaf_index fails (index inconsistent with path / digest slot).
    bad = copy.deepcopy(proofs[0])
    bad["leaf_index"] = 1
    check(not ots.verify_proof(ots.file_digest(files[0]), bad),
          "proof presented with wrong leaf_index fails")
    bad = copy.deepcopy(proofs[2])
    bad["leaf_index"] = 0
    check(not ots.verify_proof(ots.file_digest(files[2]), bad),
          "wrong leaf_index (2 -> 0) fails")

with tempfile.TemporaryDirectory() as d:
    # Same file twice in one batch: two leaves, both verify, indices differ.
    f = Path(d) / "dup.txt"
    f.write_bytes(b"same content")
    state = Path(d) / "cal.json"
    ots.submit(state, [str(f), str(f)])
    _, proofs, _ = ots.seal(state)
    check(len(proofs) == 2, "duplicate submit yields 2 proofs")
    check(proofs[0]["leaf_index"] != proofs[1]["leaf_index"],
          "duplicate proofs have different indices")
    for p in proofs:
        check(ots.verify_proof(ots.file_digest(str(f)), p),
              f"duplicate leaf {p['leaf_index']} verifies")

with tempfile.TemporaryDirectory() as d:
    # Two separate batches: roots differ, cross-batch proof fails.
    state = Path(d) / "cal.json"
    f1 = make_files(d, [b"batch-one"])
    ots.submit(state, f1)
    b1, proofs1, _ = ots.seal(state)
    f2 = [str(Path(d) / "other.txt")]
    Path(f2[0]).write_bytes(b"batch-two")
    ots.submit(state, f2)
    b2, proofs2, _ = ots.seal(state)
    check(b1["root"] != b2["root"], "two batches have different roots")
    check(not ots.verify_proof(ots.file_digest(f1[0]), proofs2[0]),
          "batch-1 file against batch-2 proof fails")
    check(not ots.verify_proof(ots.file_digest(f2[0]), proofs1[0]),
          "batch-2 file against batch-1 proof fails")
    # A batch-1 proof re-labelled with batch-2's root also fails.
    bad = copy.deepcopy(proofs1[0])
    bad["calendar_root"] = b2["root"]
    bad["batch_id"] = b2["batch_id"]
    check(not ots.verify_proof(ots.file_digest(f1[0]), bad),
          "proof with another batch's root fails")

with tempfile.TemporaryDirectory() as d:
    # File modified after sealing -> verify fails (digest mismatch).
    _, files, _, proofs = seal_batch(d, [b"original"])
    Path(files[0]).write_bytes(b"modified!")
    check(not ots.verify_proof(ots.file_digest(files[0]), proofs[0]),
          "modified file after sealing fails verify")

with tempfile.TemporaryDirectory() as d:
    # Empty batch seal -> clear error.
    try:
        ots.seal(Path(d) / "cal.json")
        raised = False
    except ValueError as e:
        raised = "empty" in str(e)
    check(raised, "sealing an empty batch raises a clear error")

with tempfile.TemporaryDirectory() as d:
    # CLI end-to-end: submit, seal, verify (file, digest, and failures).
    files = make_files(d, [b"cli-1", b"cli-2", b"cli-3"])
    state = str(Path(d) / "cal.json")
    exe = [sys.executable, str(Path(__file__).parent / "ots_calendar.py"),
           "--state", state]
    r = subprocess.run(exe + ["submit"] + files, capture_output=True, text=True)
    check(r.returncode == 0, "CLI submit exits 0")
    r = subprocess.run(exe + ["seal"], capture_output=True, text=True)
    check(r.returncode == 0 and "calendar_root" in r.stdout, "CLI seal exits 0")
    bundle = Path(d) / "proofs-batch-0001.json"
    check(bundle.exists(), "CLI seal wrote proofs bundle")
    for f in files:
        r = subprocess.run(exe + ["verify", "--proof", str(bundle), f],
                           capture_output=True, text=True)
        check(r.returncode == 0 and r.stdout.startswith("OK"),
              f"CLI verify OK for {Path(f).name}")
    digest = ots.file_digest(files[0])
    r = subprocess.run(exe + ["verify", "--proof", str(bundle),
                              "--digest", digest],
                       capture_output=True, text=True)
    check(r.returncode == 0, "CLI verify by --digest exits 0")
    Path(files[0]).write_bytes(b"changed after seal")
    r = subprocess.run(exe + ["verify", "--proof", str(bundle), files[0]],
                       capture_output=True, text=True)
    check(r.returncode == 1 and r.stdout.startswith("FAIL"),
          "CLI verify of modified file exits 1 with FAIL")
    r = subprocess.run(exe + ["seal"], capture_output=True, text=True)
    check(r.returncode == 1 and "empty" in r.stderr,
          "CLI seal of empty batch exits 1 with clear error")
    # Bundle on disk round-trips through load_proof.
    proof = ots.load_proof(bundle, ots.file_digest(files[1]))
    check(json.loads(bundle.read_text())["proofs"][1] == proof,
          "load_proof selects the matching proof from a bundle")

print(f"\nAll {passed} checks passed.")
