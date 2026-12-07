#!/usr/bin/env python3
"""Empressa Proof witness (PROOF_SHORT_TERM_WDLL §3.3, ST-14).

Fetches the newest signed checkpoint, verifies it, checks that it EXTENDS the
last checkpoint this witness stored, and appends it as one JSON line to
``checkpoints.jsonl``. Any failed check exits non-zero and writes nothing, so a
rewrite of history shows up as a failed run (and is never papered over).

Checks, in order:
1. The Ed25519 signature verifies with the published key for ``key_id``
   (``/.well-known/empressa-proof-key.json``), and ``checkpoint_hash`` =
   sha256(signed bytes).
2. Every checkpoint after the stored one is signed and links to the one before
   it through ``prev_checkpoint_hash``; ``seq`` has no gaps.
3. The chain entries between the stored checkpoint and the new one
   (``/v1/public/chain``) fold from the stored ``chain_head`` to the new one:
   head_n = sha256(0x03 || head_{n-1} || entry_hash_n).

Signed bytes: UTF-8 JSON of {calls_in_window, chain_head, chain_length, key_id,
prev_checkpoint_hash, published_at, seq}, keys sorted, separators "," ":".

Usage: python witness.py [--base-url https://empressa.pro] [--out checkpoints.jsonl]
Needs: Python 3.9+, ``pip install cryptography``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SIGNED_FIELDS = ("calls_in_window", "chain_head", "chain_length", "key_id", "prev_checkpoint_hash",
                 "published_at", "seq")
GENESIS = "00" * 32
CHAIN_RANGE_MAX = 5000


class WitnessError(Exception):
    pass


def get_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "proof-witness/1", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 -- https URL from config
        body = json.loads(r.read().decode("utf-8"))
    # /v1/public/* answers wrap their data in an envelope; the well-known doc does not.
    return body.get("layers", {}).get("result", {}).get("data", body) if isinstance(body, dict) else body


def signed_bytes(cp: dict) -> bytes:
    return json.dumps({k: cp[k] for k in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def verify_checkpoint(cp: dict, keys: dict[str, str]) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    msg = signed_bytes(cp)
    if hashlib.sha256(msg).hexdigest() != cp.get("checkpoint_hash"):
        raise WitnessError(f"checkpoint #{cp.get('seq')}: checkpoint_hash does not match its signed bytes")
    pub = keys.get(cp["key_id"])
    if pub is None:
        raise WitnessError(f"checkpoint #{cp['seq']}: key {cp['key_id']} is not published")
    raw = base64.b64decode(pub)
    if hashlib.sha256(raw).hexdigest()[:16] != cp["key_id"]:
        raise WitnessError(f"published key does not match key_id {cp['key_id']}")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(cp["signature"]), msg)
    except InvalidSignature as exc:
        raise WitnessError(f"checkpoint #{cp['seq']}: signature does NOT verify") from exc


def link(head: str, entry_hash: str) -> str:
    return hashlib.sha256(b"\x03" + bytes.fromhex(head) + bytes.fromhex(entry_hash)).hexdigest()


def fold(base: str, a: dict, b: dict) -> None:
    """Chain entries from checkpoint a to checkpoint b must fold a.chain_head -> b.chain_head."""
    data = get_json(f"{base}/v1/public/chain?from={a['seq']}&to={b['seq']}")
    head, n = a["chain_head"], a["chain_length"]
    for e in data.get("entries", []):
        n += 1
        if e["position"] != n:
            raise WitnessError(f"chain position gap at {n}")
        head = link(head, e["entry_hash"])
        if e.get("chain_head") not in (None, head):
            raise WitnessError(f"chain head mismatch at position {n}")
    if n != b["chain_length"] or head != b["chain_head"]:
        raise WitnessError(f"checkpoint #{b['seq']} does not extend #{a['seq']} (chain fold mismatch)")


def checkpoints_after(base: str, since: int, upto: int) -> list[dict]:
    out: list[dict] = []
    while since < upto:
        page = get_json(f"{base}/v1/public/checkpoints?since={since}&limit=1000").get("checkpoints", [])
        if not page:
            break
        out.extend(c for c in page if c["seq"] <= upto)
        since = page[-1]["seq"]
    return out


def last_line(path: Path) -> dict | None:
    if not path.exists():
        return None
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else None


def run(base: str, out: Path) -> str:
    base = base.rstrip("/")
    keys = {k["key_id"]: k["public_key_b64"] for k in get_json(f"{base}/.well-known/empressa-proof-key.json")["keys"]}
    latest = get_json(f"{base}/v1/public/checkpoints/latest")
    verify_checkpoint(latest, keys)
    prev = last_line(out)
    if prev is not None:
        if latest["seq"] < prev["seq"]:
            raise WitnessError(f"server's latest #{latest['seq']} is BEHIND the stored #{prev['seq']}")
        if latest["seq"] == prev["seq"]:
            if latest["checkpoint_hash"] != prev["checkpoint_hash"]:
                raise WitnessError(f"checkpoint #{prev['seq']} CHANGED since it was witnessed")
            return f"no new checkpoint (#{latest['seq']})"
        # Every checkpoint in between: signed, linked, gap-free.
        between = checkpoints_after(base, prev["seq"], latest["seq"])
        a = prev
        anchor = prev
        for cp in between:
            verify_checkpoint(cp, keys)
            if cp["seq"] != a["seq"] + 1 or cp["prev_checkpoint_hash"] != a["checkpoint_hash"]:
                raise WitnessError(f"checkpoint #{cp['seq']} does not link to #{a['seq']}")
            # Fold chain entries in bounded ranges (the server caps one response).
            if cp["chain_length"] - anchor["chain_length"] > CHAIN_RANGE_MAX and a is not anchor:
                fold(base, anchor, a)
                anchor = a
            a = cp
        if a["seq"] != latest["seq"] or a["checkpoint_hash"] != latest["checkpoint_hash"]:
            raise WitnessError("checkpoint list does not end at the latest checkpoint")
        if a is not anchor:
            fold(base, anchor, a)
    line = {**latest, "witnessed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verified_from_seq": prev["seq"] if prev else None}
    with out.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, sort_keys=True, separators=(",", ":")) + "\n")
    return f"witnessed checkpoint #{latest['seq']}" + (f" (extends #{prev['seq']})" if prev else " (first)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Empressa Proof checkpoint witness")
    ap.add_argument("--base-url", default="https://empressa.pro")
    ap.add_argument("--out", default="checkpoints.jsonl")
    a = ap.parse_args(argv)
    try:
        print(run(a.base_url, Path(a.out)))
        return 0
    except WitnessError as exc:
        print(f"WITNESS CHECK FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
