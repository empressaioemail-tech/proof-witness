# proof-witness

An independent public record of Empressa Proof's signed checkpoints.

Every minute the Empressa Proof server signs a **checkpoint** of its hash chain:
the chain's head after every call, close and cancel it has accepted so far.
Every 5 minutes this repository's GitHub Action fetches the newest checkpoint and:

1. checks its Ed25519 signature against the published key
   (`https://empressa.pro/.well-known/empressa-proof-key.json`);
2. checks that it **extends** the last checkpoint stored here: every checkpoint in
   between is signed and links to the one before it (`prev_checkpoint_hash`), and
   the chain entries in between (`/v1/public/chain`) fold from the old chain head
   to the new one;
3. appends it to `checkpoints.jsonl` and commits.

GitHub's commit history is outside Empressa's control. If Empressa ever rewrote
its chain, the next run would fail its checks instead of committing, and every
earlier commit here would still show the original checkpoints.

## What a checkpoint is

```json
{"seq": 81204, "published_at": "2026-12-07T14:32:02Z", "prev_checkpoint_hash": "...",
 "chain_head": "...", "chain_length": 51234, "calls_in_window": 3, "key_id": "...",
 "alg": "Ed25519", "signature": "<base64>", "checkpoint_hash": "..."}
```

* **Signed bytes:** UTF-8 JSON of exactly `calls_in_window, chain_head, chain_length,
  key_id, prev_checkpoint_hash, published_at, seq`, keys sorted, no whitespace
  (Python: `json.dumps(d, sort_keys=True, separators=(",", ":"))`).
* `signature` = Ed25519 over the signed bytes (base64); `checkpoint_hash` = sha256 of the signed bytes.
* `key_id` = first 16 hex digits of sha256 of the raw 32-byte public key.
* Chain link: `head_n = sha256(0x03 || head_{n-1} || entry_hash_n)`, genesis head = 32 zero bytes.

## Setup (this repository)

The workflow is `.github/workflows/witness.yml` (cron `*/5 * * * *`, commits with the
default `GITHUB_TOKEN`, `permissions: contents: write`). The server defaults to
`https://empressa.pro`; set the repository variable `PROOF_BASE_URL` to point it
elsewhere. `checkpoints.jsonl` is created by the first run. A failed check fails the
run and commits nothing. GitHub may delay or skip scheduled runs under load; gaps
between commits are fine, because each run checks everything since the last one.

## Run your own witness

`witness.py` here is the full version. The core fits in 20 lines (`pip install cryptography requests`):

```python
import base64, hashlib, json, pathlib, requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
BASE, OUT = "https://empressa.pro", pathlib.Path("checkpoints.jsonl")
data = lambda path: (lambda b: b.get("layers", {}).get("result", {}).get("data", b))(requests.get(BASE + path, timeout=30).json())
keys = {k["key_id"]: k["public_key_b64"] for k in data("/.well-known/empressa-proof-key.json")["keys"]}
cp = data("/v1/public/checkpoints/latest")
F = ("calls_in_window", "chain_head", "chain_length", "key_id", "prev_checkpoint_hash", "published_at", "seq")
msg = json.dumps({k: cp[k] for k in F}, sort_keys=True, separators=(",", ":")).encode()
Ed25519PublicKey.from_public_bytes(base64.b64decode(keys[cp["key_id"]])).verify(base64.b64decode(cp["signature"]), msg)
assert hashlib.sha256(msg).hexdigest() == cp["checkpoint_hash"]
lines = OUT.read_text().splitlines() if OUT.exists() else []
if lines:
    old = json.loads(lines[-1]); head, n = old["chain_head"], old["chain_length"]
    for e in data(f"/v1/public/chain?from={old['seq']}&to={cp['seq']}").get("entries", []):
        head, n = hashlib.sha256(b"\x03" + bytes.fromhex(head) + bytes.fromhex(e["entry_hash"])).hexdigest(), n + 1
    assert (head, n) == (cp["chain_head"], cp["chain_length"]), "does NOT extend the stored checkpoint"
OUT.open("a").write(json.dumps(cp, sort_keys=True) + "\n")
print("witnessed checkpoint", cp["seq"])
```

Run it from cron every few minutes and keep the file somewhere Empressa can't edit.
The chain range endpoint returns at most 5000 entries per request; `witness.py`
splits longer gaps at intermediate checkpoints.
