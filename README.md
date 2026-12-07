# Empressa Proof witness

An independent, public copy of Empressa Proof's signed checkpoints.

Every minute, https://empressa.pro publishes a checkpoint: a signed summary of its whole call log so far. This repository saves the newest one every 5 minutes. Once a checkpoint is saved here, Empressa can't quietly rewrite the calls it covers without contradicting this copy. GitHub's commit history is not under Empressa's control.

- Checkpoints: `checkpoints.jsonl`, one line per saved checkpoint.
- Public key: https://empressa.pro/.well-known/empressa-proof-key.json
- How grading uses checkpoints: a call is graded only on prices after the checkpoint that contains it.

Anyone can run their own witness. A short script will be added here.

Status: the witness workflow is added once checkpoints go live on empressa.pro.
