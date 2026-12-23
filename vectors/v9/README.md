# Pakt golden vectors (vector_set v9, M3-S3 rekey)

Run from the repository root:

```
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- gen vectors/v9
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v9
python tools/verify_vectors_v9.py vectors/v9
```

V9.00 covers a plaintext append. V9.01 contains three generations: a password,
two recipients, then one recipient. V9.02 is the same chain with all historical
slot bytes zeroed in the output. V9.03 and V9.04 cover re-signing with a different
signer and explicitly dropping the new generation's signature. V9.05 preserves
FEC, parity bricks and their authentication. V9.06 records parameter, wrong
credential and deep-ancestor rejection cases (format code and CLI exit status
are separate; `E_ARG` is `0x14` and exits with status 2).

All credentials, salts, keys and wrapping randomness are public test fixtures.
The generator verifies the real randomized recipient output before canonicalizing
only the new recipient slots and their dependent metadata for reproducibility.
Zeroing is output-only, is not physical erasure and cannot prevent rollback.
