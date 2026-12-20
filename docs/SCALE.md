# ModelGuard at scale

| Capability | Command | Why it matters |
|---|---|---|
| Concurrent batch scanning | `modelguard batch DIR --workers N --out results.jsonl` | Process pool (pickle parsing is CPU-bound, threads would serialise on the GIL); results streamed and flushed per file |
| Blob deduplication | automatic | Hubs are full of identical shards re-uploaded under new names; each unique SHA-256 is scanned once |
| Resumable crawls | `--resume` | Files already recorded (same path and SHA-256) are skipped; errors are retried |
| Hugging Face crawler | `tools/scan_hf.py --workers 8 --resume` | Concurrent, verifies every download against the Hub's LFS SHA-256, skips oversize files before downloading, dedupes blobs across repos, backs off on rate limits |
| Signed scan attestation | `modelguard attest DIR` | In-toto predicate (`https://github.com/S18-01/modelguard/predicate/scan/v1`) for `cosign attest`; fails closed on review, errors or an empty directory |
| OpenSSF Model Signing interop | `modelguard oms DIR`, and the gate | Reads an OMS signature (`model.sig`), cross-checks its per-file digests against disk; the gate accepts it as integrity evidence instead of, or alongside, ModelGuard's manifest |
| Reusable GitHub Action | `uses: S18-01/modelguard@main` | Any repo can scan, gate and attest models in CI with annotations on the offending file |
| pre-commit hook | `.pre-commit-hooks.yaml` | Blocks a pickle-based model before it is ever committed |

## Throughput (synthetic, measured)

`python -m bench.scale --n 5000 --workers 2` on a 2-vCPU Linux VM:

| Files | Unique scanned | Duplicates | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| 5,000 | 3,459 | 1,541 | ~3,900 files/s | 0.05 ms | 0.16 ms | 0.33 ms |

The artifacts are small (pickles of a few KB, PyTorch/Keras zips padded to
16 KB–1 MB). ModelGuard reads only pickle members and safetensors headers, so
for multi-gigabyte checkpoints the cost is dominated by SHA-256 hashing, which
runs at disk speed. CI re-runs this benchmark on every push.

## What OMS interop does and does not do

It extracts per-file digests from the in-toto statement inside the Sigstore
bundle and compares them with the files on disk. It does **not** verify the
signature or the signer identity: run `model_signing verify` for that.
Unknown hashing schemes (for example sharded hashing) are reported as
"review", never as a pass. The parser follows the published OMS layout and
reads field names tolerantly because the format is new; it has been tested
against bundles constructed to that layout, not yet against files produced by
the `model_signing` tool itself.

## Real-world crawl

Run in a disposable VM (you are downloading files that may be malicious):

```bash
python tools/scan_hf.py --sort downloads --limit 1000 --workers 8 --out results/hf_top1000.jsonl --resume
```

Report anything flagged "unsafe" to the model owner or Hugging Face before publishing.
