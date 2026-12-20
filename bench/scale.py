"""Throughput benchmark: scan a large synthetic model collection with `modelguard batch`.

    python -m bench.scale --n 5000 --workers 2

Builds N files from the benchmark corpus (legitimate and attack artifacts, as
raw bytes, never loaded). Most files are made unique by changing an inert
payload or appending zero bytes; a fraction are byte-identical copies to
exercise blob deduplication. Reports throughput and latency percentiles.
The corpus is synthetic: it measures speed and deduplication, not accuracy.
"""
from __future__ import annotations

import argparse
import io
import json
import zipfile
import random
import tempfile
from pathlib import Path

from bench.corpus import build
from modelguard import batch


def _vary_zip(data: bytes, rnd: random.Random) -> bytes:
    buf = io.BytesIO(data)
    with zipfile.ZipFile(buf, "a") as zf:
        zf.comment = str(rnd.random()).encode()
        size = rnd.choice([16 << 10, 256 << 10, 1 << 20])
        zf.writestr("archive/data/pad", rnd.randbytes(size), compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def make(out: Path, n: int, dupes: float, seed: int) -> dict[str, bool]:
    rnd = random.Random(seed)
    samples = build()
    labels: dict[str, bool] = {}
    prev: tuple[bytes, str] | None = None
    for i in range(n):
        if prev and rnd.random() < dupes:
            data, suffix = prev
        else:
            smp = rnd.choice(samples)
            data, suffix = smp.data, Path(smp.filename).suffix
            if suffix in (".pkl", ".pickle", ".joblib"):
                data = data + b"\x00" * (1 + i)  # trailing zero bytes are ignored by loaders and the scanner: unique hash, same opcodes
            elif data[:4] == b"PK\x03\x04":
                data = _vary_zip(data, rnd)  # torch/keras zips: new comment plus a weights-sized member
            # safetensors / npy stay byte-identical across copies, like re-uploaded shards
            labels[f"m{i:06d}{suffix}"] = smp.malicious
        name = f"m{i:06d}{suffix}"
        (out / name).write_bytes(data)
        prev = (data, suffix)
    return labels


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--dupes", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="modelguard-scale-") as tmp:
        root = Path(tmp) / "models"
        root.mkdir()
        make(root, a.n, a.dupes, a.seed)
        s = batch.run(root, Path(tmp) / "results.jsonl", a.workers)
    d = batch.summary_dict(s)
    print(json.dumps(d, indent=2) if a.json else
          f"{d['inputs']} files | {d['scanned']} scanned | {d['duplicates']} duplicates | {d['errors']} errors | "
          f"{d['files_per_second']} files/s | p50 {d['p50_ms']} ms | p99 {d['p99_ms']} ms | workers {d['workers']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
