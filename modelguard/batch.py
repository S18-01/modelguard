"""Scan large model collections concurrently, resumably and without loading anything.

    modelguard batch /mirror/models --workers 8 --out results.jsonl --resume

* Parsing pickles is pure Python and CPU-bound, so work runs in a process pool
  (threads would serialise on the GIL).
* Files are deduplicated by SHA-256: model hubs are full of identical shards
  re-uploaded under different names, and each unique blob is scanned once.
* Results stream to a JSON-lines file. With --resume, files whose path and
  SHA-256 are already recorded are skipped, so an interrupted crawl of a large
  mirror continues where it stopped instead of starting over.
* The summary reports throughput and p50/p95/p99 latency, so cost at scale is measured.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .formats import scan_file
from .scanner import MODEL_SUFFIXES


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def discover(root: str | Path) -> list[Path]:
    root = Path(root)
    if root.is_file():
        return [root]
    return [p for p in sorted(root.rglob("*"))
            if not p.is_symlink() and p.is_file() and ".git" not in p.parts and p.suffix.lower() in MODEL_SUFFIXES]


def _scan_worker(args: tuple[str, str, str]) -> dict:
    """Runs in a child process. Never raises: errors become records."""
    path, rel, mode = args
    t0 = time.perf_counter()
    try:
        r = scan_file(Path(path), rel, mode)
        rec = {"verdict": r.verdict, "format": r.format,
               "rules": sorted({f.rule for f in r.findings if f.severity != "info"})}
    except Exception as exc:  # malformed input must not kill a crawl
        rec = {"verdict": "error", "error": f"{type(exc).__name__}: {exc}"[:300]}
    rec["duration_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return rec


@dataclass
class Summary:
    inputs: int = 0
    scanned: int = 0
    duplicates: int = 0
    resumed: int = 0
    errors: int = 0
    verdicts: dict = field(default_factory=dict)
    workers: int = 0
    wall_seconds: float = 0.0
    files_per_second: float = 0.0
    p50_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    i = max(0, min(len(s) - 1, int(len(s) * p + 0.999999) - 1))
    return s[i]


def load_done(out: Path) -> dict[tuple[str, str], dict]:
    done: dict[tuple[str, str], dict] = {}
    if out.exists():
        for line in out.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                # scanned files and recorded duplicates are done; errors are retried
                if "duplicate_of" in r or r.get("verdict") not in (None, "error"):
                    done[(r["path"], r["sha256"])] = r
    return done


def run(root: str | Path, out: str | Path, workers: int | None = None, mode: str = "allowlist",
        resume: bool = False) -> Summary:
    root, out = Path(root), Path(out)
    files = discover(root)
    base = root if root.is_dir() else root.parent
    workers = workers or os.cpu_count() or 1
    summary = Summary(inputs=len(files), workers=workers)
    done = load_done(out) if resume else {}
    t0 = time.perf_counter()
    latencies: list[float] = []

    jobs: list[tuple[str, str, str]] = []
    first_by_hash: dict[str, str] = {}
    records_pre: list[dict] = []
    for p in files:
        rel = p.relative_to(base).as_posix()
        digest = sha256_file(p)
        if (rel, digest) in done:
            summary.resumed += 1
            first_by_hash.setdefault(digest, rel)
            continue
        if digest in first_by_hash:
            records_pre.append({"path": rel, "sha256": digest, "duplicate_of": first_by_hash[digest]})
            summary.duplicates += 1
            continue
        first_by_hash[digest] = rel
        jobs.append((str(p), rel, mode, digest))  # type: ignore[arg-type]

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("a" if resume else "w") as fh:
        for rec in records_pre:
            fh.write(json.dumps(rec) + "\n")
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futs = {pool.submit(_scan_worker, j[:3]): j for j in jobs}
            for fut in as_completed(futs):
                path, rel, _, digest = futs[fut]
                rec = {"path": rel, "sha256": digest, **fut.result()}
                fh.write(json.dumps(rec) + "\n")
                fh.flush()  # a crash loses at most the in-flight files
                if rec["verdict"] == "error":
                    summary.errors += 1
                else:
                    summary.scanned += 1
                    latencies.append(rec["duration_ms"])
                    summary.verdicts[rec["verdict"]] = summary.verdicts.get(rec["verdict"], 0) + 1

    summary.wall_seconds = round(time.perf_counter() - t0, 3)
    if summary.wall_seconds:
        summary.files_per_second = round(summary.scanned / summary.wall_seconds, 1)
    summary.p50_ms, summary.p95_ms, summary.p99_ms = (_pct(latencies, q) for q in (.50, .95, .99))
    return summary


def summary_dict(s: Summary) -> dict:
    return asdict(s)
