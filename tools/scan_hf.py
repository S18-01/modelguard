"""Scan Hugging Face models for unsafe pickle-based weights at scale, without loading them.

    python tools/scan_hf.py --sort downloads --limit 1000 --workers 8 --out results/hf_top1000.jsonl
    python tools/scan_hf.py --sort lastModified --limit 5000 --workers 8 --out results/hf_recent.jsonl --resume

For each model it lists the repository files with their sizes and LFS SHA-256
(`?blobs=true`), downloads only pickle-capable artifacts under a size cap,
verifies each download against the Hub's published SHA-256, scans it, deletes
it, and appends one JSON line per model.

Scale features:
  * --workers: models are processed concurrently (network-bound, so threads)
  * --resume: models already in the output file are skipped, so a long crawl survives interruption
  * blob dedupe: identical files (same LFS SHA-256) across models are scanned once
  * a per-run summary with throughput and verdict counts

SAFETY: files are read as bytes and never loaded. Still, run this in a
disposable VM or container: you are downloading files that may be malicious,
and endpoint protection on a normal workstation will (rightly) interfere.

Responsible disclosure: if a model is flagged "unsafe", inspect the findings
manually, then report it through the model page's "Report" option or to the
Hugging Face security team before publishing anything about it.

Set HF_TOKEN for higher rate limits.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from modelguard.formats import scan_file  # noqa: E402

API = "https://huggingface.co/api"
HUB = "https://huggingface.co"
RISKY = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".joblib", ".npy", ".npz", ".keras", ".h5")


def _request(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "modelguard-research"})
    if os.environ.get("HF_TOKEN"):
        req.add_header("Authorization", f"Bearer {os.environ['HF_TOKEN']}")
    return urllib.request.urlopen(req, timeout=60)


def get_json(url: str):
    for attempt in range(4):  # back off on rate limits and transient errors
        try:
            with _request(url) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503) and attempt < 3:
                time.sleep(2 ** attempt * 2)
                continue
            raise


def download(url: str, dest: Path, max_bytes: int, want_sha256: str | None) -> None:
    h = hashlib.sha256()
    total = 0
    with _request(url) as resp, dest.open("wb") as fh:
        while chunk := resp.read(1 << 20):
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("file exceeds size cap")
            h.update(chunk)
            fh.write(chunk)
    if want_sha256 and h.hexdigest() != want_sha256:
        dest.unlink(missing_ok=True)
        raise ValueError("download does not match the Hub's published SHA-256")


def list_models(sort: str, limit: int) -> list[str]:
    q = urllib.parse.urlencode({"sort": sort, "direction": -1, "limit": limit})
    return [m["id"] for m in get_json(f"{API}/models?{q}")]


class BlobCache:
    """Scan each unique LFS blob once across all models."""
    def __init__(self):
        self._lock = threading.Lock()
        self._seen: dict[str, dict] = {}
        self.hits = 0

    def get(self, sha: str | None):
        if not sha:
            return None
        with self._lock:
            r = self._seen.get(sha)
            if r is not None:
                self.hits += 1
            return r

    def put(self, sha: str | None, rec: dict) -> None:
        if sha:
            with self._lock:
                self._seen[sha] = rec


def scan_model(model_id: str, max_mb: int, cache: BlobCache) -> dict:
    info = get_json(f"{API}/models/{urllib.parse.quote(model_id, safe='/')}?blobs=true")
    sibs = info.get("siblings", [])
    files = [s["rfilename"] for s in sibs]
    out = {"model": model_id, "files": len(files), "has_safetensors": any(f.endswith(".safetensors") for f in files),
           "risky_files": [], "results": []}
    with tempfile.TemporaryDirectory(prefix="modelguard-hf-") as tmp:
        for s in sibs:
            f = s["rfilename"]
            if not f.lower().endswith(RISKY):
                continue
            out["risky_files"].append(f)
            lfs = s.get("lfs") or {}
            sha, size = lfs.get("sha256"), s.get("size") or lfs.get("size") or 0
            if size and size > max_mb << 20:
                out["results"].append({"file": f, "verdict": "skipped", "reason": f"{size >> 20} MB over cap"})
                continue
            cached = cache.get(sha)
            if cached is not None:
                out["results"].append({**cached, "file": f, "cached": True})
                continue
            local = Path(tmp) / "blob"
            url = f"{HUB}/{model_id}/resolve/main/{urllib.parse.quote(f)}"
            try:
                download(url, local, max_mb << 20, sha)
            except Exception as exc:  # gated repo, oversize, network, digest mismatch
                out["results"].append({"file": f, "verdict": "skipped", "reason": str(exc)[:160]})
                continue
            r = scan_file(local, f)
            rec = {"file": f, "sha256": sha, "verdict": r.verdict, "format": r.format,
                   "findings": [{"rule": x.rule, "severity": x.severity, "message": x.message}
                                for x in r.findings if x.severity != "info"]}
            cache.put(sha, rec)
            out["results"].append(rec)
            local.unlink(missing_ok=True)
    verdicts = {r["verdict"] for r in out["results"]}
    out["verdict"] = next((v for v in ("unsafe", "review", "safe") if v in verdicts),
                          "no-risky-files" if not out["risky_files"] else "skipped")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sort", default="downloads", choices=["downloads", "likes", "lastModified", "createdAt", "trendingScore"])
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--max-mb", type=int, default=2048, help="skip files larger than this")
    ap.add_argument("--out", default="results/hf_scan.jsonl")
    ap.add_argument("--resume", action="store_true")
    a = ap.parse_args()

    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if a.resume and out.exists():
        done = {json.loads(l)["model"] for l in out.read_text().splitlines() if l.strip()}
    models = [m for m in list_models(a.sort, a.limit) if m not in done]
    print(f"{len(models)} models to scan ({len(done)} already done)", flush=True)

    cache, counts, t0, lock = BlobCache(), {}, time.time(), threading.Lock()
    with out.open("a" if a.resume else "w") as fh, ThreadPoolExecutor(max_workers=a.workers) as pool:
        futs = {pool.submit(scan_model, m, a.max_mb, cache): m for m in models}
        for i, fut in enumerate(as_completed(futs), 1):
            mid = futs[fut]
            try:
                r = fut.result()
            except Exception as exc:
                r = {"model": mid, "verdict": "error", "error": str(exc)[:200]}
            with lock:
                fh.write(json.dumps(r) + "\n")
                fh.flush()
                counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
            print(f"[{i}/{len(models)}] {r['verdict']:15} {mid}", flush=True)

    dt = time.time() - t0
    print(json.dumps({"models": len(models), "seconds": round(dt, 1), "models_per_minute": round(len(models) / dt * 60, 1) if dt else 0,
                      "verdicts": counts, "blob_cache_hits": cache.hits}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
