"""Scan Hugging Face models for unsafe pickle-based weights, without loading them.

    python tools/scan_hf.py --sort downloads --limit 200 --out results/hf_top200.json
    python tools/scan_hf.py --sort lastModified --limit 500 --out results/hf_recent.json

For each model it lists the repository files, downloads only pickle-capable
artifacts (.bin .pt .pth .pkl .ckpt .joblib .npy .keras .h5) up to a size cap
into a temporary directory, scans them, deletes them, and records the verdict.

SAFETY: files are read as bytes and never loaded. Still, run this in a
disposable VM or container: you are downloading files that may be malicious.

Responsible disclosure: if a model is flagged "unsafe", inspect the findings
manually, then report it through the model page's "Report" option or to the
Hugging Face security team before publishing anything about it.

Set HF_TOKEN for higher rate limits. The API endpoints used here are the public
Hub API; check https://huggingface.co/docs/hub/api if a request starts failing.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from modelguard.formats import scan_file  # noqa: E402

API = "https://huggingface.co/api"
RISKY = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".joblib", ".npy", ".npz", ".keras", ".h5")


def _get(url: str, stream_to: Path | None = None, max_bytes: int = 0):
    req = urllib.request.Request(url, headers={"User-Agent": "modelguard-research"})
    if os.environ.get("HF_TOKEN"):
        req.add_header("Authorization", f"Bearer {os.environ['HF_TOKEN']}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        if stream_to is None:
            return json.loads(resp.read())
        total = 0
        with stream_to.open("wb") as fh:
            while chunk := resp.read(1 << 20):
                total += len(chunk)
                if max_bytes and total > max_bytes:
                    raise ValueError("file exceeds size cap")
                fh.write(chunk)
    return None


def list_models(sort: str, limit: int) -> list[str]:
    q = urllib.parse.urlencode({"sort": sort, "direction": -1, "limit": limit})
    return [m["id"] for m in _get(f"{API}/models?{q}")]


def scan_model(model_id: str, max_mb: int) -> dict:
    info = _get(f"{API}/models/{urllib.parse.quote(model_id, safe='/')}")
    files = [s["rfilename"] for s in info.get("siblings", [])]
    risky = [f for f in files if f.lower().endswith(RISKY)]
    out = {"model": model_id, "files": len(files), "risky_files": risky,
           "has_safetensors": any(f.endswith(".safetensors") for f in files), "results": []}
    with tempfile.TemporaryDirectory() as tmp:
        for f in risky:
            local = Path(tmp) / Path(f).name
            url = f"https://huggingface.co/{model_id}/resolve/main/{urllib.parse.quote(f)}"
            try:
                _get(url, stream_to=local, max_bytes=max_mb << 20)
            except Exception as exc:  # oversize, gated repo, network
                out["results"].append({"file": f, "verdict": "skipped", "reason": str(exc)[:120]})
                continue
            r = scan_file(local, f)
            out["results"].append({"file": f, "verdict": r.verdict, "format": r.format,
                                   "findings": [{"rule": x.rule, "severity": x.severity, "message": x.message}
                                                for x in r.findings if x.severity != "info"]})
            local.unlink(missing_ok=True)
    verdicts = {r["verdict"] for r in out["results"]}
    out["verdict"] = next((v for v in ("unsafe", "review", "safe") if v in verdicts), "no-risky-files")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sort", default="downloads", choices=["downloads", "likes", "lastModified", "createdAt"])
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--max-mb", type=int, default=2048, help="skip files larger than this")
    ap.add_argument("--out", default="results/hf_scan.json")
    a = ap.parse_args()

    results = []
    for i, mid in enumerate(list_models(a.sort, a.limit), 1):
        try:
            r = scan_model(mid, a.max_mb)
        except Exception as exc:
            r = {"model": mid, "verdict": "error", "error": str(exc)[:200]}
        results.append(r)
        print(f"[{i}/{a.limit}] {r['verdict']:15} {mid}", flush=True)
        time.sleep(0.5)  # be polite to the Hub

    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(results, indent=2))
    counts: dict[str, int] = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    with_pickle = sum(1 for r in results if r.get("risky_files"))
    print(f"\nmodels scanned: {len(results)} | with pickle-capable files: {with_pickle} | verdicts: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
