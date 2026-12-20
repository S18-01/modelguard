"""In-toto attestation predicate for a scanned model directory.

    modelguard attest ./model > predicate.json
    cosign attest --type https://github.com/S18-01/modelguard/predicate/scan/v1 \\
                  --predicate predicate.json ghcr.io/org/app@sha256:...

The predicate binds "every model file shipped with this artifact was scanned,
and here are their hashes and verdicts" to the image (or any OCI artifact), so
admission control can require it instead of trusting a CI log. It fails closed:
"review" (an import outside the allowlist) and scan errors are not a pass.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, manifest
from .scanner import scan_path

PREDICATE_TYPE = "https://github.com/S18-01/modelguard/predicate/scan/v1"


def build(model_dir: str | Path, now: datetime | None = None, mode: str = "allowlist") -> dict:
    root = Path(model_dir)
    now = now or datetime.now(timezone.utc)
    m = manifest.build(root)
    digests = {f["path"]: f["sha256"] for f in m["files"]}
    files = []
    for r in scan_path(root, mode):
        files.append({"path": r.path, "sha256": digests.get(r.path, ""), "format": r.format, "verdict": r.verdict,
                      "rules": sorted({f.rule for f in r.findings if f.severity != "info"})})
    files.sort(key=lambda f: f["path"])
    counts: dict[str, int] = {}
    for f in files:
        counts[f["verdict"]] = counts.get(f["verdict"], 0) + 1
    verdict = "pass" if files and all(f["verdict"] == "safe" for f in files) else "fail"
    return {
        "scanner": {"name": "modelguard", "version": __version__, "uri": "https://github.com/S18-01/modelguard"},
        "scannedAt": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "verdict": verdict,
        "summary": {"modelFiles": len(files), **counts},
        "manifest": {"sha256": hashlib.sha256(manifest.canonical(m)).hexdigest(), "files": len(m["files"])},
        "files": files,
    }


def statement(predicate: dict, subject_name: str, subject_sha256: str) -> dict:
    return {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256}}],
            "predicateType": PREDICATE_TYPE, "predicate": predicate}


def dumps(obj: dict) -> str:
    return json.dumps(obj, indent=2, sort_keys=True)
