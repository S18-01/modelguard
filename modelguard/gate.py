"""Admission gate for a model directory: should this model be allowed into production?

Combines four checks under one policy:
  1. content: no file may be "unsafe" (and optionally none may need review)
  2. format:  weights must be in an approved, non-executable format
  3. integrity: a ModelGuard manifest or an OpenSSF model signature (model.sig)
     must exist and match every file; when both exist, both must match
  4. license: the model card license must be on the approved list
"""
from __future__ import annotations

import json
from pathlib import Path

from .aibom import parse_front_matter
from .findings import ScanResult
from . import oms
from .manifest import MANIFEST_NAME, verify
from .scanner import scan_path

WEIGHT_FORMATS = {"pickle", "torch-zip", "numpy", "numpy-zip", "safetensors", "keras", "hdf5", "gguf", "onnx"}


def evaluate(model_dir: str | Path, policy: dict) -> tuple[bool, ScanResult, list[ScanResult]]:
    root = Path(model_dir)
    gate = ScanResult(path=str(root), format="gate")
    scans = scan_path(root)

    block_review = policy.get("review_is_blocking", True)
    for r in scans:
        if r.verdict == "unsafe" or (block_review and r.verdict == "review"):
            gate.add("GATE-CONTENT", "high", r.path, f"file verdict is {r.verdict}")

    allowed = set(policy.get("allowed_weight_formats", ["safetensors", "gguf", "onnx"]))
    for r in scans:
        if r.format in WEIGHT_FORMATS and r.format not in allowed:
            gate.add("GATE-FORMAT", "high", r.path, f"weights in {r.format} format are not approved; "
                     f"convert to one of {sorted(allowed)}")

    mpath = root / MANIFEST_NAME
    evidence = []
    if mpath.exists():
        evidence.append(verify(root, json.loads(mpath.read_text())))
    if policy.get("accept_oms_signature", True) and oms.find(root):
        evidence.append(oms.check(root))
    for ev in evidence:
        for f in ev.findings:
            if f.severity == "high":
                gate.add("GATE-INTEGRITY", "high", f.file, f.message)
            elif f.severity == "medium":
                gate.add("GATE-INTEGRITY", "high", f.file, f"integrity could not be established: {f.message}")
    if not evidence and policy.get("require_manifest", True):
        gate.add("GATE-INTEGRITY", "high", str(root),
                 "no signed manifest or model signature; run `modelguard manifest` and sign it, or `model_signing sign`")

    licenses = {l.lower() for l in policy.get("allowed_licenses", [])}
    if licenses:
        card = {}
        if (root / "README.md").exists():
            card = parse_front_matter((root / "README.md").read_text(errors="replace"))
        lic = card.get("license")
        lic = lic if isinstance(lic, str) else (lic[0] if lic else "")
        if lic.lower() not in licenses:
            gate.add("GATE-LICENSE", "high", "README.md", f"license {lic or 'unspecified'!r} is not approved")

    return not any(f.severity == "high" for f in gate.findings), gate, scans
