"""Integrity manifest for a model directory, designed to be signed with Sigstore.

A model is many files (weights shards, tokenizer, config, chat template), and
any of them can be swapped. We hash every file into one canonical manifest,
sign that manifest once with `cosign sign-blob` (keyless), and verify both the
signature and every hash before use. This mirrors the approach of the OpenSSF
model-signing specification.

Verification fails on changed or missing files and also on *extra* files:
dropping a pickle `pytorch_model.bin` next to a signed `model.safetensors` is a
classic way to get unsigned code loaded by a framework that prefers .bin.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from .findings import ScanResult

MANIFEST_NAME = "model.manifest.json"
BUNDLE_NAME = "model.manifest.sigstore.json"
EXCLUDED = {MANIFEST_NAME, BUNDLE_NAME, "model.sig"}  # signatures are not content


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(model_dir: str | Path) -> dict:
    root = Path(model_dir)
    files = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            raise ValueError(f"symlink in model directory is not allowed: {rel}")
        if not p.is_file() or rel in EXCLUDED or ".git" in p.parts:
            continue
        files.append({"path": rel, "size": p.stat().st_size, "sha256": _sha256(p)})
    return {"version": 1, "algorithm": "sha256", "files": files}


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def write(model_dir: str | Path) -> Path:
    out = Path(model_dir) / MANIFEST_NAME
    out.write_bytes(canonical(build(model_dir)))
    return out


def verify(model_dir: str | Path, manifest: dict) -> ScanResult:
    result = ScanResult(path=str(model_dir), format="manifest")
    expected = {f["path"]: f for f in manifest.get("files", [])}
    actual = {f["path"]: f for f in build(model_dir)["files"]}
    for path, f in expected.items():
        if path not in actual:
            result.add("MG-MANIFEST-MISSING", "high", path, "file listed in the signed manifest is missing")
        elif actual[path]["sha256"] != f["sha256"]:
            result.add("MG-MANIFEST-MODIFIED", "high", path, "file contents differ from the signed manifest",
                       expected=f["sha256"], actual=actual[path]["sha256"])
    for path in actual.keys() - expected.keys():
        result.add("MG-MANIFEST-UNEXPECTED", "high", path,
                   "file is not in the signed manifest (could be loaded instead of the signed weights)")
    if not result.findings:
        result.add("MG-MANIFEST-OK", "info", str(model_dir), f"all {len(expected)} files match the manifest")
    return result


def cosign_sign(model_dir: str | Path) -> list[str]:
    """Keyless-sign the manifest. Requires cosign and an OIDC identity (browser or CI)."""
    d = Path(model_dir)
    return ["cosign", "sign-blob", "--yes", "--bundle", str(d / BUNDLE_NAME), str(d / MANIFEST_NAME)]


def cosign_verify(model_dir: str | Path, identity: str, issuer: str) -> list[str]:
    d = Path(model_dir)
    return ["cosign", "verify-blob", "--bundle", str(d / BUNDLE_NAME),
            "--certificate-identity", identity, "--certificate-oidc-issuer", issuer, str(d / MANIFEST_NAME)]


def run(cmd: list[str]) -> int:
    if shutil.which(cmd[0]) is None:
        print("cosign not found; run manually:\n  " + " ".join(cmd))
        return 2
    return subprocess.run(cmd, check=False).returncode
