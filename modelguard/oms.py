"""Interoperability with OpenSSF Model Signing (OMS) signatures.

OMS (the format produced by the `model_signing` CLI from sigstore/model-transparency)
is a detached Sigstore bundle, by default `model.sig`, whose DSSE envelope
carries an in-toto statement with predicate type
`https://model_signing/signature/v1.0`. The predicate lists the model's files
("resources") with their digests and describes how they were hashed.

What this module does:
  * finds and parses an OMS signature next to a model;
  * extracts the per-file digests and, when files were hashed whole with
    SHA-256, cross-checks them against the files on disk, reporting modified,
    missing and unexpected files with the same rules as ModelGuard's own manifest.

What it deliberately does not do: check the cryptographic signature or the
signer identity. That is `model_signing verify` (or `cosign verify-blob` for
ModelGuard's own manifest); re-implementing Sigstore verification would be a
liability. The gate therefore treats an OMS file as evidence of *which bytes
were signed*, and the signature check as a separate required step.

Field names are read tolerantly (name/path, digest/sha256) because the format
is young; anything not understood is reported as "review", never as a pass.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from .findings import ScanResult
from .manifest import build as build_manifest

OMS_PREDICATE = "https://model_signing/signature/v1.0"
DEFAULT_NAMES = ("model.sig",)
SKIP = {"model.sig", "model.manifest.json", "model.manifest.sigstore.json"}


def find(model_dir: str | Path) -> Path | None:
    for n in DEFAULT_NAMES:
        p = Path(model_dir) / n
        if p.is_file():
            return p
    return None


def read_statement(sig_path: str | Path) -> dict:
    bundle = json.loads(Path(sig_path).read_text())
    env = bundle.get("dsseEnvelope") or bundle.get("dsse_envelope")
    if not env or "payload" not in env:
        raise ValueError("not a Sigstore bundle with a DSSE envelope")
    stmt = json.loads(base64.b64decode(env["payload"]))
    if stmt.get("predicateType") != OMS_PREDICATE:
        raise ValueError(f"unexpected predicateType {stmt.get('predicateType')!r}")
    return stmt


def resources(stmt: dict) -> tuple[dict[str, str], str, str]:
    """Return ({path: digest_hex}, algorithm, serialization method)."""
    pred = stmt.get("predicate") or {}
    ser = pred.get("serialization") or {}
    method = str(ser.get("method", "")).lower()
    alg = str(ser.get("hash_type") or ser.get("hashType") or "").lower()
    out: dict[str, str] = {}
    for r in pred.get("resources", []):
        name = r.get("name") or r.get("path")
        dig = r.get("digest")
        if isinstance(dig, dict):
            dig = dig.get("sha256") or next(iter(dig.values()), None)
        r_alg = str(r.get("algorithm", "")).lower()
        if name and isinstance(dig, str):
            out[name] = dig.lower()
            alg = alg or r_alg
    return out, alg, method


def check(model_dir: str | Path, sig_path: str | Path | None = None) -> ScanResult:
    root = Path(model_dir)
    result = ScanResult(path=str(root), format="oms-signature")
    sig = Path(sig_path) if sig_path else find(root)
    if sig is None:
        result.add("MG-OMS-ABSENT", "info", str(root), "no OpenSSF model signature (model.sig) found")
        return result
    try:
        stmt = read_statement(sig)
        signed, alg, method = resources(stmt)
    except (ValueError, json.JSONDecodeError, KeyError) as exc:
        result.add("MG-OMS-UNREADABLE", "medium", sig.name, f"model signature could not be parsed: {exc}")
        return result
    if not signed:
        result.add("MG-OMS-NO-RESOURCES", "medium", sig.name, "signature lists no file digests")
        return result
    if alg not in ("", "sha256") or "shard" in method:
        result.add("MG-OMS-UNSUPPORTED-HASHING", "medium", sig.name,
                   f"files hashed with {alg or '?'} / {method or '?'}; verify digests with `model_signing verify`")
        return result
    actual = {f["path"]: f["sha256"] for f in build_manifest(root)["files"] if f["path"] not in SKIP}
    for path, digest in signed.items():
        if path not in actual:
            result.add("MG-OMS-MISSING", "high", path, "file listed in the model signature is missing")
        elif actual[path] != digest:
            result.add("MG-OMS-MODIFIED", "high", path, "file differs from the digest in the model signature")
    for path in actual.keys() - signed.keys():
        result.add("MG-OMS-UNEXPECTED", "high", path, "file is not covered by the model signature")
    if not result.findings:
        result.add("MG-OMS-DIGESTS-OK", "info", str(root),
                   f"all {len(signed)} signed digests match; check the signer with `model_signing verify`")
    return result
