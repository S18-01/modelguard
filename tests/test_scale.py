"""Tests for batch scanning, attestations, OMS interop and the Hugging Face crawler."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from bench.corpus import build, call1
from modelguard import attest, batch, gate, manifest, oms

SAFE_PKL = b"\x80\x02}q\x00."  # protocol 2 empty dict
EVIL_PKL = call1("os", "system", "echo pwned")


def write(d: Path, name: str, data: bytes) -> Path:
    p = d / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


# ---------- batch ----------

def test_batch_scans_dedupes_and_resumes(tmp_path):
    models = tmp_path / "m"
    write(models, "a/safe.pkl", SAFE_PKL)
    write(models, "b/evil.pkl", EVIL_PKL)
    write(models, "c/evil-copy.pkl", EVIL_PKL)       # same bytes, different repo
    write(models, "d/broken.pkl", b"\x80\x02\x95garbage")
    write(models, "notes.txt", b"ignored")
    out = tmp_path / "r.jsonl"
    s = batch.run(models, out, workers=2)
    assert (s.inputs, s.duplicates) == (4, 1)
    assert s.verdicts.get("unsafe", 0) >= 2 and s.verdicts.get("safe") == 1
    recs = [json.loads(l) for l in out.read_text().splitlines()]
    dup = next(r for r in recs if "duplicate_of" in r)
    assert dup["path"] == "c/evil-copy.pkl" and dup["duplicate_of"] == "b/evil.pkl"
    assert all(len(r["sha256"]) == 64 for r in recs)

    write(models, "e/new.pkl", SAFE_PKL + b"\x00")  # new file after an interrupted run
    s2 = batch.run(models, out, workers=2, resume=True)
    assert s2.resumed == 4 and s2.scanned + s2.errors == 1, s2  # only the new file is scanned again
    assert len(out.read_text().splitlines()) == len(recs) + 1


def test_batch_worker_never_raises(tmp_path):
    rec = batch._scan_worker((str(tmp_path / "missing.pkl"), "missing.pkl", "allowlist"))
    assert rec["verdict"] == "error" and "duration_ms" in rec


def test_percentiles():
    assert batch._pct([5, 1, 3, 2, 4], .5) == 3 and batch._pct([], .99) == 0.0


# ---------- attestation ----------

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)


def test_attest_pass_and_fail_closed(tmp_path):
    st = next(s for s in build() if s.filename.endswith(".safetensors") and not s.malicious)
    write(tmp_path / "ok", "model.safetensors", st.data)
    p = attest.build(tmp_path / "ok", NOW)
    assert p["verdict"] == "pass" and p["scannedAt"] == "2026-12-20T00:00:00Z"
    assert p["files"][0]["sha256"] == hashlib.sha256(st.data).hexdigest()
    assert len(p["manifest"]["sha256"]) == 64

    write(tmp_path / "bad", "model.safetensors", st.data)
    write(tmp_path / "bad", "pytorch_model.bin", EVIL_PKL)
    assert attest.build(tmp_path / "bad", NOW)["verdict"] == "fail"

    write(tmp_path / "review", "w.pkl", call1("collections", "Counter", "x"))  # outside allowlist -> review
    assert attest.build(tmp_path / "review", NOW)["verdict"] == "fail"
    (tmp_path / "empty").mkdir()
    assert attest.build(tmp_path / "empty", NOW)["verdict"] == "fail"  # nothing scanned proves nothing

    stmt = attest.statement(p, "ghcr.io/x/app", "ab" * 32)
    assert stmt["_type"] == "https://in-toto.io/Statement/v1" and stmt["predicateType"] == attest.PREDICATE_TYPE


# ---------- OpenSSF model signing interop ----------

def oms_bundle(files: dict[str, bytes], method: str = "files", alg: str = "sha256", extra: dict | None = None) -> str:
    res = [{"name": n, "algorithm": alg, "digest": hashlib.sha256(b).hexdigest()} for n, b in files.items()]
    stmt = {"_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "model", "digest": {"sha256": "00" * 32}}],
            "predicateType": oms.OMS_PREDICATE,
            "predicate": {"serialization": {"method": method, "hash_type": alg}, "resources": res, **(extra or {})}}
    payload = base64.b64encode(json.dumps(stmt).encode()).decode()
    return json.dumps({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                       "dsseEnvelope": {"payload": payload, "payloadType": "application/vnd.in-toto+json", "signatures": []}})


def test_oms_digest_cross_check(tmp_path):
    files = {"model.safetensors": b"weights", "config.json": b"{}"}
    for n, b in files.items():
        write(tmp_path, n, b)
    (tmp_path / "model.sig").write_text(oms_bundle(files))
    ok = oms.check(tmp_path)
    assert ok.verdict == "safe" and any(f.rule == "MG-OMS-DIGESTS-OK" for f in ok.findings)

    write(tmp_path, "model.safetensors", b"tampered")
    write(tmp_path, "pytorch_model.bin", EVIL_PKL)  # unsigned pickle dropped next to signed weights
    bad = {f.rule for f in oms.check(tmp_path).findings}
    assert {"MG-OMS-MODIFIED", "MG-OMS-UNEXPECTED"} <= bad


def test_oms_unknown_hashing_is_review_not_pass(tmp_path):
    write(tmp_path, "w.safetensors", b"x")
    (tmp_path / "model.sig").write_text(oms_bundle({"w.safetensors": b"x"}, method="shards"))
    assert oms.check(tmp_path).verdict == "review"
    (tmp_path / "model.sig").write_text('{"not": "a bundle"}')
    assert oms.check(tmp_path).verdict == "review"


def test_gate_accepts_oms_signature_instead_of_manifest(tmp_path):
    st = next(s for s in build() if s.filename.endswith(".safetensors") and not s.malicious)
    write(tmp_path, "model.safetensors", st.data)
    write(tmp_path, "README.md", b"---\nlicense: apache-2.0\n---\n")
    policy = json.loads(Path("policy.json").read_text())
    ok, decision, _ = gate.evaluate(tmp_path, policy)
    assert not ok and any(f.rule == "GATE-INTEGRITY" for f in decision.findings)
    (tmp_path / "model.sig").write_text(oms_bundle({"model.safetensors": st.data, "README.md": b"---\nlicense: apache-2.0\n---\n"}))
    ok, decision, _ = gate.evaluate(tmp_path, policy)
    assert ok, [f.message for f in decision.findings]
    # a ModelGuard manifest created after the OMS signature must not flag model.sig as unexpected
    manifest.write(tmp_path)
    assert gate.evaluate(tmp_path, policy)[0]


# ---------- Hugging Face crawler (network mocked) ----------

def test_scan_hf_verifies_digest_dedupes_blobs_and_caps_size(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import scan_hf

    blobs = {"evil": EVIL_PKL, "safe": SAFE_PKL}
    sha = {k: hashlib.sha256(v).hexdigest() for k, v in blobs.items()}
    repos = {
        "org/a": [{"rfilename": "pytorch_model.bin", "size": len(EVIL_PKL), "lfs": {"sha256": sha["evil"]}},
                  {"rfilename": "model.safetensors", "size": 10}],
        "org/b": [{"rfilename": "weights.pkl", "size": len(EVIL_PKL), "lfs": {"sha256": sha["evil"]}},  # same blob
                  {"rfilename": "huge.bin", "size": 5 << 30, "lfs": {"sha256": "ff" * 32}}],
        "org/c": [{"rfilename": "w.pkl", "size": len(SAFE_PKL), "lfs": {"sha256": "00" * 32}}],  # Hub digest won't match
    }
    downloads = []
    monkeypatch.setattr(scan_hf, "get_json", lambda url: {"siblings": repos[url.split("/models/")[1].split("?")[0]]})

    def fake_download(url, dest, max_bytes, want):
        downloads.append(url)
        data = EVIL_PKL if "org/a" in url or "org/b" in url else SAFE_PKL
        dest.write_bytes(data)
        if want and hashlib.sha256(data).hexdigest() != want:
            raise ValueError("download does not match the Hub's published SHA-256")
    monkeypatch.setattr(scan_hf, "download", fake_download)

    cache = scan_hf.BlobCache()
    a = scan_hf.scan_model("org/a", 2048, cache)
    b = scan_hf.scan_model("org/b", 2048, cache)
    c = scan_hf.scan_model("org/c", 2048, cache)
    assert a["verdict"] == "unsafe" and a["has_safetensors"]
    assert b["verdict"] == "unsafe" and cache.hits == 1                 # identical blob scanned once
    assert any(r["verdict"] == "skipped" and "over cap" in r["reason"] for r in b["results"])
    assert not any("huge.bin" in u for u in downloads)                  # oversize never downloaded
    assert c["verdict"] == "skipped" and "SHA-256" in c["results"][0]["reason"]
