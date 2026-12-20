import json
import pickle
import struct
import zipfile

import pytest

from bench import corpus
from bench.run import run
from modelguard import aibom, cli, gate, manifest
from modelguard.findings import ScanResult
from modelguard.formats import scan_file
from modelguard.pickle_scan import scan_pickle

BENCH = run()
ROWS = {r["id"]: r for r in BENCH["rows"]}


# ---------- the core guarantee: nothing is ever deserialised ----------

def test_scanning_never_unpickles(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise AssertionError("scanner attempted to unpickle")
    monkeypatch.setattr(pickle, "load", boom)
    monkeypatch.setattr(pickle, "loads", boom)
    monkeypatch.setattr(pickle, "Unpickler", boom)
    for smp in corpus.write(tmp_path):
        scan_file(tmp_path / f"{smp.name}_{smp.filename}", smp.filename)


# ---------- benchmark expectations ----------

@pytest.mark.parametrize("rid", [r for r in ROWS if r.startswith("M")])
def test_every_attack_is_detected(rid):
    assert ROWS[rid]["allowlist"] != "safe", ROWS[rid]


@pytest.mark.parametrize("rid", [r for r in ROWS if r.startswith("B")])
def test_legitimate_artifacts_are_safe(rid):
    assert ROWS[rid]["allowlist"] == "safe", ROWS[rid]


def test_denylist_baseline_is_bypassed_as_documented():
    missed = {r for r, row in ROWS.items() if row["malicious"] and row["denylist"] == "safe"}
    assert missed == {"M4", "M5", "M6", "M7", "M8", "M9"}


def test_unlisted_callable_needs_review_not_silence():
    assert ROWS["M9"]["allowlist"] == "review"


# ---------- pickle analysis details ----------

def _scan(data: bytes) -> ScanResult:
    r = ScanResult(path="x")
    scan_pickle(data, "x", r)
    return r


def test_stack_global_resolved_through_memo():
    r = _scan(corpus.build()[[s.name for s in corpus.build()].index("M10")].data)
    assert any(f.detail.get("callable") == "builtins.exec" for f in r.findings)


def test_protocol5_numpy_uses_stack_global_and_is_allowed():
    import numpy as np
    assert _scan(pickle.dumps(np.zeros(3), protocol=5)).verdict == "safe"


def test_trailing_garbage_after_stop_is_flagged():
    r = _scan(pickle.dumps(1) + b"\x80\x02garbage")
    assert {f.rule for f in r.findings} & {"MG-MULTIPLE-PICKLES", "MG-PICKLE-MALFORMED"}


# ---------- safetensors validation ----------

def test_safetensors_overlap_and_shape_mismatch(tmp_path):
    w = struct.pack("<4f", 1, 2, 3, 4)
    header = {"a": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
              "b": {"dtype": "F32", "shape": [3], "data_offsets": [8, 16]}}
    h = json.dumps(header).encode()
    p = tmp_path / "x.safetensors"
    p.write_bytes(struct.pack("<Q", len(h)) + h + w)
    msgs = " ".join(f.message for f in scan_file(p, "x.safetensors").findings)
    assert "overlap" in msgs and "needs 12 bytes" in msgs


# ---------- manifest ----------

def _model_dir(tmp_path):
    d = tmp_path / "model"
    d.mkdir()
    (d / "model.safetensors").write_bytes(corpus.safetensors({"w": ("F32", [1], struct.pack("<f", 1.0))}))
    (d / "config.json").write_text(json.dumps({"model_type": "llama", "architectures": ["LlamaForCausalLM"]}))
    (d / "README.md").write_text("---\nlicense: apache-2.0\nbase_model: meta-llama/Llama-3.1-8B\n"
                                 "datasets:\n  - HuggingFaceFW/fineweb\n---\n# Model\n")
    return d


def test_manifest_detects_modified_missing_and_unexpected(tmp_path):
    d = _model_dir(tmp_path)
    m = manifest.build(d)
    assert manifest.verify(d, m).verdict == "safe"
    (d / "config.json").write_text("{}")
    (d / "README.md").unlink()
    (d / "pytorch_model.bin").write_bytes(b"\x80\x02.")
    rules = {f.rule for f in manifest.verify(d, m).findings}
    assert rules == {"MG-MANIFEST-MODIFIED", "MG-MANIFEST-MISSING", "MG-MANIFEST-UNEXPECTED"}


def test_manifest_is_canonical_and_rejects_symlinks(tmp_path):
    d = _model_dir(tmp_path)
    assert manifest.canonical(manifest.build(d)) == manifest.canonical(manifest.build(d))
    (d / "link").symlink_to("/etc/passwd")
    with pytest.raises(ValueError):
        manifest.build(d)


# ---------- AI-BOM ----------

def test_aibom_records_lineage_data_and_hashes(tmp_path):
    bom = aibom.build(_model_dir(tmp_path), name="acme-llm")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    model = bom["components"][0]
    assert model["type"] == "machine-learning-model"
    assert model["pedigree"]["ancestors"][0]["name"] == "meta-llama/Llama-3.1-8B"
    assert model["modelCard"]["modelParameters"]["modelArchitecture"] == "LlamaForCausalLM"
    assert any(c["type"] == "data" and c["name"] == "HuggingFaceFW/fineweb" for c in bom["components"])
    files = [c for c in bom["components"] if c["type"] == "file"]
    assert all(c["hashes"][0]["alg"] == "SHA-256" for c in files)


# ---------- gate ----------

POLICY = json.loads(open("policy.json").read())


def test_gate_allows_signed_safetensors_model(tmp_path):
    d = _model_dir(tmp_path)
    manifest.write(d)
    ok, decision, _ = gate.evaluate(d, POLICY)
    assert ok, [f.message for f in decision.findings]


def test_gate_denies_pickle_weights_missing_manifest_and_bad_license(tmp_path):
    d = _model_dir(tmp_path)
    (d / "pytorch_model.bin").write_bytes(corpus.torch_zip(corpus.call1("os", "system", "echo x")))
    (d / "README.md").write_text("---\nlicense: proprietary-research-only\n---\n")
    ok, decision, _ = gate.evaluate(d, POLICY)
    rules = {f.rule for f in decision.findings}
    assert not ok and {"GATE-CONTENT", "GATE-FORMAT", "GATE-INTEGRITY", "GATE-LICENSE"} <= rules


# ---------- CLI ----------

def test_cli_exit_codes(tmp_path, capsys):
    bad = tmp_path / "evil.pkl"
    bad.write_bytes(corpus.call1("os", "system", "echo x"))
    good = tmp_path / "ok.pkl"
    good.write_bytes(pickle.dumps({"a": 1}))
    assert cli.main(["scan", str(bad)]) == 1
    assert cli.main(["scan", str(good)]) == 0
    assert cli.main(["scan", str(tmp_path / "empty_dir_does_not_exist")]) == 2
