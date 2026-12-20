"""CycloneDX 1.6 AI/ML bill of materials for a model directory.

Records what the model is (architecture), where it came from (base model),
what it was trained on (datasets), its license, every file with its hash, and
the ModelGuard verdict per file. Sources: config.json and the YAML front matter
of a Hugging Face model card (README.md).
"""
from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path

from . import __version__
from .manifest import build as build_manifest
from .scanner import scan_path


def parse_front_matter(text: str) -> dict:
    """Minimal YAML front-matter reader for model cards (scalars and simple lists)."""
    if not text.startswith("---"):
        return {}
    body = text.split("---", 2)[1] if text.count("---") >= 2 else ""
    out: dict = {}
    key = None
    for line in body.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith(("  -", "- ")) and key:
            out.setdefault(key, [])
            if isinstance(out[key], list):
                out[key].append(line.split("-", 1)[1].strip().strip("'\""))
            continue
        if ":" in line and not line.startswith(" "):
            key, _, val = line.partition(":")
            key, val = key.strip(), val.strip().strip("'\"")
            out[key] = val if val else []
    return out


def build(model_dir: str | Path, name: str | None = None) -> dict:
    root = Path(model_dir)
    card = {}
    if (root / "README.md").exists():
        card = parse_front_matter((root / "README.md").read_text(errors="replace"))
    config = {}
    if (root / "config.json").exists():
        try:
            config = json.loads((root / "config.json").read_text())
        except json.JSONDecodeError:
            config = {}

    model_name = name or card.get("model_name") or root.name
    model_ref = f"model:{model_name}"
    verdicts = {r.path: r.verdict for r in scan_path(root)}
    files = build_manifest(root)["files"]

    def as_list(v):
        return v if isinstance(v, list) else [v] if v else []

    datasets = as_list(card.get("datasets"))
    base_models = as_list(card.get("base_model"))
    licenses = as_list(card.get("license"))

    model = {
        "type": "machine-learning-model",
        "bom-ref": model_ref,
        "name": model_name,
        "licenses": [{"license": {"name": l}} for l in licenses],
        "modelCard": {"modelParameters": {
            "architectureFamily": config.get("model_type", "unknown"),
            "modelArchitecture": (config.get("architectures") or ["unknown"])[0],
            "datasets": [{"ref": f"data:{d}"} for d in datasets],
        }},
        "properties": [{"name": "modelguard:overall_verdict",
                        "value": _worst(list(verdicts.values()))}],
    }
    if base_models:
        model["pedigree"] = {"ancestors": [{"type": "machine-learning-model", "name": b} for b in base_models]}

    components = [model]
    components += [{"type": "data", "bom-ref": f"data:{d}", "name": d,
                    "data": [{"type": "dataset", "name": d}]} for d in datasets]
    for f in files:
        comp = {"type": "file", "bom-ref": f"file:{f['path']}", "name": f["path"],
                "hashes": [{"alg": "SHA-256", "content": f["sha256"]}]}
        if f["path"] in verdicts:
            comp["properties"] = [{"name": "modelguard:verdict", "value": verdicts[f["path"]]}]
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "modelguard", "version": __version__}]},
            "component": {"type": "machine-learning-model", "bom-ref": model_ref, "name": model_name},
        },
        "components": components,
        "dependencies": [{"ref": model_ref,
                          "dependsOn": [f"data:{d}" for d in datasets] + [f"file:{f['path']}" for f in files]}],
    }


def _worst(verdicts: list[str]) -> str:
    for v in ("unsafe", "review", "safe"):
        if v in verdicts:
            return v
    return "safe"
