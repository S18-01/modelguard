"""Scan a single model file or a whole model directory (e.g. a Hugging Face snapshot)."""
from __future__ import annotations

from pathlib import Path

from .findings import ScanResult
from .formats import scan_file

MODEL_SUFFIXES = {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin", ".ckpt", ".npy", ".npz",
                  ".safetensors", ".keras", ".h5", ".hdf5", ".gguf", ".onnx", ".msgpack", ".pb"}


def scan_path(path: str | Path, mode: str = "allowlist") -> list[ScanResult]:
    root = Path(path)
    if root.is_file():
        return [scan_file(root, root.name, mode)]
    results = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not p.is_file() or ".git" in p.parts:
            continue
        if p.suffix.lower() in MODEL_SUFFIXES:
            results.append(scan_file(p, p.relative_to(root).as_posix(), mode))
    return results


def overall(results: list[ScanResult]) -> str:
    verdicts = {r.verdict for r in results}
    for v in ("unsafe", "review", "safe"):
        if v in verdicts:
            return v
    return "safe"
