"""Format detection and container parsing. Nothing here deserialises a model.

Supported:
  * raw pickle (.pkl, .pickle, .joblib, legacy .pt/.bin)       -> pickle analysis
  * PyTorch zip checkpoints (.pt, .pth, .bin, .ckpt)           -> every *.pkl member analysed
  * NumPy .npy / .npz                                          -> object arrays carry a pickle
  * safetensors                                                -> strict header validation
  * Keras v3 .keras (zip)                                      -> Lambda layers carry code
  * HDF5 (.h5), GGUF, ONNX                                     -> identified; see notes
"""
from __future__ import annotations

import ast
import io
import json
import struct
import zipfile
from pathlib import Path

from .findings import ScanResult
from .pickle_scan import scan_pickle

MAX_MEMBER_BYTES = 512 << 20          # cap on any single decompressed member we read
MAX_SAFETENSORS_HEADER = 100 << 20    # same limit the reference implementation uses
SAFETENSORS_DTYPES = {"BOOL", "U8", "I8", "U16", "I16", "F16", "BF16", "U32", "I32", "F32",
                      "F64", "U64", "I64", "F8_E4M3", "F8_E5M2", "F8_E8M0", "F4", "F6_E2M3", "F6_E3M2"}
DTYPE_BYTES = {"BOOL": 1, "U8": 1, "I8": 1, "F8_E4M3": 1, "F8_E5M2": 1, "F8_E8M0": 1,
               "U16": 2, "I16": 2, "F16": 2, "BF16": 2, "U32": 4, "I32": 4, "F32": 4,
               "U64": 8, "I64": 8, "F64": 8}

PICKLE_PROTO = b"\x80"
ZIP_MAGIC = b"PK\x03\x04"
NPY_MAGIC = b"\x93NUMPY"
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"


def detect(path: Path, head: bytes) -> str:
    suffix = path.suffix.lower()
    if head.startswith(NPY_MAGIC):
        return "numpy"
    if head.startswith(HDF5_MAGIC):
        return "hdf5"
    if head.startswith(b"GGUF"):
        return "gguf"
    if head.startswith(ZIP_MAGIC):
        if suffix == ".npz":
            return "numpy-zip"
        if suffix == ".keras":
            return "keras"
        return "torch-zip"
    if suffix == ".safetensors":
        return "safetensors"
    if suffix == ".onnx":
        return "onnx"
    if head[:1] == PICKLE_PROTO or suffix in {".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin", ".ckpt"}:
        return "pickle"
    return "unknown"


def scan_file(path: Path, rel: str, mode: str = "allowlist") -> ScanResult:
    result = ScanResult(path=rel)
    with path.open("rb") as fh:
        head = fh.read(16)
    fmt = detect(path, head)
    result.format = fmt
    if fmt == "pickle":
        scan_pickle(path.read_bytes(), rel, result, mode)
    elif fmt == "torch-zip":
        _scan_torch_zip(path, rel, result, mode)
    elif fmt == "numpy":
        _scan_npy(path.read_bytes(), rel, result, mode)
    elif fmt == "numpy-zip":
        _scan_npz(path, rel, result, mode)
    elif fmt == "safetensors":
        _scan_safetensors(path, rel, result)
    elif fmt == "keras":
        _scan_keras(path, rel, result)
    elif fmt == "hdf5":
        result.add("MG-HDF5-UNVERIFIED", "medium", rel,
                   "legacy Keras HDF5 file: may contain Lambda layers with marshalled bytecode; "
                   "convert to .keras or safetensors, or inspect model_config with h5py")
    elif fmt == "gguf":
        result.add("MG-GGUF", "info", rel, "GGUF weights contain no executable code "
                   "(review any embedded chat template separately)")
    elif fmt == "onnx":
        result.add("MG-ONNX", "info", rel, "ONNX graph: no Python code execution on load; "
                   "custom operators and external data paths should still be reviewed")
    return result


def _read_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, rel: str, result: ScanResult) -> bytes | None:
    if info.file_size > MAX_MEMBER_BYTES:
        result.add("MG-ZIP-OVERSIZE", "high", f"{rel}!{info.filename}",
                   f"member decompresses to {info.file_size} bytes (zip bomb guard)")
        return None
    with zf.open(info) as fh:
        data = fh.read(MAX_MEMBER_BYTES + 1)
    if len(data) > MAX_MEMBER_BYTES:
        result.add("MG-ZIP-OVERSIZE", "high", f"{rel}!{info.filename}", "member exceeds size limit (zip bomb guard)")
        return None
    return data


def _scan_torch_zip(path: Path, rel: str, result: ScanResult, mode: str) -> None:
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        result.add("MG-ZIP-MALFORMED", "high", rel, f"corrupt zip container: {exc}")
        return
    with zf:
        pickles = [i for i in zf.infolist() if i.filename.endswith(".pkl")]
        if not pickles:
            result.add("MG-ZIP-NO-PICKLE", "medium", rel, "zip checkpoint without a data.pkl; unexpected layout")
        for info in pickles:
            data = _read_member(zf, info, rel, result)
            if data is not None:
                scan_pickle(data, f"{rel}!{info.filename}", result, mode)
        # PyTorch's own TorchScript archives carry Python source that runs on load.
        if any(i.filename.endswith(("code/__torch__.py", ".py")) for i in zf.infolist()):
            result.add("MG-TORCHSCRIPT-CODE", "medium", rel,
                       "archive contains TorchScript/Python code that torch.jit.load will compile")


def _npy_header(data: bytes) -> tuple[dict, int]:
    major = data[6]
    if major == 1:
        (hlen,) = struct.unpack("<H", data[8:10]); start = 10
    else:
        (hlen,) = struct.unpack("<I", data[8:12]); start = 12
    header = ast.literal_eval(data[start:start + hlen].decode("latin-1"))  # literals only, no code
    return header, start + hlen


def _scan_npy(data: bytes, rel: str, result: ScanResult, mode: str) -> None:
    try:
        header, offset = _npy_header(data)
    except Exception as exc:
        result.add("MG-NPY-MALFORMED", "high", rel, f"invalid .npy header: {exc}")
        return
    if "O" in str(header.get("descr", "")):
        result.add("MG-NPY-OBJECT-ARRAY", "medium", rel,
                   "object array: numpy.load(allow_pickle=True) will unpickle the payload below")
        scan_pickle(data[offset:], rel, result, mode)


def _scan_npz(path: Path, rel: str, result: ScanResult, mode: str) -> None:
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            data = _read_member(zf, info, rel, result)
            if data is not None and data.startswith(NPY_MAGIC):
                _scan_npy(data, f"{rel}!{info.filename}", result, mode)


def _scan_safetensors(path: Path, rel: str, result: ScanResult) -> None:
    """safetensors cannot execute code, but a malformed header can still attack the
    parser (huge allocation, overlapping or out-of-bounds tensors). Validate strictly."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        raw = fh.read(8)
        if len(raw) < 8:
            result.add("MG-ST-MALFORMED", "high", rel, "file shorter than the 8-byte header length")
            return
        (hlen,) = struct.unpack("<Q", raw)
        if hlen > MAX_SAFETENSORS_HEADER or 8 + hlen > size:
            result.add("MG-ST-MALFORMED", "high", rel, f"declared header length {hlen} is invalid for a {size}-byte file")
            return
        try:
            header = json.loads(fh.read(hlen))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            result.add("MG-ST-MALFORMED", "high", rel, f"header is not valid JSON: {exc}")
            return
    data_len = size - 8 - hlen
    spans = []
    for name, t in header.items():
        if name == "__metadata__":
            if not isinstance(t, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in t.items()):
                result.add("MG-ST-MALFORMED", "high", rel, "__metadata__ must map strings to strings")
            continue
        try:
            dtype, shape, (begin, end) = t["dtype"], t["shape"], t["data_offsets"]
        except (KeyError, TypeError, ValueError):
            result.add("MG-ST-MALFORMED", "high", rel, f"tensor {name!r} has an invalid entry")
            continue
        if dtype not in SAFETENSORS_DTYPES:
            result.add("MG-ST-MALFORMED", "high", rel, f"tensor {name!r} has unknown dtype {dtype!r}")
            continue
        if not (isinstance(begin, int) and isinstance(end, int) and 0 <= begin <= end <= data_len):
            result.add("MG-ST-MALFORMED", "high", rel, f"tensor {name!r} points outside the data region")
            continue
        if dtype in DTYPE_BYTES and all(isinstance(d, int) and d >= 0 for d in shape):
            n = DTYPE_BYTES[dtype]
            for d in shape:
                n *= d
            if n != end - begin:
                result.add("MG-ST-MALFORMED", "high", rel,
                           f"tensor {name!r}: shape {shape} x {dtype} needs {n} bytes, offsets give {end - begin}")
        spans.append((begin, end, name))
    spans.sort()
    for (b1, e1, n1), (b2, e2, n2) in zip(spans, spans[1:]):
        if b2 < e1:
            result.add("MG-ST-MALFORMED", "high", rel, f"tensors {n1!r} and {n2!r} overlap")
    if not any(f.severity == "high" for f in result.findings):
        result.add("MG-SAFE-FORMAT", "info", rel, f"valid safetensors file ({len(spans)} tensors); cannot execute code")


def _scan_keras(path: Path, rel: str, result: ScanResult) -> None:
    with zipfile.ZipFile(path) as zf:
        try:
            config = json.loads(zf.read("config.json"))
        except (KeyError, json.JSONDecodeError):
            result.add("MG-KERAS-MALFORMED", "high", rel, "missing or invalid config.json")
            return

    def walk(node):
        if isinstance(node, dict):
            if node.get("class_name") == "Lambda":
                yield node
            for v in node.values():
                yield from walk(v)
        elif isinstance(node, list):
            for v in node:
                yield from walk(v)

    for layer in walk(config):
        name = (layer.get("config") or {}).get("name", "?")
        result.add("MG-KERAS-LAMBDA", "high", rel,
                   f"Lambda layer {name!r} carries serialized Python code that runs when loaded with safe_mode=False")
