"""Static analysis of pickle streams without unpickling them.

Why pickle is dangerous: unpickling runs a small stack machine. The GLOBAL /
STACK_GLOBAL opcodes import any callable by name, and REDUCE calls it with
arguments from the stream. `torch.load`, `joblib.load`, `numpy.load(allow_pickle=True)`
and `pickle.load` therefore execute whatever the file author chose.

Approach:
  * Disassemble with `pickletools.genops` (pure parsing, nothing is executed).
  * Resolve every imported callable, including STACK_GLOBAL whose module and
    name come from earlier string pushes or memo lookups.
  * Classify imports against an ALLOWLIST of callables that legitimate model
    files use. Anything not on it is at least "review"; known code-execution
    primitives are "unsafe". A denylist alone is the approach that public
    pickle scanners have repeatedly been bypassed with, because Python has far
    more callables that lead to code execution than any list can name.
  * Fail closed: unparseable streams, unresolvable imports and data hidden
    after the STOP opcode are all reported as unsafe.
"""
from __future__ import annotations

import io
import pickletools

from .findings import ScanResult

# Callables that real PyTorch / NumPy / scikit-learn checkpoints reference.
SAFE_GLOBALS: set[tuple[str, str]] = {
    ("collections", "OrderedDict"),
    ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_tensor"),
    ("torch._utils", "_rebuild_parameter"),
    ("torch._utils", "_rebuild_parameter_with_state"),
    ("torch", "Size"),
    ("torch", "device"),
    ("torch", "dtype"),
    ("torch", "float32"), ("torch", "float16"), ("torch", "bfloat16"), ("torch", "int64"),
    ("torch", "FloatStorage"), ("torch", "HalfStorage"), ("torch", "BFloat16Storage"),
    ("torch", "LongStorage"), ("torch", "IntStorage"), ("torch", "ByteStorage"),
    ("torch", "BoolStorage"), ("torch", "DoubleStorage"),
    ("torch.storage", "UntypedStorage"), ("torch.storage", "TypedStorage"),
    ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "scalar"),
    ("numpy", "ndarray"), ("numpy", "dtype"),
    ("numpy.core.numeric", "_frombuffer"), ("numpy._core.numeric", "_frombuffer"),  # protocol-5 arrays
    ("builtins", "object"), ("builtins", "set"), ("builtins", "frozenset"), ("builtins", "slice"), ("builtins", "complex"),
    ("_codecs", "encode"),          # used by protocol-2 pickles to encode bytes
    ("copyreg", "_reconstructor"),  # used for plain objects; constrained by what it builds
}

# Modules whose classes are acceptable as plain data containers in sklearn/joblib models.
SAFE_MODULE_PREFIXES = ("sklearn.", "numpy.dtypes")

# Known code-execution or exfiltration primitives. Hitting one means "unsafe".
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "pty", "shutil", "socket", "ssl", "http", "urllib",
    "requests", "webbrowser", "runpy", "importlib", "imp", "pip", "ctypes", "multiprocessing",
    "asyncio", "code", "codeop", "pdb", "bdb", "timeit", "cProfile", "profile", "trace",
    "marshal", "pickle", "_pickle", "dill", "cloudpickle", "types", "inspect", "signal",
    "tempfile", "zipimport", "distutils", "setuptools", "torch.hub", "torch.jit",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
                      "open", "globals", "locals", "vars", "breakpoint", "input", "help", "memoryview"}

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING",
              "BINSTRING", "SHORT_BINSTRING"}
# A minimal denylist, used only as a comparison baseline in the benchmark to
# show why ModelGuard defaults to an allowlist.
NAIVE_DENYLIST_MODULES = {"os", "posix", "nt", "subprocess", "sys", "socket", "runpy"}
NAIVE_DENYLIST_BUILTINS = {"eval", "exec", "__import__", "compile"}

CALL_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}


def classify(module: str, name: str, mode: str = "allowlist") -> str:
    """Return info / medium / high for an imported callable."""
    top = module.split(".", 1)[0]
    if mode == "denylist":
        if module in ("builtins", "__builtin__"):
            return "high" if name in NAIVE_DENYLIST_BUILTINS else "info"
        return "high" if top in NAIVE_DENYLIST_MODULES else "info"
    if module == "builtins" or module == "__builtin__":
        if name in DANGEROUS_BUILTINS:
            return "high"
    if module in DANGEROUS_MODULES or top in DANGEROUS_MODULES or f"{module}.{name}" in DANGEROUS_MODULES:
        return "high"
    if (module, name) in SAFE_GLOBALS or module.startswith(SAFE_MODULE_PREFIXES):
        return "info"
    return "medium"


def scan_pickle(data: bytes, file: str, result: ScanResult, mode: str = "allowlist") -> None:
    """Analyse every pickle stream in `data` (files may contain several)."""
    stream = io.BytesIO(data)
    index = 0
    while stream.tell() < len(data):
        start = stream.tell()
        if not data[start:].strip(b"\x00\n\r\t "):
            return
        if index > 0:
            result.add("MG-MULTIPLE-PICKLES", "high", file,
                       "additional data after the first pickle's STOP opcode; loaders that read "
                       "sequential objects (e.g. torch legacy format) will execute it",
                       offset=start)
        try:
            _scan_one(stream, file, result, mode)
        except Exception as exc:  # pickletools raises ValueError on malformed input
            result.add("MG-PICKLE-MALFORMED", "high", file,
                       f"pickle stream could not be parsed safely ({exc}); refusing to trust it",
                       offset=start)
            return
        index += 1


def _scan_one(stream: io.BytesIO, file: str, result: ScanResult, mode: str) -> None:
    pushes: list[str | None] = []   # recent values pushed: strings, or None for other values
    memo: dict[int, str | None] = {}
    seen: set[tuple[str, str]] = set()
    calls = 0
    for op, arg, pos in pickletools.genops(stream):
        name = op.name
        if name in STRING_OPS:
            pushes.append(arg if isinstance(arg, str) else arg.decode("latin-1") if isinstance(arg, bytes) else None)
        elif name == "MEMOIZE":
            memo[len(memo)] = pushes[-1] if pushes else None
        elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
            memo[arg] = pushes[-1] if pushes else None
        elif name in ("GET", "BINGET", "LONG_BINGET"):
            pushes.append(memo.get(arg))
        elif name in ("GLOBAL", "INST"):
            module, _, attr = arg.partition(" ")
            _record(module, attr, file, result, mode, seen, pos)
            pushes.append(None)
        elif name == "STACK_GLOBAL":
            if len(pushes) >= 2 and isinstance(pushes[-2], str) and isinstance(pushes[-1], str):
                _record(pushes[-2], pushes[-1], file, result, mode, seen, pos)
            else:
                result.add("MG-UNRESOLVED-GLOBAL", "high", file,
                           "STACK_GLOBAL import whose module/name is computed at load time; "
                           "this is an evasion technique and cannot be verified statically", offset=pos)
            pushes.append(None)
        elif name in ("EXT1", "EXT2", "EXT4"):
            result.add("MG-EXTENSION-REGISTRY", "high", file,
                       "import via the copyreg extension registry cannot be verified statically", offset=pos)
        elif name in CALL_OPS:
            calls += 1
            pushes.append(None)
        elif name == "STOP":
            break
        else:
            pushes.append(None)
        if len(pushes) > 64:
            del pushes[:-64]


def _record(module: str, attr: str, file: str, result: ScanResult, mode: str, seen: set, pos: int) -> None:
    key = (module, attr)
    if key in seen:
        return
    seen.add(key)
    sev = classify(module, attr, mode)
    if sev == "high":
        result.add("MG-DANGEROUS-IMPORT", "high", file,
                   f"imports {module}.{attr}, which can execute code or touch the system when the model is loaded",
                   callable=f"{module}.{attr}", offset=pos)
    elif sev == "medium":
        result.add("MG-UNKNOWN-IMPORT", "medium", file,
                   f"imports {module}.{attr}, which is not on the allowlist of callables used by model files",
                   callable=f"{module}.{attr}", offset=pos)
