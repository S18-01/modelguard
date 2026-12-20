# ModelGuard design notes

## Why model files are a supply chain problem

Teams now pull pretrained models the way they pull packages: from a public hub,
by name, often without review. The dominant PyTorch format is a pickle, and
loading a pickle executes code the author chose. A model is therefore an
executable dependency, with all the supply chain risks of one: tampering,
typosquatted repos, compromised uploads, and no record of lineage.

## Threats and controls

| Threat | Control |
|---|---|
| Code execution on load (pickle `__reduce__`, NumPy object arrays, Keras Lambda, TorchScript) | Static opcode analysis; format policy prefers safetensors/GGUF/ONNX |
| Scanner evasion (unusual callables, memo indirection, computed imports, data after STOP, malformed streams) | Allowlist classification; memo-aware STACK_GLOBAL resolution; fail closed on anything unresolvable or unparseable |
| Parser attacks on "safe" formats (huge safetensors header, out-of-bounds or overlapping tensors) | Strict safetensors header validation |
| Weights swapped after release, or an unsigned `.bin` dropped next to signed `.safetensors` | Hash manifest over every file, signed with Sigstore; extra files fail verification |
| Unknown lineage and licensing | CycloneDX 1.6 ML-BOM: base model, datasets, license, file hashes, verdicts |
| Zip bombs and symlink tricks | Size caps on decompressed members; symlinks rejected |

## Key decisions

### Allowlist, not denylist
Python has far more paths to code execution than any denylist can enumerate
(`timeit.timeit`, `pdb.run`, `pip.main`, `torch.hub.load`, `marshal.loads`,
`_posixsubprocess.fork_exec`, ...). ModelGuard classifies each imported callable:

- on the allowlist of callables real checkpoints use -> safe
- a known code-execution primitive -> **unsafe**
- anything else -> **review** (blocked by the gate until a human approves it)

The benchmark measures this directly: a minimal denylist misses 6 of 18 attack
artifacts; the allowlist flags all of them. The cost is maintenance: legitimate
models that use new classes land in "review". In the benchmark, NumPy protocol-5
arrays (`_frombuffer`) and scikit-learn estimators (`builtins.object`) needed
allowlist entries. That trade (occasional human review rather than silent misses)
is deliberate.

### Never deserialize
Every check reads bytes. The test suite replaces `pickle.load`, `pickle.loads`
and `pickle.Unpickler` with functions that fail, then scans the whole corpus,
so the guarantee is enforced rather than promised.

### Resolve STACK_GLOBAL like the unpickler would
Protocol 4+ pickles push the module and name as strings and then call
STACK_GLOBAL. A scanner that only matches `GLOBAL` text misses these, and one
that only looks at the previous two opcodes misses strings fetched from the
memo. ModelGuard tracks string pushes and memo stores/gets; if the operands come
from a function call (computed at load time) it cannot be verified, so it is
reported as unsafe.

### Fail closed
Malformed pickles, unresolvable imports, data after STOP, oversized zip members,
and invalid safetensors headers are all "unsafe". An attacker who can make the
scanner fail should not get a "safe" verdict as a result.

### Manifest + Sigstore rather than signing each file
One canonical manifest of SHA-256 hashes covers every file in a model directory
(weights shards, tokenizer, config, chat template). It is signed once with
`cosign sign-blob` (keyless), following the approach of the OpenSSF
model-signing specification. Verification checks the signature, every hash, and
that no unlisted file has appeared.

## Limitations

- Static analysis cannot prove a reviewed-but-allowed callable is harmless in
  every argument combination; the allowlist is kept small for that reason.
- HDF5 (legacy Keras) is identified but not parsed (would need h5py); it is
  marked for review.
- TorchScript archives are flagged for review rather than analysed.
- The benchmark corpus is constructed by us. Real-world false positive rates
  come from `tools/scan_hf.py` runs over popular and recently uploaded models.
