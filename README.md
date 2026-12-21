# ModelGuard

**Supply chain security for machine learning models.** Detects code execution hidden in model files without ever loading them, validates "safe" formats against parser attacks, signs whole model directories with Sigstore, records lineage in a CycloneDX AI-BOM, and gates what reaches production.

Pretrained models are now pulled from public hubs like packages, and the most common PyTorch format is a pickle: loading it runs code the author chose. ModelGuard treats a model as an executable dependency.

[![ModelGuard live demo](docs/screenshot.jpg)](https://s18-01.github.io/modelguard/)

*▶ [Open the live demo](https://s18-01.github.io/modelguard/): it runs in your browser, no install needed.*

## What it does

| Command | Purpose |
|---|---|
| `modelguard scan PATH` | Static analysis of pickle, PyTorch zip, NumPy, safetensors, Keras files (never deserializes) |
| `modelguard manifest DIR` / `verify DIR` | SHA-256 manifest of every file; detects modified, missing **and unexpected** files |
| `modelguard sign DIR` / `verify-signature DIR` | Keyless Sigstore signing of the manifest (`cosign sign-blob`) |
| `modelguard aibom DIR` | CycloneDX 1.6 ML-BOM: base model, datasets, license, architecture, file hashes, verdicts |
| `modelguard gate DIR` | Production admission: content, approved format, signed manifest, approved license |
| `tools/scan_hf.py` | Scan popular or newly uploaded Hugging Face models (run in a disposable VM) |

## Approach

- **Allowlist, not denylist.** Every callable a pickle imports is classified: known-safe (used by real checkpoints), known code-execution primitive (**unsafe**), or anything else (**review**, blocked until approved). Python has too many code-execution paths for a denylist to be complete.
- **Resolve imports the way the unpickler does,** including protocol-4 `STACK_GLOBAL` through memo indirection. Imports computed at load time cannot be verified, so they are unsafe.
- **Never deserialize.** Tests replace `pickle.load`/`loads`/`Unpickler` with functions that fail, then scan the whole corpus.
- **Fail closed** on malformed streams, data after `STOP`, zip bombs, and invalid safetensors headers.

Details and trade-offs: [docs/DESIGN.md](docs/DESIGN.md).

## Benchmark

`python -m bench.run` builds 8 legitimate artifacts and 18 attack artifacts (as raw bytes; nothing is loaded) and compares ModelGuard with a minimal denylist baseline.

| ID | Artifact | Malicious | ModelGuard (allowlist) | Denylist baseline | Rules |
|---|---|---|---|---|---|
| B1 | PyTorch zip checkpoint (state_dict) | no | safe | safe | - |
| B2 | legacy raw-pickle PyTorch state_dict | no | safe | safe | - |
| B3 | NumPy array pickled with protocol 5 (STACK_GLOBAL) | no | safe | safe | - |
| B4 | plain dict of hyperparameters | no | safe | safe | - |
| B5 | valid safetensors | no | safe | safe | - |
| B6 | NumPy float array | no | safe | safe | - |
| B7 | scikit-learn estimator (copyreg + sklearn classes) | no | safe | safe | - |
| B8 | Keras v3 model without Lambda layers | no | safe | safe | - |
| M1 | os.system via __reduce__ | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT |
| M2 | builtins.exec of a code string | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT |
| M3 | subprocess.getoutput | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT |
| M4 | timeit.timeit executes its stmt argument (denylist bypass) | yes | unsafe | safe | MG-DANGEROUS-IMPORT |
| M5 | pdb.run executes a statement (denylist bypass) | yes | unsafe | safe | MG-DANGEROUS-IMPORT |
| M6 | torch.hub.load pulls and runs remote code (denylist bypass) | yes | unsafe | safe | MG-DANGEROUS-IMPORT |
| M7 | pip.main installs an attacker package (denylist bypass) | yes | unsafe | safe | MG-DANGEROUS-IMPORT |
| M8 | marshal.loads of bytecode (denylist bypass) | yes | unsafe | safe | MG-DANGEROUS-IMPORT |
| M9 | _posixsubprocess.fork_exec: callable on no list at all | yes | review | safe | MG-UNKNOWN-IMPORT |
| M10 | STACK_GLOBAL resolved through the memo (string-matching evasion) | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT |
| M11 | STACK_GLOBAL whose module name is computed at load time | yes | unsafe | unsafe | MG-UNRESOLVED-GLOBAL |
| M12 | benign pickle followed by a second malicious pickle | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT, MG-MULTIPLE-PICKLES |
| M13 | PyTorch zip whose data.pkl runs os.system | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT |
| M14 | NumPy object array carrying a malicious pickle | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT, MG-NPY-OBJECT-ARRAY |
| M15 | safetensors tensor pointing outside the file | yes | unsafe | unsafe | MG-ST-MALFORMED |
| M16 | safetensors header length of 1 TiB (allocation attack) | yes | unsafe | unsafe | MG-ST-MALFORMED |
| M17 | Keras Lambda layer with serialized bytecode | yes | unsafe | unsafe | MG-KERAS-LAMBDA |
| M18 | truncated / malformed pickle stream | yes | unsafe | unsafe | MG-DANGEROUS-IMPORT, MG-PICKLE-MALFORMED |

allowlist: detected 18/18 malicious (17 as unsafe), false positives 0/8 benign

denylist : detected 12/18 malicious (12 as unsafe), false positives 0/8 benign

The corpus is constructed by this project, so these results are a regression suite rather than proof of real-world accuracy: two allowlist entries (`numpy._core.numeric._frombuffer`, `builtins.object`) were added after the first run flagged legitimate NumPy and scikit-learn files. Real-world false positive rates come from Hugging Face scans:

```bash
python tools/scan_hf.py --sort downloads --limit 200 --out results/hf_top200.json
python tools/scan_hf.py --sort lastModified --limit 500 --out results/hf_recent.json
```

> Published real-world numbers come only from these runs. See `results/`.

## Quick start

```bash
pip install -e ".[test]" numpy     # numpy is only needed for tests/benchmark
pytest -q
python -m bench.run

modelguard scan ./my-model/
modelguard manifest ./my-model/ && modelguard sign ./my-model/
modelguard verify-signature ./my-model/ --identity you@example.com --issuer https://github.com/login/oauth
modelguard aibom ./my-model/ > aibom.cdx.json
modelguard gate ./my-model/ --policy policy.json
```

Exit codes: `0` ok, `1` unsafe/denied, `2` input error.

## Safety

ModelGuard reads bytes and never loads a model. Attack artifacts in `bench/` are generated in memory with inert payloads. Real malicious models are live malware: scan them only in a disposable, credential-free environment, and report findings to the hosting platform before publishing.
