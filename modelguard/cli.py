"""modelguard command line. Exit codes: 0 ok, 1 unsafe/denied, 2 usage or input error.

  modelguard scan PATH [--json] [--mode allowlist|denylist]
  modelguard manifest DIR                      write model.manifest.json
  modelguard verify DIR                        check files against the manifest
  modelguard sign DIR                          cosign keyless sign-blob of the manifest
  modelguard verify-signature DIR --identity ID --issuer URL
  modelguard aibom DIR [--name NAME]           CycloneDX 1.6 ML-BOM to stdout
  modelguard gate DIR [--policy policy.json]   production admission decision
  modelguard batch DIR [--workers N] [--out results.jsonl] [--resume]   concurrent scan of a collection
  modelguard attest DIR [--subject NAME --digest SHA256]               in-toto scan predicate (cosign attest)
  modelguard oms DIR                                                   cross-check an OpenSSF model signature (model.sig)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import aibom, attest, batch, gate, manifest, oms
from .scanner import overall, scan_path


def _print_results(results, as_json: bool) -> None:
    if as_json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
        return
    for r in results:
        print(f"{r.verdict.upper():7} {r.path}  [{r.format}]")
        for f in r.findings:
            if f.severity != "info":
                print(f"         {f.severity:6} {f.rule}: {f.message}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="modelguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("path"); s.add_argument("--json", action="store_true")
    s.add_argument("--mode", choices=["allowlist", "denylist"], default="allowlist")
    for name in ("manifest", "verify", "sign"):
        sub.add_parser(name).add_argument("dir")
    vs = sub.add_parser("verify-signature"); vs.add_argument("dir")
    vs.add_argument("--identity", required=True); vs.add_argument("--issuer", required=True)
    b = sub.add_parser("aibom"); b.add_argument("dir"); b.add_argument("--name")
    g = sub.add_parser("gate"); g.add_argument("dir"); g.add_argument("--policy", default="policy.json")
    g.add_argument("--json", action="store_true")
    bt = sub.add_parser("batch"); bt.add_argument("dir"); bt.add_argument("--workers", type=int)
    bt.add_argument("--out", default="results.jsonl"); bt.add_argument("--resume", action="store_true")
    bt.add_argument("--mode", choices=["allowlist", "denylist"], default="allowlist")
    at = sub.add_parser("attest"); at.add_argument("dir"); at.add_argument("--subject"); at.add_argument("--digest", default="")
    om = sub.add_parser("oms"); om.add_argument("dir"); om.add_argument("--signature")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "scan":
            results = scan_path(a.path, a.mode)
            if not results:
                print("no model files found", file=sys.stderr)
                return 2
            _print_results(results, a.json)
            return 1 if overall(results) == "unsafe" else 0
        if a.cmd == "manifest":
            print(manifest.write(a.dir))
            return 0
        if a.cmd == "verify":
            m = json.loads((Path(a.dir) / manifest.MANIFEST_NAME).read_text())
            res = manifest.verify(a.dir, m)
            _print_results([res], False)
            return 1 if res.verdict == "unsafe" else 0
        if a.cmd == "sign":
            return manifest.run(manifest.cosign_sign(a.dir))
        if a.cmd == "verify-signature":
            return manifest.run(manifest.cosign_verify(a.dir, a.identity, a.issuer))
        if a.cmd == "aibom":
            print(json.dumps(aibom.build(a.dir, a.name), indent=2))
            return 0
        if a.cmd == "batch":
            s_ = batch.run(a.dir, a.out, a.workers, a.mode, a.resume)
            print(json.dumps(batch.summary_dict(s_), indent=2), file=sys.stderr)
            return 1 if s_.verdicts.get("unsafe") else 0
        if a.cmd == "attest":
            pred = attest.build(a.dir)
            print(attest.dumps(attest.statement(pred, a.subject, a.digest) if a.subject else pred))
            print(f"predicate {attest.PREDICATE_TYPE}: {pred['verdict']} {pred['summary']}", file=sys.stderr)
            return 0 if pred["verdict"] == "pass" else 1
        if a.cmd == "oms":
            res = oms.check(a.dir, a.signature)
            _print_results([res], False)
            return 1 if res.verdict == "unsafe" else 0
        if a.cmd == "gate":
            policy = json.loads(Path(a.policy).read_text())
            ok, decision, scans = gate.evaluate(a.dir, policy)
            if a.json:
                print(json.dumps({"allowed": ok, "gate": decision.to_dict(),
                                  "files": [r.to_dict() for r in scans]}, indent=2))
            else:
                print("ALLOWED" if ok else "DENIED")
                for f in decision.findings:
                    print(f"  {f.rule}: {f.file}: {f.message}")
            return 0 if ok else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"modelguard: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
