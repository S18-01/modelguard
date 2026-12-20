"""Benchmark ModelGuard's allowlist mode against a minimal denylist baseline.

    python -m bench.run            # Markdown table + summary
    python -m bench.run --json

"Detected" means the artifact is not reported as safe (verdict unsafe or review),
i.e. the gate would stop it. A false positive is a legitimate artifact that is
not reported as safe.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from modelguard.formats import scan_file

from .corpus import write


def run() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        samples = write(tmp)
        rows = []
        for smp in samples:
            path = Path(tmp) / f"{smp.name}_{smp.filename}"
            allow = scan_file(path, path.name, "allowlist")
            deny = scan_file(path, path.name, "denylist")
            rows.append({"id": smp.name, "technique": smp.technique, "malicious": smp.malicious,
                         "allowlist": allow.verdict, "denylist": deny.verdict,
                         "rules": sorted({f.rule for f in allow.findings if f.severity != "info"})})
    mal = [r for r in rows if r["malicious"]]
    ben = [r for r in rows if not r["malicious"]]

    def summary(mode):
        return {"detected": sum(r[mode] != "safe" for r in mal), "blocked_unsafe": sum(r[mode] == "unsafe" for r in mal),
                "malicious": len(mal), "false_positives": sum(r[mode] != "safe" for r in ben), "benign": len(ben)}

    return {"rows": rows, "allowlist": summary("allowlist"), "denylist": summary("denylist")}


def main() -> int:
    res = run()
    if "--json" in sys.argv:
        print(json.dumps(res, indent=2))
        return 0
    print("| ID | Artifact | Malicious | ModelGuard (allowlist) | Denylist baseline | Rules |")
    print("|---|---|---|---|---|---|")
    for r in res["rows"]:
        print(f"| {r['id']} | {r['technique']} | {'yes' if r['malicious'] else 'no'} | {r['allowlist']} "
              f"| {r['denylist']} | {', '.join(r['rules']) or '-'} |")
    for mode in ("allowlist", "denylist"):
        s = res[mode]
        print(f"\n{mode:9}: detected {s['detected']}/{s['malicious']} malicious "
              f"({s['blocked_unsafe']} as unsafe), false positives {s['false_positives']}/{s['benign']} benign")
    return 0


if __name__ == "__main__":
    sys.exit(main())
