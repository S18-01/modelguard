from __future__ import annotations

from dataclasses import dataclass, field, asdict

WEIGHT = {"info": 0, "medium": 1, "high": 3}


@dataclass
class Finding:
    rule: str
    severity: str          # info | medium | high
    file: str
    message: str
    detail: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    path: str
    format: str = "unknown"
    findings: list[Finding] = field(default_factory=list)

    def add(self, rule: str, severity: str, file: str, message: str, **detail) -> None:
        self.findings.append(Finding(rule, severity, file, message, detail))

    @property
    def max_severity(self) -> str:
        sev = "info"
        for f in self.findings:
            if WEIGHT[f.severity] > WEIGHT[sev]:
                sev = f.severity
        return sev

    @property
    def verdict(self) -> str:
        """unsafe: code execution possible or file malformed; review: unknown imports; safe otherwise."""
        return {"high": "unsafe", "medium": "review", "info": "safe"}[self.max_severity]

    def to_dict(self) -> dict:
        return {"path": self.path, "format": self.format, "verdict": self.verdict,
                "findings": [asdict(f) for f in self.findings]}
