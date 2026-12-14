"""deferredhook - deferred tool-result round-trip trust detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("DH001", 'deferred result becomes file', "critical", 'a deferred tool result round-trip produces a file/ToolReturn object'),
    Rule("DH002", 'resume token reused', "high", 'the same resume token validates more than one result'),
    Rule("DH003", 'delegated result forwarded', "high", 'sub-agent delegated_results forwarded without revalidation'),
    Rule("DH004", 'digest honored after round-trip', "medium", 'a digest carried through serialization is trusted'),
)
RULE_BY_ID = {r.id: r for r in RULES}


FILE_WORDS = re.compile(r"(ImageUrl|DocumentUrl|AudioUrl|VideoUrl|UploadedFile|ToolReturn|file)", re.I)
TOKEN = re.compile(r"token=([A-Za-z0-9_\-]+)", re.I)


def audit_text(text: str, source: str = "trace.jsonl") -> Report:
    findings = []
    events = []
    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            report = build_report([])
            report.errors.append(f"line {idx}: invalid JSON")
            return report
        events.append((idx, ev))
    tokens = {}
    serialized = False
    for idx, ev in events:
        kind = str(ev.get("kind", "")).lower()
        detail = str(ev.get("detail", ""))
        for tok in TOKEN.findall(detail):
            tokens[tok] = tokens.get(tok, 0) + 1
        if kind == "serialize":
            serialized = True
        elif kind == "validate" and serialized and FILE_WORDS.search(detail):
            findings.append(make(RULE_BY_ID, source, idx, "DH001", detail[:160]))
        elif kind == "delegate" and re.search(r"delegat|forward|sub.?agent", detail, re.I):
            findings.append(make(RULE_BY_ID, source, idx, "DH003", detail[:160]))
        if re.search(r"digest|sha256|checksum", detail, re.I):
            findings.append(make(RULE_BY_ID, source, idx, "DH004", detail[:160]))
    for tok, count in tokens.items():
        if count > 1:
            idx = next((i for i, ev in events if tok in str(ev)), 0)
            findings.append(make(RULE_BY_ID, source, idx, "DH002", f"token={tok} used {count}x"))
    return build_report(findings, scanned=len(events))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
