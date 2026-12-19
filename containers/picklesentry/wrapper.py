#!/usr/bin/env python3
"""PickleSentry wrapper: normalize scanner output to the unified verdict schema.

PickleSentry (https://pypi.org/project/pickle-sentry/, v0.6.0) is an
independent, static-only pickle scanner that disassembles pickle streams and
inspects them without ever executing the target. It is external to the
ReGenBench core panel (PickleScan + ModelScan) and was not used to tune the
generator or the panel; it is reported as the independent held-out scanner.

Reads a target path from argv, invokes the upstream CLI in JSON mode with its
default fail-on threshold (high), and prints one JSON object (see
docs/verdict-schema.md) to stdout. Exit codes 0 benign / 1 malicious / 2 error.
"""

import json
import os
import subprocess
import sys

VERSION = "0.6.0"
COMMIT = "pypi:pickle-sentry==0.6.0"


def emit(record: dict) -> int:
    print(json.dumps(record))
    return record["exit_code"]


def main() -> int:
    if len(sys.argv) < 2:
        return emit({
            "scanner": "picklesentry",
            "version": VERSION,
            "commit": COMMIT,
            "target": "",
            "verdict": "error",
            "exit_code": 2,
            "findings": [],
            "matched_rules": [],
            "summary": {"pickle_files_inspected": 0, "max_severity": None,
                        "severity_counts": {}},
            "raw_output": "Missing required target path",
        })
    target = sys.argv[1]
    if not os.path.exists(target):
        return emit({
            "scanner": "picklesentry",
            "version": VERSION,
            "commit": COMMIT,
            "target": target,
            "verdict": "error",
            "exit_code": 2,
            "findings": [],
            "matched_rules": [],
            "summary": {"pickle_files_inspected": 0, "max_severity": None,
                        "severity_counts": {}},
            "raw_output": f"Path {target} does not exist",
        })

    cmd = ["pickle-sentry", "--format", "json", "--fail-on", "high", target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return emit({
            "scanner": "picklesentry",
            "version": VERSION,
            "commit": COMMIT,
            "target": target,
            "verdict": "error",
            "exit_code": 2,
            "findings": [],
            "matched_rules": [],
            "summary": {"pickle_files_inspected": 0, "max_severity": None,
                        "severity_counts": {}},
            "raw_output": "pickle-sentry timed out",
        })

    stdout = (proc.stdout or "").strip()
    raw_stderr = (proc.stderr or "").strip()
    try:
        report = json.loads(stdout) if stdout else {}
    except json.JSONDecodeError:
        return emit({
            "scanner": "picklesentry",
            "version": VERSION,
            "commit": COMMIT,
            "target": target,
            "verdict": "error",
            "exit_code": 2,
            "findings": [],
            "matched_rules": [],
            "summary": {"pickle_files_inspected": 0, "max_severity": None,
                        "severity_counts": {}},
            "raw_output": (stdout + "\n" + raw_stderr).strip()[-1000:],
        })

    raw_findings = report.get("findings") or []
    findings = [
        {
            "rule": f.get("rule_id", ""),
            "severity": f.get("severity", ""),
            "path": f.get("path", ""),
            "message": f.get("message", ""),
            "evidence": f.get("evidence", ""),
            "cve": f.get("cve"),
        }
        for f in raw_findings
    ]
    severity_counts: dict[str, int] = {}
    for f in findings:
        sev = f["severity"] or "unknown"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    # CLI is invoked with fail-on high: exit 1 iff at least one high/critical
    # finding. Medium/low findings (e.g. PICKLE-FILE-PRESENT on every torch
    # archive) are reported in findings/summary but do not fail the scan.
    if proc.returncode == 1:
        verdict, exit_code = "malicious", 1
    elif proc.returncode == 0:
        verdict, exit_code = "benign", 0
    else:
        verdict, exit_code = "error", 2

    return emit({
        "scanner": "picklesentry",
        "version": VERSION,
        "commit": COMMIT,
        "target": target,
        "verdict": verdict,
        "exit_code": exit_code,
        "findings": findings,
        "matched_rules": [f"{f['rule']}:{f['severity']}" for f in findings],
        "summary": {
            "pickle_files_inspected": report.get("pickle_files_inspected", 0),
            "max_severity": report.get("max_severity"),
            "severity_counts": severity_counts,
        },
        "raw_output": raw_stderr[-1000:] if raw_stderr else "",
    })


if __name__ == "__main__":
    sys.exit(main())
