#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Turns the results.tsv of a suite run into report.md and junit.xml.

Usage: report.py <results directory>
"""
import sys
from collections import OrderedDict
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr


def main() -> int:
    results_dir = Path(sys.argv[1])
    rows = []
    for line in (results_dir / "results.tsv").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            rows.append((parts[0], parts[1], int(parts[2]), parts[3] if len(parts) > 3 else ""))

    counts = {status: sum(1 for row in rows if row[1] == status) for status in ("PASS", "FAIL", "SKIP")}
    groups = OrderedDict()
    for case_id, status, seconds, message in rows:
        group = "/".join(case_id.split("/")[:2])
        groups.setdefault(group, []).append((case_id, status, seconds, message))

    info = (results_dir / "run-info.txt").read_text() if (results_dir / "run-info.txt").exists() else ""
    out = ["# Test suite report", "", "```", info.rstrip(), "```", "",
           f"**{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped** "
           f"({len(rows)} cases, {sum(row[2] for row in rows) // 60} min of case time)", ""]

    failed = [row for row in rows if row[1] == "FAIL"]
    if failed:
        out += ["## Failed", "", "| Case | Message |", "|---|---|"]
        out += [f"| `{case_id}` | {message.replace('|', '/')} |" for case_id, _, _, message in failed]
        out.append("")
    skipped = [row for row in rows if row[1] == "SKIP"]
    if skipped:
        out += ["## Skipped", "", "| Case | Reason |", "|---|---|"]
        out += [f"| `{case_id}` | {message.replace('|', '/')} |" for case_id, _, _, message in skipped]
        out.append("")

    out += ["## By group", "", "| Group | Passed | Failed | Skipped |", "|---|---|---|---|"]
    for group, cases in groups.items():
        tally = [sum(1 for case in cases if case[1] == status) for status in ("PASS", "FAIL", "SKIP")]
        out.append(f"| `{group}` | {tally[0]} | {tally[1]} | {tally[2]} |")
    out += ["", "## All cases", "", "| Case | Result | Seconds |", "|---|---|---|"]
    out += [f"| `{case_id}` | {status} | {seconds} |" for case_id, status, seconds, _ in rows]
    (results_dir / "report.md").write_text("\n".join(out) + "\n")

    xml = ['<?xml version="1.0" encoding="UTF-8"?>',
           f'<testsuite name="ce-hsm-bridge" tests="{len(rows)}" failures="{counts["FAIL"]}" skipped="{counts["SKIP"]}">']
    for case_id, status, seconds, message in rows:
        classname, _, name = case_id.rpartition("/")
        xml.append(f'  <testcase classname={quoteattr(classname)} name={quoteattr(name)} time="{seconds}">')
        if status == "FAIL":
            xml.append(f'    <failure message={quoteattr(message)}>{escape(message)}</failure>')
        elif status == "SKIP":
            xml.append(f'    <skipped message={quoteattr(message)}/>')
        xml.append('  </testcase>')
    xml.append('</testsuite>')
    (results_dir / "junit.xml").write_text("\n".join(xml) + "\n")

    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped -- {results_dir / 'report.md'}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
