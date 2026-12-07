#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Pre-aggregate Trivy JSON scan reports into summary.json for mk_trivy_cve.

When scanning many hosts or containers (e.g., a Proxmox node with 20+ LXCs),
generating summary.json at the end of the scheduled scan job lets the Checkmk
agent plugin `mk_trivy_cve` emit the entire fleet in milliseconds instead of
re-parsing tens of megabytes of raw Trivy JSON on every check cycle.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import time
from typing import Any


def summarize_directory(results_dir: pathlib.Path, trivy_version: str = "") -> dict[str, Any]:
    targets: list[dict[str, Any]] = []
    newest_mtime = 0

    reports = sorted(
        p
        for p in results_dir.glob("*.json")
        if p.name != "summary.json" and not p.name.startswith(".")
    )
    for report in reports:
        mtime = int(report.stat().st_mtime)
        newest_mtime = max(newest_mtime, mtime)
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except Exception as exc:
            targets.append({"target": report.stem, "error": str(exc)})
            continue

        fix: collections.Counter[tuple[str, str]] = collections.Counter()
        total = 0
        examples: dict[str, list[str]] = {"os": [], "app": []}

        for result in data.get("Results") or []:
            kind = "os" if result.get("Class") == "os-pkgs" else "app"
            for vuln in result.get("Vulnerabilities") or []:
                total += 1
                fixed = vuln.get("FixedVersion")
                sev = vuln.get("Severity")
                if fixed and sev in ("CRITICAL", "HIGH"):
                    fix[(kind, sev)] += 1
                    if sev == "CRITICAL" or kind == "os":
                        first_fix = str(fixed).split(",")[0]
                        examples[kind].append(
                            f"{vuln.get('VulnerabilityID', '?')} {vuln.get('PkgName', '?')} "
                            f"{vuln.get('InstalledVersion', '?')}->{first_fix}"
                        )

        os_meta = (data.get("Metadata") or {}).get("OS") or {}
        targets.append(
            {
                "target": report.stem,
                "mtime": mtime,
                "os_family": str(os_meta.get("Family", "?")),
                "os_name": str(os_meta.get("Name", "")),
                "os_critical": fix[("os", "CRITICAL")],
                "os_high": fix[("os", "HIGH")],
                "app_critical": fix[("app", "CRITICAL")],
                "app_high": fix[("app", "HIGH")],
                "total": total,
                "examples": (examples["os"] + examples["app"])[:5],
            }
        )

    return {
        "scan_timestamp": newest_mtime or int(time.time()),
        "trivy_version": trivy_version,
        "targets": targets,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate Trivy JSON reports into summary.json for mk_trivy_cve."
    )
    parser.add_argument(
        "results_dir", type=pathlib.Path, help="Directory containing *.json reports"
    )
    parser.add_argument(
        "--json-out",
        type=pathlib.Path,
        default=None,
        help="Destination path for summary.json (default: <results_dir>/summary.json)",
    )
    parser.add_argument("--trivy-version", default="", help="Trivy version string to record")
    args = parser.parse_args()

    payload = summarize_directory(args.results_dir, trivy_version=args.trivy_version)
    out_path = args.json_out or (args.results_dir / "summary.json")
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
