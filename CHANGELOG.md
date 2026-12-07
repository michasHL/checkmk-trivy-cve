# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-04

### Added
- `Trivy CVE <target>` reports the age of each target's report as `Last scan` and alerts at 30 hours (WARN) and 54 hours (CRIT) by default. Change the levels with the new `Maximum age of this target's last Trivy scan` option in the `Trivy CVE target vulnerabilities` ruleset. Targets without an `mtime` skip this check.
- README section on installing a pinned Trivy release with checksum and Sigstore signature verification. All example scripts accept a `TRIVY` environment variable with the path of the Trivy binary.

### Changed
- `mk_trivy_cve` reports `results directory <path> not found` when `trivy_cve.cfg` exists but `RESULTS_DIR` is missing, so `Trivy CVE Scan` goes CRIT. Hosts without `trivy_cve.cfg` still produce no output.
- `examples/proxmox-lxc-scan.sh` keeps the previous report of a running container when its snapshot, mount, or Trivy scan fails, and only deletes reports of stopped or deleted containers. If `pct list` fails, the script deletes no reports.
- The README documents what happens when a running Proxmox container uses unsupported storage or a scan failure is visible only through report age.
- `examples/proxmox-lxc-scan.sh` returns an error for unreadable container configs and missing rootfs entries while retaining existing reports.
- `examples/proxmox-lxc-scan.sh` takes a lock (`LOCK_FILE`, default `/run/trivy-cve-scan.lock`) before cleanup, so a second run exits instead of removing the snapshots of a run in progress.

### Fixed
- `mk_trivy_cve` and `trivy_cve_summary.py` no longer read in-progress temporary files (`.<name>.json`) as reports.
- `scan_target` in `examples/proxmox-lxc-scan.sh` returns a failure status when Trivy fails.
- Proxmox report pruning no longer risks deleting retained reports when `grep -q` closes a pipe early.
- Author name in `manifest.json` and copyright headers: Michael Kranz.

## [1.0.0] - 2026-12-03

### Added
- Initial public release for Checkmk 2.4+ / 2.5+ (`cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1`).
- Python 3 standard-library agent plugin `mk_trivy_cve` supporting both raw Trivy `--format json` reports and pre-aggregated `summary.json` (fast path for large fleets).
- Check plugins `trivy_cve_scan` (`Trivy CVE Scan`) and `trivy_cve_target` (`Trivy CVE <target>`).
- Setup rulesets (`Trivy CVE Scan freshness` and `Trivy CVE target vulnerabilities`) separating OS package CVEs from application dependency CVEs.
- Graphing definitions: scan age & target count metrics, grouped fixable CVE graph, and stacked perfometers.
- Check manual pages (`trivy_cve_scan`, `trivy_cve_target`).
- Examples for standalone Linux hosts, Proxmox VE LXC snapshot scanning, Docker/container image scanning, and `summary.json` pre-aggregation.
