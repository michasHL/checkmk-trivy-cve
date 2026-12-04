# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-04

### Fixed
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
