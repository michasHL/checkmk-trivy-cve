<p align="right">
  <img src="docs/images/icon.png" alt="trivy_cve icon" width="80" height="80">
</p>

# `trivy_cve`: Trivy CVE monitoring for Checkmk

Monitors [Trivy](https://github.com/aquasecurity/trivy) vulnerability scan freshness and reports fixable CRITICAL and HIGH OS package and application CVEs per host, container, or image as native Checkmk 2.4+ / 2.5+ services. Includes Setup rulesets, graphs, perfometers, and a standard-library Python 3 agent plugin that reads either raw Trivy JSON reports or a pre-aggregated `summary.json`.

> Community-developed extension, not officially supported by Checkmk GmbH. Licensed under [GNU GPLv2](LICENSE).

## Compatibility

| Requirement | Supported versions |
| :--- | :--- |
| Checkmk | 2.4.0+, 2.5.0+ (Raw / Enterprise / Cloud) |
| Checkmk plugin APIs | `cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1` |
| Monitored host | Linux with Python 3.8+ (stdlib only) and Trivy `--format json` reports |

## Monitored services

| Service | What it checks | Metrics and graphs | Setup ruleset |
| :--- | :--- | :--- | :--- |
| `Trivy CVE Scan` | Age of the latest Trivy scan, target count, and Trivy version | Scan age (perfometer), target count | `Trivy CVE Scan freshness` |
| `Trivy CVE <target>` | Fixable OS and application CRITICAL/HIGH CVEs per scanned host, container, or image, with top CVE examples in service details | OS critical/high, app critical/high, total CVEs (grouped graph + stacked perfometer) | `Trivy CVE target vulnerabilities` |

## Installation

### 1. Install the `.mkp` on Checkmk

Download the latest `.mkp` from [GitHub Releases](https://github.com/michasHL/checkmk-trivy-cve/releases) or [Checkmk Exchange](https://exchange.checkmk.com/).

From the CLI as the Checkmk site user (`omd su <site>`):

```bash
mkp add trivy_cve-1.0.0.mkp
mkp enable trivy_cve 1.0.0
omd reload apache
```

In the Web UI, open **Setup -> Maintenance -> Extension packages**, upload `trivy_cve-1.0.0.mkp`, enable it, and activate changes.

### 2. Deploy the agent plugin

Copy the Python 3 agent plugin from the Checkmk site to the Linux host that holds your Trivy JSON reports:

```bash
# Source on Checkmk site: ~/local/share/check_mk/agents/plugins/mk_trivy_cve
install -m 0755 mk_trivy_cve /usr/lib/check_mk_agent/plugins/mk_trivy_cve
```

### 3. Optional agent configuration (`/etc/check_mk/trivy_cve.cfg`)

See [`examples/trivy_cve.cfg.example`](examples/trivy_cve.cfg.example):

```sh
RESULTS_DIR=/var/lib/trivy-cve
TRIVY_VERSION=0.76.2
```

If `RESULTS_DIR/summary.json` exists, `mk_trivy_cve` reads it directly. That avoids re-parsing dozens of large Trivy JSON files on every check cycle (see [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py)). Otherwise, `mk_trivy_cve` summarizes every `*.json` report in `RESULTS_DIR` on the fly.

### 4. Discover services

Run service discovery in the Web UI (**Setup -> Hosts -> `<host>` -> Service configuration**) or from the CLI:

```bash
cmk -IIv <scanner-host>
cmk -O
```

## Scan examples

Sample scripts for common setups live under [`examples/`](examples/):

| Environment | Script | Behavior |
| :--- | :--- | :--- |
| Standalone Linux host | [`examples/standalone-linux-scan.sh`](examples/standalone-linux-scan.sh) | Runs `trivy rootfs --format json /` and atomically writes `/var/lib/trivy-cve/<hostname>.json`. |
| Proxmox VE host and LXC fleet | [`examples/proxmox-lxc-scan.sh`](examples/proxmox-lxc-scan.sh) | Scans the Proxmox host and each running LXC via temporary read-only LVM thin snapshots (`lvcreate -s`), removes the snapshots, and writes `summary.json`. |
| Docker container images | [`examples/docker-image-scan.sh`](examples/docker-image-scan.sh) | Scans every unique image from `docker ps` with `trivy image --format json` and writes `<image-slug>.json` per image. |
| Fast-path `summary.json` generator | [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py) | Aggregates a directory of raw Trivy JSON reports into a compact `summary.json`. |

### Daily systemd timer example

```ini
# /etc/systemd/system/trivy-cve-scan.service
[Unit]
Description=Daily Trivy CVE scan

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/standalone-linux-scan.sh
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
```

```ini
# /etc/systemd/system/trivy-cve-scan.timer
[Unit]
Description=Run Trivy CVE scan daily

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
```

## Checkmk UI configuration

Threshold rules are under **Setup -> Services -> Service monitoring rules -> Applications, Processes & Services**:

- **Trivy CVE Scan freshness** (host rule): maximum age of the last scan defaults to `30 h / 54 h` (`108000s / 194400s`), which fits a daily timer with room for one missed run.
- **Trivy CVE target vulnerabilities** (item: target name, e.g. `web01`, `db01`):
  - Fixable CRITICAL OS package CVEs: default `1 / 1` (`CRIT` on any fixable OS CRITICAL).
  - Fixable HIGH OS package CVEs: default `1 / 100` (`WARN` at 1+, `CRIT` at 100+).
  - Fixable CRITICAL application dependency CVEs: unset by default (metrics only); prefills `1 / 10` when enabled.
  - Fixable HIGH application dependency CVEs: unset by default (metrics only); prefills `10 / 50` when enabled.

OS package CVEs (`Class == "os-pkgs"`) can usually be cleared with `apt`, `dnf`, or `apk` upgrades, while bundled application lockfile CVEs often wait on upstream releases. Keeping application CVEs as metrics by default avoids noisy alerts until you opt in per target.

## Sample agent output

Run `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` on the scanner host (or `cmk -d <host>` on the Checkmk site) to inspect the raw section:

```text
<<<trivy_cve:sep(0)>>>
{"type":"meta","now":1764720000,"scan_timestamp":1764710000,"target_count":2,"trivy_version":"0.76.2"}
{"type":"target","target":"web01","os_family":"debian","os_name":"13.0","os_critical":0,"os_high":0,"app_critical":2,"app_high":5,"total":120,"examples":["CVE-2026-0001 pkg 1.0->1.1"]}
{"type":"target","target":"db01","os_family":"debian","os_name":"12.8","os_critical":1,"os_high":3,"app_critical":0,"app_high":0,"total":45,"examples":["CVE-2026-9999 openssl 3.0->3.1"]}
```

## Troubleshooting

- **No services discovered:** confirm `RESULTS_DIR` exists and contains `summary.json` or `*.json` Trivy reports readable by the agent user. Run `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` directly and check that it prints `<<<trivy_cve:sep(0)>>>` with exit code `0`. From the Checkmk site, verify delivery with `cmk -d <host> | grep -A 20 '<<<trivy_cve'` and test discovery with `cmk -IIv --detect-plugins=trivy_cve_scan,trivy_cve_target <host>`.
- **`Trivy CVE Scan` is `WARN` or `CRIT` for stale scan age:** check your Trivy timer or cron job and verify `summary.json` (or report file mtimes) are updating.
- **Application CVEs do not alert:** only fixable OS CVEs alert by default. Enable application CVE thresholds in the **Trivy CVE target vulnerabilities** ruleset for targets where you want them.
- **Ruleset missing after `mkp enable`:** run `omd reload apache` as the site user and reload the Setup page.
- **Check errors or tracebacks:** run `cmk --debug -nv <host>` and inspect the package with `mkp list` and `mkp inspect trivy_cve-1.0.0.mkp`.

## Development and contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for Checkmk API rules, local test commands, and PR expectations, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

```bash
# Unit tests (no Checkmk installation required)
pytest -v
# or
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Lint and format check
ruff check .
ruff format --check .

# Build deterministic .mkp archive
python3 build_mkp.py --source-dir . --out-dir dist .
```

## License

Licensed under [GNU General Public License v2.0](LICENSE).
