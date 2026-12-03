<p align="right">
  <img src="docs/images/icon.png" alt="trivy_cve icon" width="80" height="80">
</p>

# `trivy_cve` — Checkmk Extension Package (MKP)

Checkmk 2.4+ / 2.5+ (`cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1`) extension package for [Trivy](https://github.com/aquasecurity/trivy) vulnerability scans.

Monitors Trivy scan freshness and exposes fixable **CRITICAL** / **HIGH** OS package and application dependency CVEs per host, container, or image as native Checkmk services with Setup rulesets, graphs, and stacked perfometers.

> **Disclaimer:** Community-developed add-on, not officially supported by Checkmk GmbH. Licensed under the [GNU General Public License v2.0](LICENSE).

## Compatibility

| Requirement | Supported Versions |
| :--- | :--- |
| Checkmk | 2.4.0+, 2.5.0+ (Raw / Enterprise / Cloud) |
| Checkmk Plugin APIs | `cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1` |
| Target system | Linux host with Python 3.8+ (stdlib only) and Trivy `--format json` scan reports |

## Monitored Services

| Service | Description | Metrics & Graphs | Setup Ruleset |
| :--- | :--- | :--- | :--- |
| `Trivy CVE Scan` | Age of the latest Trivy scan, target count, and Trivy version | Scan age (perfometer), target count | `Trivy CVE Scan freshness` |
| `Trivy CVE <target>` | Fixable OS vs. application CRITICAL/HIGH CVEs per scanned host, container, or image, with top CVE examples in service details | OS critical/high, app critical/high, total CVEs (grouped graph + stacked perfometer) | `Trivy CVE target vulnerabilities` |

## Installation

### 1. Install the `.mkp` on Checkmk

Download the latest `.mkp` from the [GitHub Releases](https://github.com/michasHL/checkmk-trivy-cve/releases) page (or [Checkmk Exchange](https://exchange.checkmk.com/)).

**Option A: CLI (recommended)**
```bash
# As the Checkmk site user (omd su <site>)
mkp add trivy_cve-1.0.0.mkp
mkp enable trivy_cve 1.0.0
omd reload apache
```

**Option B: Web UI**
1. Go to **Setup → Maintenance → Extension packages**.
2. Click **Upload package**, select `trivy_cve-1.0.0.mkp`, enable it, and activate changes.

### 2. Deploy the Agent Plugin

Copy the Python 3 agent plugin from the Checkmk site to the Linux host storing your Trivy JSON reports:

```bash
# Source on Checkmk site: ~/local/share/check_mk/agents/plugins/mk_trivy_cve
install -m 0755 mk_trivy_cve /usr/lib/check_mk_agent/plugins/mk_trivy_cve
```

### 3. Optional Agent Configuration (`/etc/check_mk/trivy_cve.cfg`)

See [`examples/trivy_cve.cfg.example`](examples/trivy_cve.cfg.example):

```sh
RESULTS_DIR=/var/lib/trivy-cve
TRIVY_VERSION=0.76.2
```

`mk_trivy_cve` supports two input modes automatically:
- **Fast path (`summary.json`):** If `RESULTS_DIR/summary.json` exists, `mk_trivy_cve` reads it directly (recommended for large fleets where a scheduled scan job pre-aggregates results with [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py)).
- **Direct JSON path (`*.json`):** Otherwise, `mk_trivy_cve` summarizes every `*.json` Trivy `--format json` report in `RESULTS_DIR` on the fly.

### 4. Discover Services

Run service discovery in the Web UI (**Setup → Hosts → `<host>` → Service configuration**) or via CLI:

```bash
cmk -IIv <scanner-host>
cmk -O
```

## Scan Examples for Different Environments

Ready-to-use scripts are provided under [`examples/`](examples/):

| Environment | Script | How it works |
| :--- | :--- | :--- |
| **Standalone Linux host** | [`examples/standalone-linux-scan.sh`](examples/standalone-linux-scan.sh) | Runs `trivy rootfs --format json /` and atomically writes `/var/lib/trivy-cve/<hostname>.json`. |
| **Proxmox VE host + LXC fleet** | [`examples/proxmox-lxc-scan.sh`](examples/proxmox-lxc-scan.sh) | Scans the Proxmox host and every running LXC via temporary read-only LVM thin snapshots (`lvcreate -s`), cleans up snapshots, and pre-aggregates `summary.json`. |
| **Docker / container images** | [`examples/docker-image-scan.sh`](examples/docker-image-scan.sh) | Scans every unique image from `docker ps` with `trivy image --format json` and writes one `<image-slug>.json` per image. |
| **Fast-path `summary.json` generator** | [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py) | Aggregates a directory of raw Trivy JSON reports into a compact `summary.json` so `mk_trivy_cve` runs in milliseconds. |

### Quick systemd Timer Example (Daily Scan)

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

## Checkmk UI Configuration

Configure thresholds under **Setup → Services → Service monitoring rules → Applications, Processes & Services**:

- **Trivy CVE Scan freshness** (host rule)
  - *Maximum age of the last Trivy CVE scan*: Default `30 h / 54 h` (`108000s / 194400s`) — suited for daily cron/systemd timer scans with grace for one missed run.
- **Trivy CVE target vulnerabilities** (item: target name, e.g., `web01`, `db01`)
  - *Fixable CRITICAL OS package CVEs*: Default `1 / 1` (immediately `CRIT` on any fixable OS CRITICAL).
  - *Fixable HIGH OS package CVEs*: Default `1 / 100` (`WARN` on 1+, `CRIT` on 100+).
  - *Fixable CRITICAL application dependency CVEs*: Unset by default (tracked as metrics only); prefill `1 / 10` when enabled.
  - *Fixable HIGH application dependency CVEs*: Unset by default (tracked as metrics only); prefill `10 / 50` when enabled.

> **Why OS vs. Application CVEs are separated:** OS package CVEs (`Class == "os-pkgs"`) are actionable via `apt`/`dnf`/`apk` updates, whereas bundled application lockfile CVEs often require upstream releases. Tracking app CVEs as metrics by default avoids alert fatigue while letting you opt into alerting per target in Checkmk Setup.

## Sample Agent Output

Verify the raw agent section on the monitored host by running `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` (or `cmk -d <host>` on the Checkmk site):

```text
<<<trivy_cve:sep(0)>>>
{"type":"meta","now":1764720000,"scan_timestamp":1764710000,"target_count":2,"trivy_version":"0.76.2"}
{"type":"target","target":"web01","os_family":"debian","os_name":"13.0","os_critical":0,"os_high":0,"app_critical":2,"app_high":5,"total":120,"examples":["CVE-2026-0001 pkg 1.0->1.1"]}
{"type":"target","target":"db01","os_family":"debian","os_name":"12.8","os_critical":1,"os_high":3,"app_critical":0,"app_high":0,"total":45,"examples":["CVE-2026-9999 openssl 3.0->3.1"]}
```

## Troubleshooting

- **No services discovered:**
  1. Verify `RESULTS_DIR` exists and contains either `summary.json` or one or more `*.json` Trivy reports readable by the `check_mk_agent` user.
  2. Run `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` manually and confirm it prints `<<<trivy_cve:sep(0)>>>` with exit code `0`.
  3. Check from the Checkmk site that the section arrives: `cmk -d <host> | grep -A 20 '<<<trivy_cve'`
  4. Test discovery in verbose mode: `cmk -IIv --detect-plugins=trivy_cve_scan,trivy_cve_target <host>`
- **`Trivy CVE Scan` reports `WARN` / `CRIT` for stale scan age:**
  - Check your Trivy scan timer/cron job and confirm `summary.json` (or `*.json` report files) mtime / `scan_timestamp` is updating.
- **Application CVEs do not trigger alerts:**
  - By design, only fixable OS CVEs alert out of the box. Enable *Fixable CRITICAL/HIGH application dependency CVEs* in the **Trivy CVE target vulnerabilities** ruleset for targets where you want app-level alerting.
- **Ruleset not visible after `mkp enable`:**
  - Run `omd reload apache` as the Checkmk site user and reload the Setup page.
- **Check errors / tracebacks:**
  - Run a live check with debug tracebacks enabled: `cmk --debug -nv <host>`
  - Inspect installed package files and version: `mkp list` and `mkp inspect trivy_cve-1.0.0.mkp`

## Development & Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for Checkmk API guidelines, local test/lint commands, and PR requirements, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

```bash
# Run unit tests (no Checkmk installation required)
pytest -v
# or
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Lint & format check
ruff check .
ruff format --check .

# Build deterministic .mkp archive
python3 build_mkp.py --source-dir . --out-dir dist .
```

## License

Licensed under the **GNU General Public License v2.0** — see [LICENSE](LICENSE).
