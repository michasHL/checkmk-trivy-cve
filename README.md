<p align="right">
  <img src="docs/images/icon.png" alt="trivy_cve icon" width="80" height="80">
</p>

# `trivy_cve` for Checkmk

This extension monitors [Trivy](https://github.com/aquasecurity/trivy) vulnerability scan freshness and reports fixable CRITICAL and HIGH OS package and application CVEs per host, container, or image as native Checkmk 2.4+ and 2.5+ services. It includes Setup rulesets, graphs, perfometers, and a standard-library Python 3 agent plugin that reads raw Trivy JSON reports or a pre-aggregated `summary.json`.

> Community extension, not supported by Checkmk GmbH. Licensed under [GNU GPLv2](LICENSE).

## Compatibility

| Requirement | Supported versions |
| :--- | :--- |
| Checkmk | 2.4.0+, 2.5.0+ (Raw, Enterprise, Cloud) |
| Checkmk plugin APIs | `cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.graphing.v1` |
| Monitored host | Linux with Python 3.8+ (standard library only) and Trivy `--format json` reports |

## Monitored services

| Service | What it checks | Metrics and graphs | Setup ruleset |
| :--- | :--- | :--- | :--- |
| `Trivy CVE Scan` | Age of the newest Trivy report, target count, and Trivy version | Scan age perfometer, target count | `Trivy CVE Scan freshness` |
| `Trivy CVE <target>` | Fixable OS and application CRITICAL and HIGH CVEs per target, the age of that target's report, and top CVE examples in service details | OS critical/high, app critical/high, total CVEs, grouped graph, stacked perfometer | `Trivy CVE target vulnerabilities` |

## Installation

### 1. Install the `.mkp` on Checkmk

Download the latest `.mkp` from [GitHub Releases](https://github.com/michasHL/checkmk-trivy-cve/releases) or [Checkmk Exchange](https://exchange.checkmk.com/).

From the CLI as the Checkmk site user (`omd su <site>`):

```bash
mkp add trivy_cve-1.0.1.mkp
mkp enable trivy_cve 1.0.1
omd reload apache
```

In the Web UI, open Setup, then Maintenance, then Extension packages. Upload `trivy_cve-1.0.1.mkp`, enable it, and activate changes.

### 2. Deploy the agent plugin

Copy the Python 3 agent plugin from the Checkmk site to the Linux host that holds your Trivy JSON reports:

```bash
# Source on Checkmk site: ~/local/share/check_mk/agents/plugins/mk_trivy_cve
install -m 0755 mk_trivy_cve /usr/lib/check_mk_agent/plugins/mk_trivy_cve
```

### 3. Optional agent configuration

Create `/etc/check_mk/trivy_cve.cfg` using [`examples/trivy_cve.cfg.example`](examples/trivy_cve.cfg.example) as a starting point:

```sh
RESULTS_DIR=/var/lib/trivy-cve
TRIVY_VERSION=0.76.2
```

When `RESULTS_DIR/summary.json` exists, `mk_trivy_cve` reads it directly instead of parsing raw Trivy JSON reports on every check cycle. Generate `summary.json` with [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py). When `summary.json` is absent, `mk_trivy_cve` summarizes every `*.json` report in `RESULTS_DIR` on the fly.

Both `mk_trivy_cve` and `trivy_cve_summary.py` skip files whose names start with a dot. The example scripts write each report to `.<name>.json` first and rename it when Trivy finishes, so a scan in progress is never read as a report.

If `trivy_cve.cfg` exists but `RESULTS_DIR` does not, `mk_trivy_cve` reports `results directory <path> not found` and `Trivy CVE Scan` goes CRIT. On hosts without `trivy_cve.cfg` and without `/var/lib/trivy-cve`, the plugin prints nothing.

### 4. Discover services

Run service discovery in the Web UI under Setup, Hosts, `<host>`, Service configuration, or run it from the CLI:

```bash
cmk -IIv <scanner-host>
cmk -O
```

## Scan examples

Sample scripts for common setups live under [`examples/`](examples/):

| Environment | Script | Behavior |
| :--- | :--- | :--- |
| Standalone Linux host | [`examples/standalone-linux-scan.sh`](examples/standalone-linux-scan.sh) | Runs `trivy rootfs --format json /` and atomically writes `/var/lib/trivy-cve/<hostname>.json`. |
| Proxmox VE host and LXC fleet | [`examples/proxmox-lxc-scan.sh`](examples/proxmox-lxc-scan.sh) | Scans the Proxmox host and each running LXC through temporary read-only LVM thin snapshots, removes the snapshots, and writes `summary.json`. If a config, snapshot, or scan fails, the container keeps its previous report and the script exits with status 1. The script deletes reports only for containers that are stopped or deleted. A lock on `/run/trivy-cve-scan.lock` stops a second run from removing the snapshots of a run in progress. |
| Docker container images | [`examples/docker-image-scan.sh`](examples/docker-image-scan.sh) | Scans every unique image from `docker ps` with `trivy image --format json` and writes `<image-slug>.json` per image. |
| Fast-path `summary.json` generator | [`examples/trivy_cve_summary.py`](examples/trivy_cve_summary.py) | Aggregates a directory of raw Trivy JSON reports into a compact `summary.json`. |

The Proxmox script scans LXC root disks only on `STORAGE_NAME`, which defaults to `local-lvm`. A running container on another storage is not scanned. If it has an older report, the script keeps that report and the target reaches WARN after 30 hours and CRIT after 54 hours. The job log says `root disk not on <storage>, not scanned; previous report kept and will go stale`. If the container has no report yet, Checkmk cannot discover a target service for it. To monitor these containers, use a supported `STORAGE_NAME` or provide a separate scan job.

The Docker example keeps reports in the same directory without identifying when an image stops running. A report left by a retired image becomes stale and alerts after the configured target age. Remove that report and regenerate `summary.json` after retiring an image.

### Pin and verify the Trivy binary

The scan scripts run as root or with access to the Docker socket. Following the Trivy supply-chain incident published on 2026-03-19 as [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), install a fixed release, check it against the published SHA-256 checksums and Sigstore signature, and point the scripts at that binary through the `TRIVY` environment variable. Without `TRIVY`, the scripts run the first `trivy` found in `PATH`.

```bash
(
  set -euo pipefail
  VER=0.77.0
  BASE="https://github.com/aquasecurity/trivy/releases/download/v${VER}"
  curl -fsSLO "${BASE}/trivy_${VER}_Linux-64bit.tar.gz"
  curl -fsSLO "${BASE}/trivy_${VER}_Linux-64bit.tar.gz.sigstore.json"
  curl -fsSLO "${BASE}/trivy_${VER}_checksums.txt"

  sha256sum --ignore-missing -c "trivy_${VER}_checksums.txt"

  # Requires cosign: https://docs.sigstore.dev/cosign/system_config/installation/
  cosign verify-blob "trivy_${VER}_Linux-64bit.tar.gz" \
    --bundle "trivy_${VER}_Linux-64bit.tar.gz.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v${VER}"

  install -d "/opt/trivy/${VER}"
  tar -xzf "trivy_${VER}_Linux-64bit.tar.gz" -C "/opt/trivy/${VER}" trivy
)
```

Then run the scan script with `TRIVY=/opt/trivy/0.77.0/trivy`, as in the systemd example below. Trivy documents the signature check in [Signature Verification](https://trivy.dev/docs/latest/getting-started/signature-verification/). Upgrade by repeating these steps with the new version and changing the `TRIVY` path.

### Daily systemd timer example

```ini
# /etc/systemd/system/trivy-cve-scan.service
[Unit]
Description=Daily Trivy CVE scan

[Service]
Type=oneshot
Environment=TRIVY=/opt/trivy/0.77.0/trivy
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

Threshold rules live under Setup, Services, Service monitoring rules, Applications, Processes & Services:

- **Trivy CVE Scan freshness.** This host rule controls the maximum age of the newest report. The default is 30 hours for WARN and 54 hours for CRIT (`108000s` and `194400s`), which fits a daily timer with room for one missed run.
- **Trivy CVE target vulnerabilities.** This rule matches by target name, such as `web01` or `db01`, and sets five optional thresholds:
  - Fixable CRITICAL OS package CVEs default to 1 for WARN and 1 for CRIT.
  - Fixable HIGH OS package CVEs default to 1 for WARN and 100 for CRIT.
  - Fixable CRITICAL application dependency CVEs are unset by default and prefill 1 for WARN and 10 for CRIT when enabled.
  - Fixable HIGH application dependency CVEs are unset by default and prefill 10 for WARN and 50 for CRIT when enabled.
  - The maximum age of this target's last Trivy scan defaults to 30 hours for WARN and 54 hours for CRIT, the same as `Trivy CVE Scan freshness`. The check uses the modification time of the target's report, so one target that keeps failing goes stale even while other targets scan fine. Targets without a report time, such as entries from a custom `summary.json` without `mtime`, skip this check.

OS package CVEs (`Class == "os-pkgs"`) can usually be cleared with `apt`, `dnf`, or `apk` upgrades, while bundled application lockfile CVEs often wait on upstream releases. Keeping application CVEs as metrics by default avoids noisy alerts until you opt in per target.

## Sample agent output

Run `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` on the scanner host, or run `cmk -d <host>` on the Checkmk site, to inspect the raw section:

```text
<<<trivy_cve:sep(0)>>>
{"type":"meta","now":1764720000,"scan_timestamp":1764710000,"target_count":2,"trivy_version":"0.76.2"}
{"type":"target","target":"web01","mtime":1764709000,"os_family":"debian","os_name":"13.0","os_critical":0,"os_high":0,"app_critical":2,"app_high":5,"total":120,"examples":["CVE-2026-0001 pkg 1.0->1.1"]}
{"type":"target","target":"db01","mtime":1764710000,"os_family":"debian","os_name":"12.8","os_critical":1,"os_high":3,"app_critical":0,"app_high":0,"total":45,"examples":["CVE-2026-9999 openssl 3.0->3.1"]}
```

## Troubleshooting

- **No services discovered.** Confirm `RESULTS_DIR` exists and contains `summary.json` or `*.json` Trivy reports readable by the agent user. Run `/usr/lib/check_mk_agent/plugins/mk_trivy_cve` directly and confirm it prints `<<<trivy_cve:sep(0)>>>` with exit code `0`. From the Checkmk site, verify delivery with `cmk -d <host> | grep -A 20 '<<<trivy_cve'` and test discovery with `cmk -IIv --detect-plugins=trivy_cve_scan,trivy_cve_target <host>`.
- **Stale scan age alert.** Check your Trivy timer or cron job and verify `summary.json` or the report file modification times are updating.
- **One `Trivy CVE <target>` service shows an old `Last scan`.** The scan job kept the previous report after a config, snapshot, mount, Trivy, or storage mismatch. Check the job log for `cannot read <config>`, `no rootfs entry`, `snapshot/mount failed`, `Trivy scan of <target> failed`, or `root disk not on <storage>`. Scan age reports the delay. It does not include the cause in Checkmk yet. Monitor the systemd unit or cron job separately if a failure must alert immediately.
- **A target should no longer be monitored.** Delete `<target>.json` from `RESULTS_DIR`. If `summary.json` exists, regenerate it with `examples/trivy_cve_summary.py` or wait for the next successful Proxmox run. Then run service discovery.
- **`Trivy CVE Scan` reports `results directory <path> not found`.** `trivy_cve.cfg` points to a directory that does not exist. Fix `RESULTS_DIR` or run the scan job once to create it.
- **Application CVEs do not alert.** Only fixable OS CVEs alert by default. Enable application CVE thresholds in the `Trivy CVE target vulnerabilities` ruleset for targets where you want them.
- **Ruleset missing after `mkp enable`.** Run `omd reload apache` as the site user and reload the Setup page.
- **Check errors or tracebacks.** Run `cmk --debug -nv <host>` and inspect the package with `mkp list` and `mkp inspect trivy_cve-1.0.1.mkp`.

## Development and contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for Checkmk API rules, local test commands, and pull request requirements. Report security issues through [SECURITY.md](SECURITY.md).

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
