#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Unit tests for the trivy_cve Checkmk MKP and mk_trivy_cve agent plugin."""

from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))
sys.path.insert(0, str(REPO_ROOT / "cmk_addons_plugins"))

from _cmk_stub import ensure_cmk_v2  # noqa: E402

ensure_cmk_v2()

from cmk.agent_based.v2 import Result, Service, State  # noqa: E402
from trivy_cve.agent_based import trivy_cve  # noqa: E402


def _load_agent_plugin():
    plugin_path = REPO_ROOT / "agents" / "plugins" / "mk_trivy_cve"
    loader = importlib.machinery.SourceFileLoader("mk_trivy_cve", str(plugin_path))
    spec = importlib.util.spec_from_loader("mk_trivy_cve", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _load_summary_script():
    script_path = REPO_ROOT / "examples" / "trivy_cve_summary.py"
    spec = importlib.util.spec_from_file_location("trivy_cve_summary", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MINIMAL_REPORT = {"Metadata": {"OS": {"Family": "debian", "Name": "12.8"}}, "Results": []}


class TestTrivyCveCheck(unittest.TestCase):
    def _sample_section(self) -> trivy_cve.TrivySection:
        raw = [
            [
                json.dumps(
                    {
                        "type": "meta",
                        "now": 200000,
                        "scan_timestamp": 190000,
                        "target_count": 2,
                        "trivy_version": "0.76.2",
                    }
                )
            ],
            [
                json.dumps(
                    {
                        "type": "target",
                        "target": "web01",
                        "os_family": "debian",
                        "os_name": "13.0",
                        "os_critical": 0,
                        "os_high": 0,
                        "app_critical": 2,
                        "app_high": 5,
                        "total": 120,
                        "examples": ["CVE-2026-0001 pkg 1.0->1.1"],
                    }
                )
            ],
            [
                json.dumps(
                    {
                        "type": "target",
                        "target": "db01",
                        "os_family": "debian",
                        "os_name": "12.8",
                        "os_critical": 1,
                        "os_high": 3,
                        "app_critical": 0,
                        "app_high": 0,
                        "total": 45,
                        "examples": ["CVE-2026-9999 openssl 3.0->3.1"],
                    }
                )
            ],
        ]
        return trivy_cve.parse_trivy_cve(raw)

    def test_scan_freshness(self) -> None:
        sec = self._sample_section()
        self.assertEqual(list(trivy_cve.discover_trivy_cve_scan(sec)), [Service()])
        res = list(trivy_cve.check_trivy_cve_scan({}, sec))
        self.assertTrue(all(r.state == State.OK for r in res if isinstance(r, Result)))

        stale = list(trivy_cve.check_trivy_cve_scan({"scan_age": ("fixed", (3600.0, 7200.0))}, sec))
        self.assertIn(State.CRIT, [r.state for r in stale if isinstance(r, Result)])

    def test_scan_error_and_empty(self) -> None:
        err_sec = trivy_cve.parse_trivy_cve(
            [[json.dumps({"type": "meta", "now": 200000, "error": "summary.json unreadable"})]]
        )
        err_res = [r for r in trivy_cve.check_trivy_cve_scan({}, err_sec) if isinstance(r, Result)]
        self.assertEqual(err_res[0].state, State.CRIT)

        empty_sec = trivy_cve.parse_trivy_cve(
            [[json.dumps({"type": "meta", "now": 200000, "scan_timestamp": 0, "target_count": 0})]]
        )
        empty_res = [
            r for r in trivy_cve.check_trivy_cve_scan({}, empty_sec) if isinstance(r, Result)
        ]
        self.assertEqual(empty_res[0].state, State.CRIT)

    def test_target_thresholds(self) -> None:
        sec = self._sample_section()
        items = [s.item for s in trivy_cve.discover_trivy_cve_target(sec)]
        self.assertEqual(items, ["db01", "web01"])

        # web01 has 0 OS fixable -> OK by default (app CVEs tracked as metrics only)
        web_res = list(trivy_cve.check_trivy_cve_target("web01", {}, sec))
        self.assertTrue(all(r.state == State.OK for r in web_res if isinstance(r, Result)))

        # db01 has 1 OS critical -> CRIT by default
        db_res = list(trivy_cve.check_trivy_cve_target("db01", {}, sec))
        self.assertIn(State.CRIT, [r.state for r in db_res if isinstance(r, Result)])

        # Opting into app_critical_levels alerts on web01
        web_app = list(
            trivy_cve.check_trivy_cve_target(
                "web01", {"app_critical_levels": ("fixed", (1, 10))}, sec
            )
        )
        self.assertIn(State.WARN, [r.state for r in web_app if isinstance(r, Result)])

    def test_target_unreadable_returns_unknown(self) -> None:
        sec = trivy_cve.parse_trivy_cve(
            [[json.dumps({"type": "target", "target": "broken01", "error": "bad json"})]]
        )
        res = [
            r
            for r in trivy_cve.check_trivy_cve_target("broken01", {}, sec)
            if isinstance(r, Result)
        ]
        self.assertEqual(res[0].state, State.UNKNOWN)

    def _age_section(self, **target_fields: object) -> trivy_cve.TrivySection:
        meta = {"type": "meta", "now": 200000, "scan_timestamp": 199000, "target_count": 1}
        target = {"type": "target", "target": "web01", **target_fields}
        return trivy_cve.parse_trivy_cve([[json.dumps(meta)], [json.dumps(target)]])

    def _age_results(self, sec: trivy_cve.TrivySection, params: dict) -> list[Result]:
        return [
            r
            for r in trivy_cve.check_trivy_cve_target("web01", params, sec)
            if isinstance(r, Result) and r.summary.startswith("Last scan")
        ]

    def test_target_scan_age_uses_per_target_mtime(self) -> None:
        # Issue #1 (2): a stale target must not hide behind a fresh scan of another target.
        fresh = self._age_results(self._age_section(mtime=190000), {})
        self.assertEqual([r.state for r in fresh], [State.OK])

        stale = self._age_results(self._age_section(mtime=1000), {})
        self.assertEqual([r.state for r in stale], [State.CRIT])

        custom = self._age_results(
            self._age_section(mtime=190000), {"scan_age": ("fixed", (3600.0, 7200.0))}
        )
        self.assertEqual([r.state for r in custom], [State.CRIT])

        disabled = self._age_results(
            self._age_section(mtime=1000), {"scan_age": ("no_levels", None)}
        )
        self.assertEqual([r.state for r in disabled], [State.OK])

    def test_target_without_mtime_skips_age_check(self) -> None:
        self.assertEqual(self._age_results(self._age_section(), {}), [])


class TestMkTrivyCveAgentPlugin(unittest.TestCase):
    def setUp(self) -> None:
        self.plugin = _load_agent_plugin()

    def test_raw_json_reports_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            cfg_dir = tmp_path / "cfg"
            res_dir = tmp_path / "results"
            cfg_dir.mkdir()
            res_dir.mkdir()

            (cfg_dir / "trivy_cve.cfg").write_text(
                f"RESULTS_DIR={res_dir}\nTRIVY_VERSION=0.76.2\n",
                encoding="utf-8",
            )
            sample_report = {
                "Metadata": {"OS": {"Family": "debian", "Name": "12.8"}},
                "Results": [
                    {
                        "Class": "os-pkgs",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-1111",
                                "PkgName": "openssl",
                                "InstalledVersion": "3.0.1",
                                "FixedVersion": "3.0.2",
                                "Severity": "CRITICAL",
                            },
                            {
                                "VulnerabilityID": "CVE-2026-2222",
                                "PkgName": "curl",
                                "InstalledVersion": "8.0.0",
                                "FixedVersion": "",
                                "Severity": "HIGH",
                            },
                        ],
                    },
                    {
                        "Class": "lang-pkgs",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-3333",
                                "PkgName": "urllib3",
                                "InstalledVersion": "1.26.0",
                                "FixedVersion": "1.26.19",
                                "Severity": "HIGH",
                            }
                        ],
                    },
                ],
            }
            (res_dir / "web01.json").write_text(json.dumps(sample_report), encoding="utf-8")

            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"MK_CONFDIR": str(cfg_dir)}), redirect_stdout(buf):
                rc = self.plugin.main()

            self.assertEqual(rc, 0)
            lines = buf.getvalue().strip().splitlines()
            self.assertEqual(lines[0], "<<<trivy_cve:sep(0)>>>")
            meta = json.loads(lines[1])
            target = json.loads(lines[2])
            self.assertEqual(meta["target_count"], 1)
            self.assertEqual(meta["trivy_version"], "0.76.2")
            self.assertEqual(target["target"], "web01")
            self.assertEqual(target["os_critical"], 1)
            self.assertEqual(target["os_high"], 0)
            self.assertEqual(target["app_high"], 1)
            self.assertEqual(target["total"], 3)

    def test_summary_json_fast_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            cfg_dir = tmp_path / "cfg"
            res_dir = tmp_path / "results"
            cfg_dir.mkdir()
            res_dir.mkdir()

            (cfg_dir / "trivy_cve.cfg").write_text(
                f"RESULTS_DIR={res_dir}\n",
                encoding="utf-8",
            )
            summary = {
                "scan_timestamp": 1764710000,
                "trivy_version": "0.76.2",
                "targets": [
                    {
                        "target": "db01",
                        "os_family": "ubuntu",
                        "os_name": "24.04",
                        "os_critical": 0,
                        "os_high": 2,
                        "app_critical": 0,
                        "app_high": 0,
                        "total": 12,
                        "examples": ["CVE-2026-4444 glibc 2.39->2.39-1"],
                    }
                ],
            }
            (res_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"MK_CONFDIR": str(cfg_dir)}), redirect_stdout(buf):
                rc = self.plugin.main()

            self.assertEqual(rc, 0)
            lines = buf.getvalue().strip().splitlines()
            self.assertEqual(lines[0], "<<<trivy_cve:sep(0)>>>")
            meta = json.loads(lines[1])
            target = json.loads(lines[2])
            self.assertEqual(meta["scan_timestamp"], 1764710000)
            self.assertEqual(target["type"], "target")
            self.assertEqual(target["target"], "db01")
            self.assertEqual(target["os_high"], 2)

    def _run_plugin(self, env: dict[str, str]) -> str:
        buf = io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(buf):
            self.assertEqual(self.plugin.main(), 0)
        return buf.getvalue()

    def test_hidden_temp_reports_are_ignored(self) -> None:
        # Issue #1 (4): scanners write .<name>.json first; those are not finished reports.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            res_dir = tmp_path / "results"
            res_dir.mkdir()
            (tmp_path / "trivy_cve.cfg").write_text(f"RESULTS_DIR={res_dir}\n", encoding="utf-8")
            (res_dir / "web01.json").write_text(json.dumps(MINIMAL_REPORT), encoding="utf-8")
            (res_dir / ".db01.json").write_text('{"Results": [', encoding="utf-8")

            lines = self._run_plugin({"MK_CONFDIR": tmp}).strip().splitlines()

            meta = json.loads(lines[1])
            targets = [json.loads(line)["target"] for line in lines[2:]]
            self.assertEqual(meta["target_count"], 1)
            self.assertEqual(targets, ["web01"])

    def test_missing_results_dir_with_config_reports_error(self) -> None:
        # Issue #1 (5): a configured but missing RESULTS_DIR must turn the scan service CRIT.
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "does-not-exist"
            (pathlib.Path(tmp) / "trivy_cve.cfg").write_text(
                f"RESULTS_DIR={missing}\n", encoding="utf-8"
            )

            lines = self._run_plugin({"MK_CONFDIR": tmp}).strip().splitlines()

            self.assertEqual(lines[0], "<<<trivy_cve:sep(0)>>>")
            meta = json.loads(lines[1])
            self.assertEqual(meta["type"], "meta")
            self.assertIn(str(missing), meta["error"])

            sec = trivy_cve.parse_trivy_cve([[line] for line in lines[1:]])
            res = [r for r in trivy_cve.check_trivy_cve_scan({}, sec) if isinstance(r, Result)]
            self.assertEqual(res[0].state, State.CRIT)
            self.assertIn(str(missing), res[0].summary)

    def test_missing_results_dir_without_config_stays_silent(self) -> None:
        # Hosts without trivy_cve.cfg and without the default directory do not use Trivy.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            with (
                mock.patch.object(self.plugin, "DEFAULT_CFG", tmp_path / "none.cfg"),
                mock.patch.object(self.plugin, "DEFAULT_RESULTS_DIR", tmp_path / "missing"),
            ):
                out = self._run_plugin({"MK_CONFDIR": tmp})
            self.assertEqual(out, "")


class TestTrivyCveSummaryScript(unittest.TestCase):
    def test_hidden_temp_reports_are_ignored(self) -> None:
        # Issue #1 (4)
        summary = _load_summary_script()
        with tempfile.TemporaryDirectory() as tmp:
            res_dir = pathlib.Path(tmp)
            (res_dir / "web01.json").write_text(json.dumps(MINIMAL_REPORT), encoding="utf-8")
            (res_dir / ".db01.json").write_text('{"Results": [', encoding="utf-8")

            payload = summary.summarize_directory(res_dir)

            self.assertEqual([t["target"] for t in payload["targets"]], ["web01"])


_STUBS = {
    "hostname": "echo pve01\n",
    "pct": textwrap.dedent(
        """\
        [ -n "${STUB_PCT_FAIL:-}" ] && exit 1
        cat "$STUB_PCT_LIST"
        """
    ),
    "lvcreate": textwrap.dedent(
        """\
        echo "lvcreate $*" >>"$STUB_LOG"
        for id in ${STUB_LVCREATE_FAIL:-}; do
          case "$*" in *"cvescan-${id} "*) exit 5 ;; esac
        done
        exit 0
        """
    ),
    "lvchange": "exit 0\n",
    "mount": 'echo "mount $*" >>"$STUB_LOG"\n',
    "umount": "exit 0\n",
    "mountpoint": "exit 1\n",
    "lvs": textwrap.dedent(
        """\
        case "$*" in *--noheadings*) cat "${STUB_LVS_LIST:-/dev/null}" ;; *) exit 5 ;; esac
        """
    ),
    "lvremove": 'echo "lvremove $*" >>"$STUB_LOG"\n',
    "trivy": textwrap.dedent(
        """\
        echo "trivy $*" >>"$STUB_LOG"
        case "$*" in *--version*) echo "Version: 0.0.0-test"; exit 0 ;; esac
        case "$*" in *--download-db-only*) exit 0 ;; esac
        out=""; prev=""; target=""
        for a in "$@"; do
          [ "$prev" = "-o" ] && out=$a
          prev=$a; target=$a
        done
        for f in ${STUB_TRIVY_FAIL:-}; do
          [ "$target" = "$f" ] && exit 1
        done
        printf '%s\\n' '{"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[]}' >"$out"
        """
    ),
}


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class TestProxmoxLxcScanScript(unittest.TestCase):
    """Runs examples/proxmox-lxc-scan.sh against stubbed pct/LVM/mount/trivy commands."""

    SCRIPT = REPO_ROOT / "examples" / "proxmox-lxc-scan.sh"
    OLD_MTIME = 1_000_000_000

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.out = self.tmp / "out"
        self.mnt = self.tmp / "mnt"
        self.conf = self.tmp / "lxc"
        self.bin = self.tmp / "bin"
        for d in (self.out, self.conf, self.bin):
            d.mkdir()
        for name, body in _STUBS.items():
            stub = self.bin / name
            stub.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            stub.chmod(0o755)
        self.log = self.tmp / "stub.log"
        self.log.touch()
        self.pct_list = self.tmp / "pct-list"
        self.lock = self.tmp / "scan.lock"
        self.env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "OUT_DIR": str(self.out),
            "MNT_DIR": str(self.mnt),
            "CACHE_DIR": str(self.tmp / "cache"),
            "PVE_LXC_CONF_DIR": str(self.conf),
            "LOCK_FILE": str(self.lock),
            "STUB_LOG": str(self.log),
            "STUB_PCT_LIST": str(self.pct_list),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _container(
        self, ctid: int, name: str, status: str = "running", storage: str = "local-lvm"
    ) -> None:
        (self.conf / f"{ctid}.conf").write_text(
            f"hostname: {name}\nrootfs: {storage}:vm-{ctid}-disk-0,size=8G\n", encoding="utf-8"
        )
        with self.pct_list.open("a", encoding="utf-8") as fh:
            if fh.tell() == 0:
                fh.write("VMID       Status     Lock         Name\n")
            fh.write(f"{ctid}        {status}                 {name}\n")

    def _old_report(self, name: str) -> pathlib.Path:
        path = self.out / f"{name}.json"
        path.write_text(json.dumps(MINIMAL_REPORT), encoding="utf-8")
        os.utime(path, (self.OLD_MTIME, self.OLD_MTIME))
        return path

    def _run(self, **extra_env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.SCRIPT)],
            env={**self.env, **extra_env},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_happy_path_scans_host_and_running_containers(self) -> None:
        self._container(101, "web01")
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((self.out / "pve01.json").is_file())
        self.assertTrue((self.out / "web01.json").is_file())
        summary = json.loads((self.out / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(t["target"] for t in summary["targets"]), ["pve01", "web01"])

    def test_snapshot_failure_keeps_previous_report(self) -> None:
        # Issue #1 (1): a transient lvcreate/mount error must not delete the last good report.
        self._container(101, "web01")
        self._container(102, "db01")
        web = self._old_report("web01")

        proc = self._run(STUB_LVCREATE_FAIL="101")

        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(web.is_file(), "previous report of a running container was deleted")
        self.assertEqual(int(web.stat().st_mtime), self.OLD_MTIME)
        self.assertTrue((self.out / "db01.json").is_file())
        summary = json.loads((self.out / "summary.json").read_text(encoding="utf-8"))
        targets = {t["target"]: t for t in summary["targets"]}
        self.assertEqual(targets["web01"]["mtime"], self.OLD_MTIME)

    def test_running_container_on_other_storage_keeps_previous_report(self) -> None:
        self._container(101, "web01", storage="ceph-pool")
        web = self._old_report("web01")

        proc = self._run()

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(web.is_file())
        self.assertEqual(int(web.stat().st_mtime), self.OLD_MTIME)
        self.assertIn("root disk not on local-lvm", proc.stderr)
        self.assertIn("web01", proc.stderr)
        self.assertIn("previous report kept and will go stale", proc.stderr)

    def test_pruning_does_not_delete_reports_when_keep_list_is_large(self) -> None:
        self._container(101, "web01")
        self._container(102, "x" * 300_000, storage="ceph-pool")
        removed = self._old_report("gone01")

        proc = self._run()

        self.assertEqual(proc.returncode, 0, proc.stderr[:500])
        self.assertTrue((self.out / "pve01.json").is_file())
        self.assertTrue((self.out / "web01.json").is_file())
        self.assertFalse(removed.exists())
        summary = json.loads((self.out / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(target["target"] for target in summary["targets"]), ["pve01", "web01"]
        )

    def test_container_on_other_storage_without_report_is_not_discovered(self) -> None:
        self._container(101, "web01", storage="ceph-pool")

        proc = self._run()

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.out / "web01.json").exists())
        summary = json.loads((self.out / "summary.json").read_text(encoding="utf-8"))
        self.assertNotIn("web01", [target["target"] for target in summary["targets"]])

    def test_unreadable_container_config_fails_without_pruning_reports(self) -> None:
        self._container(101, "web01")
        (self.conf / "101.conf").unlink()
        web = self._old_report("web01")
        unrelated = self._old_report("gone01")

        proc = self._run()

        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(web.is_file())
        self.assertEqual(int(web.stat().st_mtime), self.OLD_MTIME)
        self.assertTrue(unrelated.is_file())
        self.assertIn("cannot read", proc.stderr)
        self.assertNotIn("root disk not on", proc.stderr)
        self.assertNotIn("lvcreate", self.log.read_text(encoding="utf-8"))

    def test_readable_config_without_rootfs_fails_and_keeps_report(self) -> None:
        self._container(101, "web01")
        (self.conf / "101.conf").write_text("hostname: web01\n", encoding="utf-8")
        web = self._old_report("web01")

        proc = self._run()

        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(web.is_file())
        self.assertEqual(int(web.stat().st_mtime), self.OLD_MTIME)
        self.assertIn("no rootfs entry", proc.stderr)

    def test_trivy_failure_keeps_previous_report_and_fails(self) -> None:
        # Issue #1 (2): scan_target must report Trivy failures to its caller.
        self._container(101, "web01")
        web = self._old_report("web01")

        proc = self._run(STUB_TRIVY_FAIL=str(self.mnt / "101"))

        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(web.is_file())
        self.assertEqual(int(web.stat().st_mtime), self.OLD_MTIME)

    def test_reports_of_stopped_or_deleted_containers_are_removed(self) -> None:
        self._container(101, "web01")
        self._container(102, "old01", status="stopped")
        stopped = self._old_report("old01")
        deleted = self._old_report("gone01")

        proc = self._run()

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(stopped.exists())
        self.assertFalse(deleted.exists())

    def test_pct_failure_does_not_prune_reports(self) -> None:
        self._container(101, "web01")
        web = self._old_report("web01")

        proc = self._run(STUB_PCT_FAIL="1")

        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(web.is_file())

    def test_concurrent_run_does_not_touch_active_snapshots(self) -> None:
        # Issue #1 (3): a second run must not unmount or remove the first run's snapshots.
        self._container(101, "web01")
        lvs_list = self.tmp / "lvs-list"
        lvs_list.write_text("  cvescan-101\n", encoding="utf-8")
        active_mount = self.mnt / "101"
        active_mount.mkdir(parents=True)

        with self.lock.open("w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            proc = self._run(STUB_LVS_LIST=str(lvs_list))

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already running", proc.stderr)
        self.assertNotIn("lvremove", self.log.read_text(encoding="utf-8"))
        self.assertNotIn("trivy", self.log.read_text(encoding="utf-8"))
        self.assertTrue(active_mount.is_dir())


if __name__ == "__main__":
    unittest.main()
