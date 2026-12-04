#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Unit tests for the trivy_cve Checkmk MKP and mk_trivy_cve agent plugin."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()
