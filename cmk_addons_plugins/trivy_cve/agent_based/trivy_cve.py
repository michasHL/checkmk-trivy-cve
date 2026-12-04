#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Checkmk agent_based v2 plugins for Trivy CVE scan freshness and per-target results."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

DEFAULT_SCAN_AGE_LEVELS = ("fixed", (108000.0, 194400.0))


@dataclass(frozen=True)
class TrivyMeta:
    now: float
    scan_timestamp: float
    target_count: int
    trivy_version: str
    error: str | None = None


@dataclass(frozen=True)
class TrivyTarget:
    target: str
    os_family: str = "?"
    os_name: str = ""
    os_critical: int = 0
    os_high: int = 0
    app_critical: int = 0
    app_high: int = 0
    total: int = 0
    examples: tuple[str, ...] = ()
    mtime: float | None = None
    error: str | None = None


@dataclass(frozen=True)
class TrivySection:
    meta: TrivyMeta | None
    targets: dict[str, TrivyTarget]


def parse_trivy_cve(string_table: StringTable) -> TrivySection:
    meta: TrivyMeta | None = None
    targets: dict[str, TrivyTarget] = {}

    for row in string_table:
        if not row or not row[0].strip():
            continue
        try:
            obj = json.loads(row[0])
        except json.JSONDecodeError:
            continue
        rec_type = obj.get("type")
        if rec_type == "meta":
            meta = TrivyMeta(
                now=float(obj.get("now") or time.time()),
                scan_timestamp=float(obj.get("scan_timestamp") or 0),
                target_count=int(obj.get("target_count") or 0),
                trivy_version=str(obj.get("trivy_version") or ""),
                error=obj.get("error"),
            )
        elif rec_type == "target":
            name = str(obj.get("target") or "").strip()
            if not name:
                continue
            targets[name] = TrivyTarget(
                target=name,
                os_family=str(obj.get("os_family") or "?"),
                os_name=str(obj.get("os_name") or ""),
                os_critical=int(obj.get("os_critical") or 0),
                os_high=int(obj.get("os_high") or 0),
                app_critical=int(obj.get("app_critical") or 0),
                app_high=int(obj.get("app_high") or 0),
                total=int(obj.get("total") or 0),
                examples=tuple(str(x) for x in (obj.get("examples") or [])),
                mtime=_parse_mtime(obj.get("mtime")),
                error=obj.get("error"),
            )

    return TrivySection(meta=meta, targets=targets)


def _parse_mtime(raw: Any) -> float | None:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def discover_trivy_cve_scan(section: TrivySection) -> DiscoveryResult:
    if section.meta is not None:
        yield Service()


def check_trivy_cve_scan(
    params: Mapping[str, Any],
    section: TrivySection,
) -> CheckResult:
    meta = section.meta
    if meta is None:
        return
    if meta.error:
        yield Result(state=State.CRIT, summary=f"Trivy scan error: {meta.error}")
        return
    if meta.scan_timestamp <= 0 or meta.target_count == 0:
        yield Result(state=State.CRIT, summary="No Trivy scan results yet")
        return

    age = max(0.0, meta.now - meta.scan_timestamp)
    yield from check_levels(
        value=age,
        levels_upper=params.get("scan_age", DEFAULT_SCAN_AGE_LEVELS),
        metric_name="trivy_cve_scan_age",
        label="Last scan",
        render_func=render.timespan,
    )
    yield Metric("trivy_cve_targets", meta.target_count)
    ver_suffix = f", Trivy {meta.trivy_version}" if meta.trivy_version else ""
    yield Result(state=State.OK, summary=f"{meta.target_count} targets{ver_suffix}")


def discover_trivy_cve_target(section: TrivySection) -> DiscoveryResult:
    for name in sorted(section.targets):
        yield Service(item=name)


def check_trivy_cve_target(
    item: str,
    params: Mapping[str, Any],
    section: TrivySection,
) -> CheckResult:
    target = section.targets.get(item)
    if target is None:
        return
    if target.error:
        yield Result(state=State.UNKNOWN, summary=f"Result unreadable: {target.error}")
        return

    yield from check_levels(
        value=target.os_critical,
        levels_upper=params.get("os_critical_levels", ("fixed", (1, 1))),
        metric_name="trivy_os_critical",
        label="OS critical fixable",
        render_func=lambda v: str(int(v)),
    )
    yield from check_levels(
        value=target.os_high,
        levels_upper=params.get("os_high_levels", ("fixed", (1, 100))),
        metric_name="trivy_os_high",
        label="OS high fixable",
        render_func=lambda v: str(int(v)),
    )
    yield from check_levels(
        value=target.app_critical,
        levels_upper=params.get("app_critical_levels"),
        metric_name="trivy_app_critical",
        label="App critical fixable",
        render_func=lambda v: str(int(v)),
    )
    yield from check_levels(
        value=target.app_high,
        levels_upper=params.get("app_high_levels"),
        metric_name="trivy_app_high",
        label="App high fixable",
        render_func=lambda v: str(int(v)),
    )
    yield Metric("trivy_cves_total", target.total)

    if target.mtime is not None:
        now = section.meta.now if section.meta is not None else time.time()
        yield from check_levels(
            value=max(0.0, now - target.mtime),
            levels_upper=params.get("scan_age", DEFAULT_SCAN_AGE_LEVELS),
            label="Last scan",
            render_func=render.timespan,
        )

    os_label = f"{target.os_family} {target.os_name}".strip()
    summary = f"OS {os_label}, {target.total} total CVEs"
    details = None
    if target.examples:
        details = "Fixable examples:\n" + "\n".join(f"- {ex}" for ex in target.examples)
    yield Result(state=State.OK, summary=summary, details=details)


agent_section_trivy_cve = AgentSection(
    name="trivy_cve",
    parse_function=parse_trivy_cve,
)

check_plugin_trivy_cve_scan = CheckPlugin(
    name="trivy_cve_scan",
    sections=["trivy_cve"],
    service_name="Trivy CVE Scan",
    discovery_function=discover_trivy_cve_scan,
    check_function=check_trivy_cve_scan,
    check_default_parameters={"scan_age": DEFAULT_SCAN_AGE_LEVELS},
    check_ruleset_name="trivy_cve_scan",
)

check_plugin_trivy_cve_target = CheckPlugin(
    name="trivy_cve_target",
    sections=["trivy_cve"],
    service_name="Trivy CVE %s",
    discovery_function=discover_trivy_cve_target,
    check_function=check_trivy_cve_target,
    check_default_parameters={
        "os_critical_levels": ("fixed", (1, 1)),
        "os_high_levels": ("fixed", (1, 100)),
        "scan_age": DEFAULT_SCAN_AGE_LEVELS,
    },
    check_ruleset_name="trivy_cve_target",
)
