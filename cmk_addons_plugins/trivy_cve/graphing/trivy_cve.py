#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Checkmk graphing v1 definitions (metrics, graphs, perfometers) for trivy_cve."""

from __future__ import annotations

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph
from cmk.graphing.v1.metrics import (
    Color,
    DecimalNotation,
    Metric,
    StrictPrecision,
    TimeNotation,
    Unit,
)
from cmk.graphing.v1.perfometers import (
    Closed,
    FocusRange,
    Open,
    Perfometer,
    Stacked,
)

UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
UNIT_TIME = Unit(TimeNotation())

metric_trivy_cve_scan_age = Metric(
    name="trivy_cve_scan_age",
    title=Title("Trivy CVE scan age"),
    unit=UNIT_TIME,
    color=Color.BLUE,
)

metric_trivy_cve_targets = Metric(
    name="trivy_cve_targets",
    title=Title("Trivy CVE scanned targets"),
    unit=UNIT_COUNT,
    color=Color.CYAN,
)

metric_trivy_os_critical = Metric(
    name="trivy_os_critical",
    title=Title("Fixable CRITICAL OS CVEs"),
    unit=UNIT_COUNT,
    color=Color.RED,
)

metric_trivy_os_high = Metric(
    name="trivy_os_high",
    title=Title("Fixable HIGH OS CVEs"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)

metric_trivy_app_critical = Metric(
    name="trivy_app_critical",
    title=Title("Fixable CRITICAL app CVEs"),
    unit=UNIT_COUNT,
    color=Color.PURPLE,
)

metric_trivy_app_high = Metric(
    name="trivy_app_high",
    title=Title("Fixable HIGH app CVEs"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)

metric_trivy_cves_total = Metric(
    name="trivy_cves_total",
    title=Title("Total CVEs (incl. unfixable)"),
    unit=UNIT_COUNT,
    color=Color.GRAY,
)

graph_trivy_fixable_cves = Graph(
    name="trivy_fixable_cves",
    title=Title("Trivy Fixable CVEs (OS and Application)"),
    compound_lines=[
        "trivy_os_critical",
        "trivy_os_high",
        "trivy_app_critical",
        "trivy_app_high",
    ],
)

perfometer_trivy_cve_scan_age = Perfometer(
    name="trivy_cve_scan_age",
    focus_range=FocusRange(Closed(0), Open(194400)),
    segments=["trivy_cve_scan_age"],
)

perfometer_trivy_cve_target = Stacked(
    name="trivy_cve_target",
    lower=Perfometer(
        name="trivy_os_fixable",
        focus_range=FocusRange(Closed(0), Open(20)),
        segments=["trivy_os_critical", "trivy_os_high"],
    ),
    upper=Perfometer(
        name="trivy_app_fixable",
        focus_range=FocusRange(Closed(0), Open(100)),
        segments=["trivy_app_critical", "trivy_app_high"],
    ),
)
