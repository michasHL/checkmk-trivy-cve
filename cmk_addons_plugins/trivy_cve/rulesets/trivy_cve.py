#!/usr/bin/env python3
# Copyright (C) 2026 Michael Kranz <michasHL> - License: GNU General Public License v2
"""Checkmk rulesets v1 definitions for trivy_cve."""

from __future__ import annotations

from cmk.rulesets.v1 import Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    SimpleLevels,
    TimeMagnitude,
    TimeSpan,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)


def _scan_age_element(title: Title) -> DictElement:
    return DictElement(
        parameter_form=SimpleLevels(
            title=title,
            level_direction=LevelDirection.UPPER,
            form_spec_template=TimeSpan(
                displayed_magnitudes=[
                    TimeMagnitude.DAY,
                    TimeMagnitude.HOUR,
                    TimeMagnitude.MINUTE,
                ]
            ),
            prefill_fixed_levels=DefaultValue((108000.0, 194400.0)),
        ),
        required=False,
    )


def _form_trivy_cve_scan() -> Dictionary:
    return Dictionary(
        elements={
            "scan_age": _scan_age_element(Title("Maximum age of the last Trivy CVE scan")),
        },
    )


rule_spec_trivy_cve_scan = CheckParameters(
    name="trivy_cve_scan",
    title=Title("Trivy CVE Scan freshness"),
    topic=Topic.APPLICATIONS,
    parameter_form=_form_trivy_cve_scan,
    condition=HostCondition(),
)


def _form_trivy_cve_target() -> Dictionary:
    return Dictionary(
        elements={
            "os_critical_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Fixable CRITICAL OS package CVEs"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Integer(),
                    prefill_fixed_levels=DefaultValue((1, 1)),
                ),
                required=False,
            ),
            "os_high_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Fixable HIGH OS package CVEs"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Integer(),
                    prefill_fixed_levels=DefaultValue((1, 100)),
                ),
                required=False,
            ),
            "app_critical_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Fixable CRITICAL application dependency CVEs"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Integer(),
                    prefill_fixed_levels=DefaultValue((1, 10)),
                ),
                required=False,
            ),
            "app_high_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Fixable HIGH application dependency CVEs"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Integer(),
                    prefill_fixed_levels=DefaultValue((10, 50)),
                ),
                required=False,
            ),
            "scan_age": _scan_age_element(Title("Maximum age of this target's last Trivy scan")),
        },
    )


rule_spec_trivy_cve_target = CheckParameters(
    name="trivy_cve_target",
    title=Title("Trivy CVE target vulnerabilities"),
    topic=Topic.APPLICATIONS,
    parameter_form=_form_trivy_cve_target,
    condition=HostAndItemCondition(item_title=Title("Target name")),
)
