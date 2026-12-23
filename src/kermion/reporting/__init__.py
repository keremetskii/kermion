"""Modular Anti-Slop CTI Reporting Engine with Custom Style & Template Ingestion."""

from .generator import GeneratedReport, MicroSlotReportGenerator, compile_factsheet_from_store
from .html_report import render_interactive_html_report
from .linter import CTIReportLinter, LintReport, LintViolation
from .profiles import (
    BUILTIN_STYLE_PROFILES,
    FactItem,
    FactSheet,
    FactType,
    FormattingSpec,
    IndicatorRecord,
    RenderMode,
    SectionSlotSpec,
    StyleProfile,
    StylometricTargets,
    defang_indicator,
    get_builtin_profile,
)
from .style_extractor import extract_style_profile_from_files, extract_style_profile_from_texts

__all__ = [
    "BUILTIN_STYLE_PROFILES",
    "CTIReportLinter",
    "FactItem",
    "FactSheet",
    "FactType",
    "FormattingSpec",
    "GeneratedReport",
    "IndicatorRecord",
    "LintReport",
    "LintViolation",
    "MicroSlotReportGenerator",
    "RenderMode",
    "SectionSlotSpec",
    "StyleProfile",
    "StylometricTargets",
    "compile_factsheet_from_store",
    "defang_indicator",
    "extract_style_profile_from_files",
    "extract_style_profile_from_texts",
    "get_builtin_profile",
    "render_interactive_html_report",
]
