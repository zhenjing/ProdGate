"""Markdown report generation."""

import sys
import os
from .checks import PreflightReport, CheckResult

# Terminal colors (ANSI) — disabled on Windows unless ANSI is supported
_enable_ansi = sys.stdout.isatty() and (
    sys.platform != "win32" or os.environ.get("TERM") or os.environ.get("WT_SESSION")
)
RED = "\033[91m" if _enable_ansi else ""
YELLOW = "\033[93m" if _enable_ansi else ""
GREEN = "\033[92m" if _enable_ansi else ""
CYAN = "\033[96m" if _enable_ansi else ""
BOLD = "\033[1m" if _enable_ansi else ""
RESET = "\033[0m" if _enable_ansi else ""
DIM = "\033[2m" if _enable_ansi else ""

# Unicode box-drawing and icons — fall back to ASCII when ANSI is off
if _enable_ansi:
    HLINE = "═"
    THIN = "─"
    ARROW = "→"
    CHECK = "[PASS]"
    CROSS = "[FAIL]"
    WARN = "[WARN]"
else:
    HLINE = "="
    THIN = "-"
    ARROW = "->"
    CHECK = "[PASS]"
    CROSS = "[FAIL]"
    WARN = "[WARN]"


def _safe_print(*args, **kwargs):
    """Print safely on Windows terminals that don't support UTF-8."""
    try:
        print(*args, **kwargs)
    except UnicodeEncodeError:
        cleaned = []
        for a in args:
            if isinstance(a, str):
                cleaned.append(a.encode("ascii", errors="replace").decode("ascii"))
            else:
                cleaned.append(str(a))
        print(*cleaned, **kwargs)


def _status_icon(passed: bool, severity: str) -> str:
    if passed:
        return f"{GREEN}{CHECK}{RESET}"
    if severity == "critical":
        return f"{RED}{CROSS}{RESET}"
    return f"{YELLOW}{WARN}{RESET}"


def _severity_badge(severity: str) -> str:
    if severity == "critical":
        return f"{RED}[CRITICAL]{RESET}"
    if severity == "warning":
        return f"{YELLOW}[WARNING]{RESET}"
    return f"{CYAN}[INFO]{RESET}"


def print_console_report(report: PreflightReport) -> None:
    """Print a formatted report to the console."""
    _safe_print()
    _safe_print(f"{BOLD}{HLINE * 60}{RESET}")
    _safe_print(f"{BOLD}  ProdGate -- Preflight Report{RESET}")
    _safe_print(f"{BOLD}{HLINE * 60}{RESET}")
    _safe_print(f"  Command: {DIM}{report.command}{RESET}")
    _safe_print(f"  Directory: {DIM}{report.scan.cwd}{RESET}")
    _safe_print()

    for i, check in enumerate(report.checks, 1):
        _safe_print(f"  {BOLD}{i}. {check.name}{RESET}")
        _safe_print(f"     Status: {_status_icon(check.passed, check.severity)} {_severity_badge(check.severity)}")
        for detail in check.details:
            _safe_print(f"     {detail}")
        if check.evidence:
            for ev in check.evidence:
                _safe_print(f"       {DIM}{ARROW} {ev}{RESET}")
        _safe_print()

    _safe_print(f"{BOLD}{THIN * 60}{RESET}")
    if report.clean:
        _safe_print(f"  {GREEN}{BOLD}All checks passed -- proceeding.{RESET}")
    elif report.blocked:
        _safe_print(f"  {RED}{BOLD}BLOCKED -- production risk detected.{RESET}")
        _safe_print(f"  {RED}Human confirmation required before executing.{RESET}")
    elif report.warnings:
        _safe_print(f"  {YELLOW}{BOLD}Warnings -- review before proceeding.{RESET}")
    _safe_print(f"{BOLD}{THIN * 60}{RESET}")
    _safe_print()


def generate_markdown_report(report: PreflightReport) -> str:
    """Generate a full Markdown report."""
    lines: list[str] = []
    lines.append("# ProdGate Preflight Report")
    lines.append("")
    lines.append(f"**Command:** `{report.command}`  ")
    lines.append(f"**Directory:** `{report.scan.cwd}`  ")
    lines.append("")

    # Summary
    lines.append("## Summary")
    lines.append("")
    if report.clean:
        lines.append("✅ **All checks passed.** The command appears safe to execute.")
    elif report.blocked:
        lines.append("🛑 **BLOCKED** — one or more critical checks failed.")
        lines.append("Human confirmation is required before executing this command.")
    elif report.warnings:
        lines.append("⚠️ **Warnings** — review the findings below before proceeding.")
    lines.append("")

    # Check results
    for i, check in enumerate(report.checks, 1):
        icon = "✅" if check.passed else ("🛑" if check.severity == "critical" else "⚠️")
        lines.append(f"## {i}. {icon} {check.name}")
        lines.append("")
        lines.append(f"**Severity:** `{check.severity}` | **Status:** {'PASS' if check.passed else 'FAIL'}")
        lines.append("")
        for detail in check.details:
            lines.append(f"- {detail}")
        if check.evidence:
            lines.append("")
            lines.append("**Evidence:**")
            for ev in check.evidence:
                lines.append(f"  - `{ev}`")
        lines.append("")

    # Environment summary
    lines.append("## Environment Summary")
    lines.append("")

    if report.scan.env_files:
        lines.append("**Environment files found:**")
        for f in report.scan.env_files:
            lines.append(f"- `{f}`")
        lines.append("")

    if report.scan.credentials:
        lines.append("**Credentials detected:**")
        for c in report.scan.credentials:
            badge = "🔴 PROD" if c.is_prod else "⚪"
            lines.append(f"- {badge} `{c.key}` from `{c.source}`: `{c.value_hint}`")
        lines.append("")

    if report.scan.framework_configs:
        lines.append("**Framework configs found:**")
        for f in report.scan.framework_configs:
            lines.append(f"- `{f}`")
        lines.append("")

    return "\n".join(lines)
