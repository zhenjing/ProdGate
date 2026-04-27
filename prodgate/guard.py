"""Guard execution — runs checks and blocks or proceeds."""

import sys
import os
import subprocess
from .scanner import scan
from .checks import run_all_checks
from .reporter import (
    print_console_report,
    generate_markdown_report,
    _safe_print,
    _enable_ansi,
)


def _red(s: str) -> str:
    return f"\033[91m{s}\033[0m" if _enable_ansi else s


def _green(s: str) -> str:
    return f"\033[92m{s}\033[0m" if _enable_ansi else s


def _yellow(s: str) -> str:
    return f"\033[93m{s}\033[0m" if _enable_ansi else s


def _bold(s: str) -> str:
    return f"\033[1m{s}\033[0m" if _enable_ansi else s


def extract_env_name(scan_result) -> str | None:
    """Try to determine the target environment name (e.g. 'production', 'staging')."""
    for cred in scan_result.credentials:
        if cred.is_prod:
            value_lower = cred.value_hint.lower()
            if "production" in value_lower:
                return "production"
            if "prod" in value_lower:
                return "production"
            if "staging" in value_lower:
                return "staging"
            if "live" in value_lower:
                return "production"

    for key, value in scan_result.env_vars.items():
        if value.lower() in ("production", "prod", "live"):
            return "production"
        if value.lower() == "staging":
            return "staging"

    return None


def guard(command: list[str], *, interactive: bool = True) -> int:
    """Run the guard check and optionally execute the command.

    Returns exit code: 0 = safe/executed, 1 = blocked, 2 = error.
    """
    cmd_str = " ".join(command)
    scan_result = scan()
    report = run_all_checks(cmd_str, scan_result)

    print_console_report(report)

    report_path = os.path.join(os.getcwd(), ".prodgate-report.md")
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(generate_markdown_report(report))
    except OSError:
        pass

    if report.clean:
        if command:
            _safe_print(_green(f"Running: {cmd_str}\n"))
            sys.stdout.flush()
            return subprocess.call(command)
        return 0

    if report.blocked and interactive:
        env_name = extract_env_name(scan_result) or "production"
        bar = "=" * 60
        _safe_print(_red(bar))
        _safe_print(_red(f"This command appears to target {_bold(env_name)}."))
        _safe_print(_red(f"To proceed, type the environment name exactly: {_bold(env_name)}"))
        _safe_print(_red(bar))

        try:
            user_input = input(f"\n{_bold('Environment name:')} ").strip()
        except (EOFError, KeyboardInterrupt):
            _safe_print(_red("\nAborted."))
            return 1

        if user_input.lower() == env_name.lower():
            _safe_print(_green(f"\nConfirmed. Executing: {cmd_str}\n"))
            if command:
                sys.stdout.flush()
            return subprocess.call(command)
            return 0
        else:
            _safe_print(_red(f"\nConfirmation failed. Expected '{env_name}', got '{user_input}'. Aborting."))
            return 1

    if report.blocked and not interactive:
        _safe_print(_red("BLOCKED: Production risk detected. Re-run interactively to confirm."))
        return 1

    if report.warnings:
        _safe_print(_yellow("Warnings present but no critical blockers. Proceeding with caution.\n"))
        if command:
            sys.stdout.flush()
            return subprocess.call(command)
        return 0

    return 0


def check_only(command: list[str]) -> int:
    """Run checks and report without executing anything."""
    cmd_str = " ".join(command) if command else "(no command)"
    scan_result = scan()
    report = run_all_checks(cmd_str, scan_result)
    print_console_report(report)

    report_path = os.path.join(os.getcwd(), ".prodgate-report.md")
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(generate_markdown_report(report))
        _safe_print(f"Markdown report saved to: {report_path}")
    except OSError:
        pass

    if report.blocked:
        return 1
    return 0
