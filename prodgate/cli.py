"""CLI entry point for ProdGate."""

import sys
import argparse
from . import __version__
from .guard import guard, check_only


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="prodgate",
        description="ProdGate — preflight guard for production database operations.",
    )
    parser.add_argument(
        "--version", action="version", version=f"prodgate {__version__}"
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Subcommands")

    # guard — wrap and guard a command
    guard_parser = subparsers.add_parser(
        "guard",
        help="Run preflight checks before executing a command",
    )
    guard_parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="The command to guard (e.g. 'rails db:migrate')",
    )
    guard_parser.add_argument(
        "--non-interactive", "-n",
        action="store_true",
        help="Run in non-interactive mode (block without prompting)",
    )

    # check — run checks only, no execution
    check_parser = subparsers.add_parser(
        "check",
        help="Run preflight checks and print a report without executing anything",
    )
    check_parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="The command to check (optional)",
    )

    # scan — scan for credentials only
    subparsers.add_parser(
        "scan",
        help="Scan the environment for database credentials only",
    )

    args = parser.parse_args()

    if args.subcommand == "guard":
        cmd = args.command
        if not cmd:
            guard_parser.print_help()
            sys.exit(2)
        # Handle the `--` convention: if first arg is "--", skip it
        if cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            guard_parser.print_help()
            sys.exit(2)
        sys.exit(guard(cmd, interactive=not args.non_interactive))

    elif args.subcommand == "check":
        cmd = args.command
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        sys.exit(check_only(cmd))

    elif args.subcommand == "scan":
        from .scanner import scan
        from .reporter import print_console_report
        from .checks import run_all_checks
        result = scan()
        report = run_all_checks("(scan only)", result)
        print_console_report(report)
        sys.exit(0)

    else:
        parser.print_help()
        sys.exit(2)


if __name__ == "__main__":
    main()
