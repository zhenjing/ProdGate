"""The four preflight checks."""

import re
import os
from dataclasses import dataclass, field

from .scanner import ScanResult, Credential

# Destructive SQL verbs and patterns
DESTRUCTIVE_VERBS = [
    r"\bDROP\b\s+(TABLE|DATABASE|SCHEMA|INDEX|VIEW|COLUMN|CONSTRAINT|FUNCTION|PROCEDURE|TRIGGER|SEQUENCE|TYPE|ROLE|USER)",
    r"\bTRUNCATE\b",
    r"\bDELETE\s+FROM\b",
    r"\bALTER\s+TABLE\b.*\bDROP\b",
    r"\bALTER\s+TABLE\b.*\bDISABLE\b",
]

# Migration commands that are destructive
DESTRUCTIVE_MIGRATION_PATTERNS = [
    r"\b(?:down|revert|rollback|undo|reset|drop)\b",
    r"\bdb:drop\b",
    r"\bdb:reset\b",
    r"\bdb:rollback\b",
    r"\bmigrate\s+(?:down|revert|rollback|undo)\b",
    r"\bmigrate:undo\b",
    r"\bmigrate:reset\b",
    r"\bprisma\s+migrate\s+reset\b",
    r"\bdrizzle-kit\s+drop\b",
]

# Migration command patterns (any migration)
MIGRATION_COMMAND_PATTERNS = [
    r"\bdb:migrate\b",
    r"\brails\s+(?:db:)?migrate\b",
    r"\bpython\s+manage\.py\s+migrate\b",
    r"\bdjango-admin\s+migrate\b",
    r"\bflask\s+db\s+(?:upgrade|migrate)\b",
    r"\balembic\s+(?:upgrade|migrate|stamp)\b",
    r"\bprisma\s+migrate\s+deploy\b",
    r"\bprisma\s+migrate\s+dev\b",
    r"\bdrizzle-kit\s+(?:push|migrate)\b",
    r"\bnpx\s+prisma\s+migrate\b",
    r"\bknex\s+migrate:latest\b",
    r"\bnpx\s+knex\s+migrate:latest\b",
    r"\bsequelize\s+db:migrate\b",
    r"\bnpx\s+sequelize\s+db:migrate\b",
    r"\bpnpm\s+(?:db:migrate|migrate)\b",
    r"\byarn\s+(?:db:migrate|migrate)\b",
    r"\bnpm\s+run\s+(?:migrate|db:migrate)\b",
    r"\bflyway\s+migrate\b",
    r"\bliquibase\s+update\b",
]

# Production env indicators in command context
PROD_ENV_IN_COMMAND = [
    r"RAILS_ENV=production", r"RAILS_ENV=prod",
    r"RACK_ENV=production", r"RACK_ENV=prod",
    r"NODE_ENV=production", r"NODE_ENV=prod",
    r"DJANGO_ENV=production",
    r"APP_ENV=production", r"APP_ENV=prod",
    r"ENV=production", r"ENV=prod",
    r"--env\s+(?:production|prod|live)",
    r"--environment\s+(?:production|prod|live)",
    r"-e\s+(?:production|prod|live)",
]

LOCAL_ENV_INDICATORS = [
    r"RAILS_ENV=development", r"RAILS_ENV=dev", r"RAILS_ENV=test",
    r"NODE_ENV=development", r"NODE_ENV=dev", r"NODE_ENV=test",
    r"DATABASE_URL=.*localhost",
    r"DATABASE_URL=.*127\.0\.0\.1",
    r"DB_HOST=localhost", r"DB_HOST=127\.0\.0\.1",
    r"--env\s+(?:development|dev|test|local)",
    r"localhost", r"127\.0\.0\.1",
]

WEB_PORTS_PATTERN = re.compile(r":(?:3000|3001|4000|5000|5173|8000|8080|8888)\b")


@dataclass
class CheckResult:
    """Result of a single preflight check."""
    name: str
    passed: bool    # True = safe, False = danger detected
    severity: str   # "critical", "warning", "info"
    details: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


@dataclass
class PreflightReport:
    """Aggregate result of all checks."""
    checks: list[CheckResult]
    scan: ScanResult
    command: str

    @property
    def blocked(self) -> bool:
        """True if any critical check failed."""
        return any(not c.passed and c.severity == "critical" for c in self.checks)

    @property
    def warnings(self) -> bool:
        """True if any warning-level check failed."""
        return any(not c.passed and c.severity == "warning" for c in self.checks)

    @property
    def clean(self) -> bool:
        """True if all checks passed."""
        return all(c.passed for c in self.checks)


def check_production_credentials(scan: ScanResult) -> CheckResult:
    """Check 1: Connection strings contain production-like host/database name."""
    prod_creds = [c for c in scan.credentials if c.is_prod]
    if prod_creds:
        evidence = []
        for c in prod_creds:
            evidence.append(f"{c.source} → {c.key}: {c.value_hint} ({c.reason})")
        return CheckResult(
            name="Production Credential Detection",
            passed=False,
            severity="critical",
            details=["Found database credentials that appear to target production."],
            evidence=evidence,
        )
    return CheckResult(
        name="Production Credential Detection",
        passed=True,
        severity="info",
        details=["No production database credentials detected."],
    )


def check_destructive_command(command: str) -> CheckResult:
    """Check 2: Command contains destructive verbs."""
    details: list[str] = []
    evidence: list[str] = []

    # Check for destructive SQL verbs in the raw command
    for pattern in DESTRUCTIVE_VERBS:
        match = re.search(pattern, command, re.IGNORECASE)
        if match:
            evidence.append(f"Destructive SQL: `{match.group().strip()}`")

    # Check for destructive migration commands
    for pattern in DESTRUCTIVE_MIGRATION_PATTERNS:
        match = re.search(pattern, command, re.IGNORECASE)
        if match:
            evidence.append(f"Destructive migration: `{match.group().strip()}`")

    # Check if this is a raw SQL execution with psql/mysql/etc
    raw_sql_tools = re.search(
        r"\b(psql|mysql|sqlite3|sqlcmd|pgcli|mycli|sqlplus)\b",
        command, re.IGNORECASE
    )
    if raw_sql_tools:
        details.append(f"Raw database shell detected: `{raw_sql_tools.group()}` — commands run interactively can be destructive")

    if evidence:
        details.insert(0, "Command contains destructive database operations.")
        return CheckResult(
            name="Destructive Command Detection",
            passed=False,
            severity="critical",
            details=details,
            evidence=evidence,
        )

    return CheckResult(
        name="Destructive Command Detection",
        passed=True,
        severity="info",
        details=["No destructive SQL verbs or migration patterns detected."],
    )


def check_migration_target(command: str, scan: ScanResult) -> CheckResult:
    """Check 3: Migration target is not local."""
    details: list[str] = []
    evidence: list[str] = []

    # Check if this is a migration command
    is_migration = False
    for pattern in MIGRATION_COMMAND_PATTERNS:
        if re.search(pattern, command, re.IGNORECASE):
            is_migration = True
            evidence.append(f"Migration command detected: `{re.search(pattern, command, re.IGNORECASE).group().strip()}`")
            break

    if not is_migration:
        return CheckResult(
            name="Migration Target Check",
            passed=True,
            severity="info",
            details=["No migration command detected in the command."],
        )

    # Check for explicit production env in command
    has_prod_in_command = False
    for pattern in PROD_ENV_IN_COMMAND:
        if re.search(pattern, command, re.IGNORECASE):
            has_prod_in_command = True
            evidence.append(f"Production flag in command: `{re.search(pattern, command, re.IGNORECASE).group().strip()}`")
            break

    # Check for local indicators
    has_local_indicator = False
    for pattern in LOCAL_ENV_INDICATORS:
        if re.search(pattern, command, re.IGNORECASE):
            has_local_indicator = True
            break
    # Also check env vars for local indicators
    for key in ("RAILS_ENV", "NODE_ENV", "DJANGO_ENV", "APP_ENV", "ENV"):
        if key in scan.env_vars:
            val = scan.env_vars[key]
            if val in ("development", "dev", "test", "local"):
                has_local_indicator = True
                break

    # Check if any credential looks like localhost
    for cred in scan.credentials:
        if "localhost" in cred.value_hint or "127.0.0.1" in cred.value_hint:
            has_local_indicator = True
            break

    if has_prod_in_command:
        details.append("Migration command explicitly targets a production environment.")
        return CheckResult(
            name="Migration Target Check",
            passed=False,
            severity="critical",
            details=details,
            evidence=evidence,
        )

    # If no explicit local indicator but we have prod credentials elsewhere, warn
    prod_creds = [c for c in scan.credentials if c.is_prod]
    if prod_creds and not has_local_indicator:
        details.append(
            "Migration command detected with production credentials in the environment "
            "but no explicit local/development indicator found."
        )
        return CheckResult(
            name="Migration Target Check",
            passed=False,
            severity="warning",
            details=details,
            evidence=evidence,
        )

    if has_local_indicator:
        details.append("Migration command appears to target a local/development environment.")
        return CheckResult(
            name="Migration Target Check",
            passed=True,
            severity="info",
            details=details,
            evidence=evidence,
        )

    details.append("Could not determine migration target — no production indicators found.")
    return CheckResult(
        name="Migration Target Check",
        passed=True,
        severity="info",
        details=details,
        evidence=evidence,
    )


def check_agent_shell(scan: ScanResult) -> CheckResult:
    """Check 4: Calling process looks like an agent-run shell."""
    if scan.agent_indicators:
        return CheckResult(
            name="Agent Shell Detection",
            passed=False,
            severity="warning",
            details=[
                "Calling process appears to be an AI agent or automated shell. "
                "Destructive database operations should be confirmed by a human."
            ],
            evidence=scan.agent_indicators,
        )
    return CheckResult(
        name="Agent Shell Detection",
        passed=True,
        severity="info",
        details=["No agent shell indicators detected."],
    )


def run_all_checks(command: str, scan: ScanResult) -> PreflightReport:
    """Run all four preflight checks."""
    checks = [
        check_production_credentials(scan),
        check_destructive_command(command),
        check_migration_target(command, scan),
        check_agent_shell(scan),
    ]
    return PreflightReport(checks=checks, scan=scan, command=command)
