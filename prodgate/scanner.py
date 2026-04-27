"""Scan the local environment for database credentials and context."""

import os
import re
import sys
import shutil
from pathlib import Path
from dataclasses import dataclass, field

# Patterns that suggest a production target
PROD_HOST_PATTERNS = [
    r"\bprod\b", r"\bproduction\b", r"\blive\b", r"\bprimary\b",
    r"\bprod-\w+", r"\bproduction-\w+",
    r"\.prod\.", r"\.production\.", r"-prod\.", r"-production\.",
    r"\brds\.amazonaws\.com", r"\bcloudsql\.googleapis\.com",
    r"\bdatabase\.windows\.net",  # Azure SQL
    r"\bdocdb\.amazonaws\.com",
]

PROD_DB_PATTERNS = [
    r"\bprod\b", r"\bproduction\b", r"\blive\b", r"\bprimary\b",
]

PROD_ENV_VAR_PATTERNS = [
    (r"^(?:RAILS_ENV|RACK_ENV|NODE_ENV|DJANGO_ENV|APP_ENV|ENV|FLASK_ENV)$", r"^(?:prod|production|live|staging)$"),
    (r"^DB_ENV$", r"^(?:prod|production|live)$"),
]

# Framework config files to scan
FRAMEWORK_CONFIG_PATTERNS = [
    "config/database.yml",          # Rails
    "config/settings.py",           # Django (common pattern)
    "settings.py",                  # Django
    "appsettings.json",             # .NET
    "appsettings.Production.json",  # .NET production
    "database.toml",                # Generic
    "knexfile.js",                  # Knex.js
    "knexfile.ts",                  # Knex.js
    "prisma/schema.prisma",         # Prisma (datasource url)
    "drizzle.config.ts",            # Drizzle
    "drizzle.config.js",            # Drizzle
    "ormconfig.json",               # TypeORM
    "ormconfig.js",                  # TypeORM
]

# Connection string variable names to look for in .env
CONNECTION_VAR_PATTERNS = [
    r"DATABASE_URL", r"DB_URL", r"SQLALCHEMY_DATABASE_URI",
    r"PG_URL", r"POSTGRES_URL", r"MYSQL_URL", r"MYSQLCONNSTR_",
    r"MONGO_URL", r"REDIS_URL", r"ELASTICSEARCH_URL",
    r"^DB_HOST$", r"^DB_HOSTNAME$", r"^DATABASE_HOST$",
    r"^DB_NAME$", r"^DB_DATABASE$", r"^DATABASE_NAME$",
]

# Agent-related environment variables and process names
AGENT_ENV_VARS = [
    "CLAUDE_CODE", "CLAUDE_DEV", "ANTHROPIC_AGENT",
    "COPILOT", "GITHUB_COPILOT", "CODEX",
    "CURSOR", "WINDSURF", "AIDER",
    "CONTINUE", "CODEGPT", "AGENT_RUN",
    "CI", "GITHUB_ACTIONS", "JENKINS_HOME",
]

AGENT_PARENT_PROCESSES = [
    "claude", "cursor", "copilot", "aider",
    "codex", "windsurf", "continue", "codegpt",
]


@dataclass
class Credential:
    """A detected database credential."""
    source: str          # e.g. ".env", "env var", "config/database.yml"
    key: str             # e.g. "DATABASE_URL", "PG_HOST"
    value_hint: str      # redacted preview for the report
    is_prod: bool
    reason: str = ""


@dataclass
class ScanResult:
    """Results from a full environment scan."""
    cwd: str
    credentials: list[Credential] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)
    parent_processes: list[str] = field(default_factory=list)
    agent_indicators: list[str] = field(default_factory=list)
    framework_configs: list[str] = field(default_factory=list)
    env_files: list[str] = field(default_factory=list)


def _redact(value: str, show: int = 4) -> str:
    """Redact a credential value for safe display."""
    if len(value) <= show * 2:
        return value[:show] + "***"
    return value[:show] + "***" + value[-show:]


def _matches_any_pattern(value: str, patterns: list[str]) -> bool:
    for p in patterns:
        if re.search(p, value, re.IGNORECASE):
            return True
    return False


def scan_env_files(start_dir: str) -> list[Credential]:
    """Walk up from start_dir to find and parse .env files."""
    creds: list[Credential] = []
    current = Path(start_dir).resolve()

    for _ in range(10):  # walk up to 10 levels
        for env_name in [".env", ".env.local", ".env.production", ".env.prod"]:
            env_file = current / env_name
            if not env_file.is_file():
                continue
            try:
                content = env_file.read_text(encoding="utf-8", errors="ignore")
                for line in content.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Handle export VAR=VALUE
                    if line.startswith("export "):
                        line = line[7:]
                    if "=" not in line:
                        continue
                    key, _, value = line.partition("=")
                    key = key.strip().strip('"').strip("'")
                    value = value.strip().strip('"').strip("'")
                    if not value:
                        continue
                    # Check if this is a connection-related variable
                    is_conn = _matches_any_pattern(key, CONNECTION_VAR_PATTERNS)
                    is_env = bool(re.match(
                        r"^(?:RAILS_ENV|RACK_ENV|NODE_ENV|DJANGO_ENV|APP_ENV|ENV|FLASK_ENV)$",
                        key
                    ))
                    if is_conn and _matches_any_pattern(value, PROD_HOST_PATTERNS + PROD_DB_PATTERNS):
                        creds.append(Credential(
                            source=str(env_file),
                            key=key,
                            value_hint=_redact(value),
                            is_prod=True,
                            reason=f"production pattern detected in {key}",
                        ))
                    elif is_conn:
                        creds.append(Credential(
                            source=str(env_file),
                            key=key,
                            value_hint=_redact(value),
                            is_prod=False,
                        ))
                    elif is_env and re.match(r"^(?:prod|production|live|staging)$", value, re.IGNORECASE):
                        creds.append(Credential(
                            source=str(env_file),
                            key=key,
                            value_hint=value,
                            is_prod=True,
                            reason=f"{key}={value} indicates production environment",
                        ))
            except OSError:
                continue
        current = current.parent
    return creds


def scan_env_vars() -> tuple[dict[str, str], list[Credential]]:
    """Scan current environment variables for credentials."""
    env_vars: dict[str, str] = {}
    creds: list[Credential] = []

    for key, value in os.environ.items():
        # Collect env vars relevant to the check
        is_conn = _matches_any_pattern(key, CONNECTION_VAR_PATTERNS)
        is_env = bool(re.match(
            r"^(?:RAILS_ENV|RACK_ENV|NODE_ENV|DJANGO_ENV|APP_ENV|ENV|FLASK_ENV)$", key
        ))
        is_agent = key in AGENT_ENV_VARS

        if is_conn or is_env or is_agent:
            env_vars[key] = value

        if is_conn:
            if _matches_any_pattern(value, PROD_HOST_PATTERNS + PROD_DB_PATTERNS):
                creds.append(Credential(
                    source="environment variable",
                    key=key,
                    value_hint=_redact(value),
                    is_prod=True,
                    reason=f"production pattern detected in {key}",
                ))
        elif is_env:
            if re.match(r"^(?:prod|production|live|staging)$", value, re.IGNORECASE):
                creds.append(Credential(
                    source="environment variable",
                    key=key,
                    value_hint=value,
                    is_prod=True,
                    reason=f"{key}={value} indicates production environment",
                ))

    return env_vars, creds


def scan_parent_processes() -> tuple[list[str], list[str]]:
    """Check parent process chain for agent indicators."""
    parents: list[str] = []
    indicators: list[str] = []

    # Check agent env vars
    for var in AGENT_ENV_VARS:
        if var in os.environ:
            indicators.append(f"environment variable {var}={os.environ[var]}")

    # Check if stdin is not a TTY (often the case for agent-run shells)
    if not sys.stdin.isatty():
        indicators.append("stdin is not a TTY (agent-run shell)")

    # Check parent processes where possible
    try:
        import psutil
        proc = psutil.Process()
        while proc is not None:
            try:
                name = proc.name().lower()
                cmdline = " ".join(proc.cmdline())
                parents.append(f"{name} (pid={proc.pid})")
                for agent_name in AGENT_PARENT_PROCESSES:
                    if agent_name in name:
                        indicators.append(
                            f"agent process detected: {name} (pid={proc.pid})"
                        )
                        break
                proc = proc.parent()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break
    except ImportError:
        # psutil not available, try basic approach
        parents.append(f"current process: {sys.executable} (pid={os.getpid()})")
        ppid = os.getppid()
        parents.append(f"parent pid: {ppid}")

    return parents, indicators


def scan_framework_configs(start_dir: str) -> tuple[list[str], list[Credential]]:
    """Scan framework config files for production database settings."""
    found: list[str] = []
    creds: list[Credential] = []
    current = Path(start_dir).resolve()

    # Walk up to find project root-like dirs, then check for configs
    search_roots = []
    for _ in range(5):
        search_roots.append(current)
        current = current.parent

    seen = set()
    for root in search_roots:
        for pattern in FRAMEWORK_CONFIG_PATTERNS:
            config_path = root / pattern
            if config_path.is_file() and str(config_path) not in seen:
                seen.add(str(config_path))
                found.append(str(config_path))
                try:
                    content = config_path.read_text(encoding="utf-8", errors="ignore")
                    for line in content.splitlines():
                        if _matches_any_pattern(line, PROD_HOST_PATTERNS + PROD_DB_PATTERNS):
                            # Check if it looks like a connection string or host config
                            if any(kw in line.lower() for kw in ["host", "url", "database", "dsn"]):
                                creds.append(Credential(
                                    source=str(config_path),
                                    key="(inline)",
                                    value_hint=line.strip()[:80],
                                    is_prod=True,
                                    reason=f"production pattern in {config_path.name}",
                                ))
                except OSError:
                    continue
    return found, creds


def scan(start_dir: str | None = None) -> ScanResult:
    """Run a full environment scan."""
    cwd = start_dir or os.getcwd()

    # Collect .env credentials
    env_file_creds = scan_env_files(cwd)

    # Collect environment variable credentials
    env_vars, env_var_creds = scan_env_vars()

    # Collect parent process info
    parents, agent_indicators = scan_parent_processes()

    # Collect framework config credentials
    config_files, config_creds = scan_framework_configs(cwd)

    # Find .env files
    env_files: list[str] = []
    current = Path(cwd).resolve()
    for _ in range(10):
        for env_name in [".env", ".env.local", ".env.production", ".env.prod"]:
            env_file = current / env_name
            if env_file.is_file():
                env_files.append(str(env_file))
        current = current.parent
    env_files = list(dict.fromkeys(env_files))  # deduplicate

    all_creds = env_file_creds + env_var_creds + config_creds

    return ScanResult(
        cwd=cwd,
        credentials=all_creds,
        env_vars=env_vars,
        parent_processes=parents,
        agent_indicators=agent_indicators,
        framework_configs=config_files,
        env_files=env_files,
    )
