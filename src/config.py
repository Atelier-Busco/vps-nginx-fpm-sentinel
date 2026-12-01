"""Configuration loading and validation for vps-nginx-fpm-sentinel."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
from pathlib import Path
from typing import Mapping
from zoneinfo import ZoneInfo


def load_env_file(env_path: str | Path, override: bool = False) -> None:
    """Load KEY=VALUE pairs from a .env file into os.environ without external deps."""
    path = Path(env_path)
    if not path.is_file():
        raise FileNotFoundError(f"Environment file not found: {path}")

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and (override or key not in os.environ):
            os.environ[key] = value


def _parse_int(env: Mapping[str, str], key: str, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = env.get(key, "").strip()
    value = default if raw == "" else int(raw)
    if minimum is not None and value < minimum:
        raise ValueError(f"{key} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{key} must be <= {maximum}, got {value}")
    return value


def _parse_float(env: Mapping[str, str], key: str, default: float, minimum: float | None = None, maximum: float | None = None) -> float:
    raw = env.get(key, "").strip()
    value = default if raw == "" else float(raw)
    if minimum is not None and value < minimum:
        raise ValueError(f"{key} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{key} must be <= {maximum}, got {value}")
    return value


@dataclass(frozen=True)
class SentinelConfig:
    """Typed runtime configuration loaded from environment variables."""

    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str
    db_sslmode: str
    db_connect_timeout: int

    vhost_log_glob: str
    php_fpm_log: str
    php_fpm_pool_match: str
    disk_mount: str
    cpu_sample_seconds: float
    state_file: str

    report_tz: str
    report_end_hour: int
    report_top_n: int
    report_out_file: str | None
    webhook_url: str | None
    webhook_timeout: int

    alert_load_1m: float
    alert_mem_avail_mb: int
    alert_disk_used_pct: float
    alert_5xx_spike: int
    alert_fpm_max_children: int

    log_level: str

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "SentinelConfig":
        source = os.environ if env is None else env

        report_tz = source.get("SENTINEL_REPORT_TZ", "America/Santiago").strip() or "America/Santiago"
        # Validate IANA timezone eagerly so misconfiguration fails fast.
        ZoneInfo(report_tz)

        out_file = source.get("SENTINEL_REPORT_OUT_FILE", "").strip() or None
        webhook_url = source.get("SENTINEL_WEBHOOK_URL", "").strip() or None

        return cls(
            db_host=source.get("SENTINEL_DB_HOST", "127.0.0.1").strip() or "127.0.0.1",
            db_port=_parse_int(source, "SENTINEL_DB_PORT", 5432, minimum=1, maximum=65535),
            db_name=source.get("SENTINEL_DB_NAME", "vps_sentinel").strip() or "vps_sentinel",
            db_user=source.get("SENTINEL_DB_USER", "sentinel_user").strip() or "sentinel_user",
            db_password=source.get("SENTINEL_DB_PASSWORD", ""),
            db_sslmode=source.get("SENTINEL_DB_SSLMODE", "prefer").strip() or "prefer",
            db_connect_timeout=_parse_int(source, "SENTINEL_DB_CONNECT_TIMEOUT", 5, minimum=1, maximum=120),
            vhost_log_glob=source.get("SENTINEL_VHOST_LOG_GLOB", "/var/www/vhosts/*/logs/access.log").strip(),
            php_fpm_log=source.get("SENTINEL_PHP_FPM_LOG", "/var/log/php8.3-fpm.log").strip(),
            php_fpm_pool_match=source.get("SENTINEL_PHP_FPM_POOL_MATCH", "php-fpm: pool www").strip(),
            disk_mount=source.get("SENTINEL_DISK_MOUNT", "/").strip() or "/",
            cpu_sample_seconds=_parse_float(source, "SENTINEL_CPU_SAMPLE_SECONDS", 1.0, minimum=0.05, maximum=30.0),
            state_file=source.get("SENTINEL_STATE_FILE", "/var/lib/vps-sentinel/state.json").strip(),
            report_tz=report_tz,
            report_end_hour=_parse_int(source, "SENTINEL_REPORT_END_HOUR", 8, minimum=0, maximum=23),
            report_top_n=_parse_int(source, "SENTINEL_REPORT_TOP_N", 10, minimum=1, maximum=100),
            report_out_file=out_file,
            webhook_url=webhook_url,
            webhook_timeout=_parse_int(source, "SENTINEL_WEBHOOK_TIMEOUT", 10, minimum=1, maximum=120),
            alert_load_1m=_parse_float(source, "SENTINEL_ALERT_LOAD_1M", 2.0, minimum=0.0),
            alert_mem_avail_mb=_parse_int(source, "SENTINEL_ALERT_MEM_AVAIL_MB", 512, minimum=0),
            alert_disk_used_pct=_parse_float(source, "SENTINEL_ALERT_DISK_USED_PCT", 85.0, minimum=0.0, maximum=100.0),
            alert_5xx_spike=_parse_int(source, "SENTINEL_ALERT_5XX_SPIKE", 5, minimum=1),
            alert_fpm_max_children=_parse_int(source, "SENTINEL_ALERT_FPM_MAX_CHILDREN", 1, minimum=1),
            log_level=(source.get("SENTINEL_LOG_LEVEL", "INFO").strip() or "INFO").upper(),
        )


def configure_logging(level_name: str) -> None:
    """Configure structured standard-error logging."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
