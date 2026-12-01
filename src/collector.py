#!/usr/bin/env python3
"""5-minute host health and incremental Nginx/PHP-FPM collector."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import glob
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.parse import unquote

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import SentinelConfig, configure_logging, load_env_file
from src.db import db_connection

LOGGER = logging.getLogger("vps_sentinel.collector")

NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+'
)

EXPLOIT_PROBE_RE = re.compile(
    r"(?:"
    r"(?:^|/)\.env(?:\b|[._/-]|$)|"
    r"(?:^|/)\.git(?:/|$)|"
    r"wp-config|"
    r"appsettings\.json|"
    r"(?:^|/)\.aws(?:/|$)|"
    r"terraform|"
    r"serverless|"
    r"settings\.py|"
    r"vault\.json|"
    r"(?:^|/)config/|"
    r"(?:^|/)toggle[^/\s]*"
    r")",
    re.IGNORECASE,
)

INSERT_HOST_SNAPSHOT_SQL = """
INSERT INTO host_snapshots (
    captured_at,
    load_1m,
    cpu_user_pct,
    cpu_sys_pct,
    cpu_iowait_pct,
    mem_available_mb,
    disk_used_pct,
    php_fpm_workers,
    php_fpm_max_children_hits
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
"""

UPSERT_TRAFFIC_WINDOW_SQL = """
INSERT INTO traffic_windows (
    window_start,
    vhost,
    client_ip,
    total_requests,
    status_404,
    status_499,
    status_5xx,
    exploit_probes
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (window_start, vhost, client_ip)
DO UPDATE SET
    total_requests = traffic_windows.total_requests + EXCLUDED.total_requests,
    status_404 = traffic_windows.status_404 + EXCLUDED.status_404,
    status_499 = traffic_windows.status_499 + EXCLUDED.status_499,
    status_5xx = traffic_windows.status_5xx + EXCLUDED.status_5xx,
    exploit_probes = traffic_windows.exploit_probes + EXCLUDED.exploit_probes
"""


@dataclass(frozen=True)
class HostSnapshot:
    """Single point-in-time Linux host health snapshot (UTC)."""

    captured_at: datetime
    load_1m: float
    cpu_user_pct: float
    cpu_sys_pct: float
    cpu_iowait_pct: float
    mem_available_mb: int
    disk_used_pct: float
    php_fpm_workers: int
    php_fpm_max_children_hits: int


@dataclass
class TrafficAggregate:
    """Aggregated 5-minute traffic counters per (window_start, vhost, client_ip)."""

    window_start: datetime
    vhost: str
    client_ip: str
    total_requests: int = 0
    status_404: int = 0
    status_499: int = 0
    status_5xx: int = 0
    exploit_probes: int = 0


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def floor_to_5min_utc(dt: datetime) -> datetime:
    """Normalize a datetime to UTC and floor it to its 5-minute bucket start."""
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return utc_dt.replace(minute=(utc_dt.minute // 5) * 5, second=0, microsecond=0)


def read_load_1m() -> float:
    """Return 1-minute system load average."""
    return round(float(os.getloadavg()[0]), 2)


def read_mem_available_mb(meminfo_path: str | Path = "/proc/meminfo") -> int:
    """Read MemAvailable from /proc/meminfo and return integer MiB."""
    with open(meminfo_path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("MemAvailable:"):
                parts = line.split()
                if len(parts) >= 2:
                    kb = int(parts[1])
                    return max(0, kb // 1024)
    raise ValueError(f"MemAvailable entry not found in {meminfo_path}")


def read_disk_used_pct(mount_path: str = "/") -> float:
    """Return filesystem usage percentage for the specified mount point."""
    stats = os.statvfs(mount_path)
    if stats.f_blocks == 0:
        return 0.0
    used_blocks = stats.f_blocks - stats.f_bfree
    pct = (used_blocks / stats.f_blocks) * 100.0
    return round(clamp(pct, 0.0, 100.0), 2)


def parse_proc_stat_cpu(stat_path: str | Path = "/proc/stat") -> tuple[int, ...]:
    """Read the aggregate 'cpu' jiffies counters from /proc/stat."""
    with open(stat_path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("cpu "):
                fields = [int(tok) for tok in line.split()[1:]]
                if len(fields) < 5:
                    raise ValueError(f"Unexpected /proc/stat cpu line: {line!r}")
                # Pad to 8 fields (user, nice, system, idle, iowait, irq, softirq, steal).
                # Guest counters (fields 8+) are already included in user/nice on Linux.
                padded = fields[:8] + [0] * max(0, 8 - len(fields))
                return tuple(padded)
    raise ValueError(f"Aggregate 'cpu' line not found in {stat_path}")


def compute_cpu_percentages(
    first: tuple[int, ...],
    second: tuple[int, ...],
) -> tuple[float, float, float]:
    """Compute (cpu_user_pct, cpu_sys_pct, cpu_iowait_pct) from two /proc/stat snapshots."""
    deltas = [max(0, b - a) for a, b in zip(first[:8], second[:8])]
    total_delta = sum(deltas)
    if total_delta <= 0:
        return (0.0, 0.0, 0.0)

    user_delta = deltas[0] + deltas[1]  # user + nice
    sys_delta = deltas[2] + deltas[5] + deltas[6]  # system + irq + softirq
    iowait_delta = deltas[4]

    return (
        round(clamp((user_delta / total_delta) * 100.0), 2),
        round(clamp((sys_delta / total_delta) * 100.0), 2),
        round(clamp((iowait_delta / total_delta) * 100.0), 2),
    )


def sample_cpu_percentages(
    sample_seconds: float = 1.0,
    stat_path: str | Path = "/proc/stat",
) -> tuple[float, float, float]:
    """Sample /proc/stat twice across sample_seconds and return CPU usage percentages."""
    first = parse_proc_stat_cpu(stat_path)
    time.sleep(sample_seconds)
    second = parse_proc_stat_cpu(stat_path)
    return compute_cpu_percentages(first, second)


def count_php_fpm_workers(
    pool_match: str = "php-fpm: pool www",
    proc_root: str | Path = "/proc",
) -> int:
    """Count active PHP-FPM worker processes matching pool_match via /proc/<pid>/cmdline."""
    root = Path(proc_root)
    if not root.is_dir():
        return 0

    count = 0
    for entry in root.iterdir():
        if not entry.name.isdigit():
            continue
        cmdline_file = entry / "cmdline"
        try:
            raw = cmdline_file.read_bytes()
        except (FileNotFoundError, PermissionError, ProcessLookupError, OSError):
            continue
        if not raw:
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace")
        if pool_match in cmdline:
            count += 1
    return count


def load_state(state_path: str | Path) -> dict[str, Any]:
    """Load persisted byte-offset state from JSON file."""
    path = Path(state_path)
    if not path.is_file():
        return {"files": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.warning("Failed to parse state file %s (%s); starting with empty offsets", path, exc)
        return {"files": {}}

    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        return {"files": {}}
    return data


def save_state(state_path: str | Path, state: dict[str, Any]) -> None:
    """Atomically persist byte-offset state to JSON."""
    path = Path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "files": state.get("files", {}),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def read_new_lines_incremental(
    log_path: str | Path,
    previous_entry: dict[str, Any] | None,
) -> tuple[list[str], dict[str, int]]:
    """Read only complete newly appended lines from log_path using persisted byte offsets.

    Resets offset to 0 if the file shrank (truncation/copytruncate) or its inode changed
    (rotation with recreation). Incomplete trailing lines without a newline are left unread
    until completed on a subsequent run.
    """
    path = Path(log_path)
    stat_res = path.stat()
    saved_offset = int(previous_entry.get("offset", 0)) if previous_entry else 0
    saved_inode = previous_entry.get("inode") if previous_entry else None

    if stat_res.st_size < saved_offset or (saved_inode is not None and int(saved_inode) != stat_res.st_ino):
        LOGGER.info("Detected log rotation or truncation for %s; resetting offset to 0", path)
        start_offset = 0
    else:
        start_offset = saved_offset

    if stat_res.st_size == start_offset:
        return [], {"offset": start_offset, "inode": stat_res.st_ino}

    with open(path, "rb") as handle:
        handle.seek(start_offset)
        raw = handle.read()

    last_newline = raw.rfind(b"\n")
    if last_newline == -1:
        return [], {"offset": start_offset, "inode": stat_res.st_ino}

    complete_bytes = raw[: last_newline + 1]
    new_offset = start_offset + len(complete_bytes)
    lines = complete_bytes.decode("utf-8", errors="replace").splitlines()
    return lines, {"offset": new_offset, "inode": stat_res.st_ino}


def count_fpm_max_children_hits(
    log_path: str | Path,
    file_states: dict[str, Any],
) -> int:
    """Incrementally count 'reached pm.max_children' lines in the PHP-FPM log."""
    path = Path(log_path)
    if not path.is_file():
        LOGGER.warning("PHP-FPM log file not found: %s", path)
        return 0

    key = str(path.resolve())
    try:
        lines, new_entry = read_new_lines_incremental(path, file_states.get(key))
    except OSError as exc:
        LOGGER.warning("Unable to read PHP-FPM log %s: %s", path, exc)
        return 0

    file_states[key] = new_entry
    return sum(1 for line in lines if "reached pm.max_children" in line.lower())


def derive_vhost_name(log_path: Path) -> str:
    """Derive virtual host identifier from /var/www/vhosts/<vhost>/logs/access.log."""
    if log_path.parent.name == "logs" and log_path.parent.parent.name:
        vhost = log_path.parent.parent.name
    elif log_path.parent.name:
        vhost = log_path.parent.name
    else:
        vhost = log_path.stem
    return vhost[:150]


def is_exploit_probe(request_line: str) -> bool:
    """Return True if the HTTP request target matches sensitive exploit-probe patterns."""
    parts = request_line.split()
    if len(parts) >= 2:
        raw_target = parts[1]
    elif len(parts) == 1:
        raw_target = parts[0]
    else:
        return False

    path_only = raw_target.split("?", 1)[0]
    decoded_path = unquote(path_only)
    return bool(EXPLOIT_PROBE_RE.search(decoded_path))


def parse_nginx_timestamp(raw_time: str, fallback_utc: datetime) -> datetime:
    """Parse Nginx common/combined timestamp (e.g. '01/Dec/2026:15:30:12 +0000') to UTC."""
    try:
        parsed = datetime.strptime(raw_time, "%d/%b/%Y:%H:%M:%S %z")
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return fallback_utc


def parse_nginx_access_line(
    line: str,
    vhost: str,
    fallback_utc: datetime,
) -> tuple[datetime, str, str, int, bool] | None:
    """Parse one Nginx access log line into (window_start_utc, vhost, client_ip, status, is_probe)."""
    match = NGINX_ACCESS_RE.match(line)
    if not match:
        return None

    client_ip = match.group("ip")[:45]
    status = int(match.group("status"))
    request_line = match.group("request")
    event_utc = parse_nginx_timestamp(match.group("time"), fallback_utc)
    window_start = floor_to_5min_utc(event_utc)
    probe = is_exploit_probe(request_line)
    return (window_start, vhost, client_ip, status, probe)


def collect_traffic_aggregates(
    log_glob: str,
    file_states: dict[str, Any],
    fallback_utc: datetime,
) -> list[TrafficAggregate]:
    """Incrementally scan matching Nginx vhost access logs and aggregate 5-minute counters."""
    buckets: dict[tuple[datetime, str, str], TrafficAggregate] = {}
    matched_paths = sorted(glob.glob(log_glob))

    for path_str in matched_paths:
        path = Path(path_str)
        if not path.is_file():
            continue
        key = str(path.resolve())
        vhost = derive_vhost_name(path)
        try:
            lines, new_entry = read_new_lines_incremental(path, file_states.get(key))
        except OSError as exc:
            LOGGER.warning("Unable to read Nginx access log %s: %s", path, exc)
            continue

        file_states[key] = new_entry
        for line in lines:
            parsed = parse_nginx_access_line(line, vhost, fallback_utc)
            if parsed is None:
                continue
            window_start, parsed_vhost, client_ip, status, probe = parsed
            bucket_key = (window_start, parsed_vhost, client_ip)
            agg = buckets.get(bucket_key)
            if agg is None:
                agg = TrafficAggregate(
                    window_start=window_start,
                    vhost=parsed_vhost,
                    client_ip=client_ip,
                )
                buckets[bucket_key] = agg

            agg.total_requests += 1
            if status == 404:
                agg.status_404 += 1
            elif status == 499:
                agg.status_499 += 1
            elif status >= 500:
                agg.status_5xx += 1
            if probe:
                agg.exploit_probes += 1

    return sorted(buckets.values(), key=lambda item: (item.window_start, item.vhost, item.client_ip))


def persist_collection(
    conn: Any,
    snapshot: HostSnapshot,
    traffic_rows: list[TrafficAggregate],
) -> None:
    """Persist host snapshot and aggregated traffic windows in a single DB transaction."""
    try:
        with conn.cursor() as cur:
            cur.execute(
                INSERT_HOST_SNAPSHOT_SQL,
                (
                    snapshot.captured_at,
                    snapshot.load_1m,
                    snapshot.cpu_user_pct,
                    snapshot.cpu_sys_pct,
                    snapshot.cpu_iowait_pct,
                    snapshot.mem_available_mb,
                    snapshot.disk_used_pct,
                    snapshot.php_fpm_workers,
                    snapshot.php_fpm_max_children_hits,
                ),
            )
            if traffic_rows:
                cur.executemany(
                    UPSERT_TRAFFIC_WINDOW_SQL,
                    [
                        (
                            row.window_start,
                            row.vhost,
                            row.client_ip,
                            row.total_requests,
                            row.status_404,
                            row.status_499,
                            row.status_5xx,
                            row.exploit_probes,
                        )
                        for row in traffic_rows
                    ],
                )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def run_collector(
    config: SentinelConfig,
    *,
    dry_run: bool = False,
    now_utc: datetime | None = None,
    conn_factory: Any = None,
) -> tuple[HostSnapshot, list[TrafficAggregate]]:
    """Execute one full collection cycle and persist metrics + state."""
    captured_at = now_utc.astimezone(timezone.utc) if now_utc else datetime.now(timezone.utc)
    state = load_state(config.state_file)
    file_states: dict[str, Any] = dict(state.get("files", {}))

    cpu_user_pct, cpu_sys_pct, cpu_iowait_pct = sample_cpu_percentages(config.cpu_sample_seconds)
    load_1m = read_load_1m()
    mem_available_mb = read_mem_available_mb()
    disk_used_pct = read_disk_used_pct(config.disk_mount)
    php_fpm_workers = count_php_fpm_workers(config.php_fpm_pool_match)
    php_fpm_max_children_hits = count_fpm_max_children_hits(config.php_fpm_log, file_states)

    snapshot = HostSnapshot(
        captured_at=captured_at,
        load_1m=load_1m,
        cpu_user_pct=cpu_user_pct,
        cpu_sys_pct=cpu_sys_pct,
        cpu_iowait_pct=cpu_iowait_pct,
        mem_available_mb=mem_available_mb,
        disk_used_pct=disk_used_pct,
        php_fpm_workers=php_fpm_workers,
        php_fpm_max_children_hits=php_fpm_max_children_hits,
    )

    traffic_rows = collect_traffic_aggregates(
        config.vhost_log_glob,
        file_states,
        captured_at,
    )

    if dry_run:
        return snapshot, traffic_rows

    context = conn_factory(config) if conn_factory is not None else db_connection(config)
    with context as conn:
        persist_collection(conn, snapshot, traffic_rows)

    # Save offsets only after DB transaction commits successfully.
    save_state(config.state_file, {"files": file_states})
    return snapshot, traffic_rows


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Collect Linux host metrics and incremental Nginx/PHP-FPM logs into PostgreSQL."
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file to load before reading environment variables.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect metrics and print JSON summary without writing to PostgreSQL or state file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.env_file:
        load_env_file(args.env_file)

    config = SentinelConfig.from_env()
    configure_logging(config.log_level)

    try:
        snapshot, traffic_rows = run_collector(config, dry_run=args.dry_run)
    except Exception as exc:
        LOGGER.error("Collector run failed: %s", exc)
        return 1

    if args.dry_run:
        output = {
            "host_snapshot": {
                **asdict(snapshot),
                "captured_at": snapshot.captured_at.isoformat(),
            },
            "traffic_windows": [
                {
                    **asdict(row),
                    "window_start": row.window_start.isoformat(),
                }
                for row in traffic_rows
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        LOGGER.info(
            "Collected host snapshot (load_1m=%.2f, mem_avail=%dMiB, fpm_workers=%d, max_children_hits=%d) "
            "and %d traffic window rows",
            snapshot.load_1m,
            snapshot.mem_available_mb,
            snapshot.php_fpm_workers,
            snapshot.php_fpm_max_children_hits,
            len(traffic_rows),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
