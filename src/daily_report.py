#!/usr/bin/env python3
"""Daily operational report generator for vps-nginx-fpm-sentinel."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request
from zoneinfo import ZoneInfo

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import SentinelConfig, configure_logging, load_env_file
from src.db import db_connection

LOGGER = logging.getLogger("vps_sentinel.daily_report")

HOST_SUMMARY_SQL = """
SELECT
    COUNT(*) AS snapshot_count,
    MAX(load_1m) AS peak_load_1m,
    AVG(load_1m) AS avg_load_1m,
    AVG(cpu_user_pct) AS avg_cpu_user_pct,
    AVG(cpu_sys_pct) AS avg_cpu_sys_pct,
    MAX(cpu_iowait_pct) AS peak_cpu_iowait_pct,
    MIN(mem_available_mb) AS min_mem_available_mb,
    MAX(disk_used_pct) AS max_disk_used_pct,
    MAX(php_fpm_workers) AS peak_php_fpm_workers,
    COALESCE(SUM(php_fpm_max_children_hits), 0) AS total_php_fpm_max_children_hits
FROM host_snapshots
WHERE captured_at >= %s AND captured_at < %s
"""

TRAFFIC_TOTALS_SQL = """
SELECT
    COALESCE(SUM(total_requests), 0) AS total_requests,
    COALESCE(SUM(status_404), 0) AS total_404,
    COALESCE(SUM(status_499), 0) AS total_499,
    COALESCE(SUM(status_5xx), 0) AS total_5xx,
    COALESCE(SUM(exploit_probes), 0) AS total_exploit_probes,
    COUNT(DISTINCT client_ip) AS unique_ips,
    COUNT(DISTINCT vhost) AS active_vhosts
FROM traffic_windows
WHERE window_start >= %s AND window_start < %s
"""

TOP_VHOSTS_SQL = """
SELECT
    vhost,
    SUM(total_requests) AS total_requests,
    SUM(status_404) AS status_404,
    SUM(status_499) AS status_499,
    SUM(status_5xx) AS status_5xx,
    SUM(exploit_probes) AS exploit_probes
FROM traffic_windows
WHERE window_start >= %s AND window_start < %s
GROUP BY vhost
ORDER BY SUM(total_requests) DESC, SUM(status_5xx) DESC, vhost ASC
LIMIT %s
"""

TOP_PROBE_IPS_SQL = """
SELECT
    client_ip,
    SUM(exploit_probes) AS exploit_probes,
    SUM(total_requests) AS total_requests,
    SUM(status_404) AS status_404,
    COUNT(DISTINCT vhost) AS vhosts_targeted
FROM traffic_windows
WHERE window_start >= %s AND window_start < %s
  AND exploit_probes > 0
GROUP BY client_ip
ORDER BY SUM(exploit_probes) DESC, SUM(total_requests) DESC, client_ip ASC
LIMIT %s
"""

SPIKES_5XX_SQL = """
SELECT
    window_start,
    vhost,
    SUM(status_5xx) AS status_5xx,
    SUM(total_requests) AS total_requests
FROM traffic_windows
WHERE window_start >= %s AND window_start < %s
  AND status_5xx > 0
GROUP BY window_start, vhost
ORDER BY SUM(status_5xx) DESC, window_start DESC, vhost ASC
LIMIT %s
"""


@dataclass(frozen=True)
class ReportWindow:
    """24-hour local reporting window and its exact UTC query bounds."""

    tz_name: str
    start_local: datetime
    end_local: datetime
    start_utc: datetime
    end_utc: datetime


@dataclass(frozen=True)
class ReportData:
    """Aggregated database query results for a daily report."""

    window: ReportWindow
    host_summary: dict[str, Any]
    traffic_totals: dict[str, Any]
    top_vhosts: list[dict[str, Any]]
    top_probe_ips: list[dict[str, Any]]
    spikes_5xx: list[dict[str, Any]]


def compute_report_window(
    report_date: date | None = None,
    tz_name: str = "America/Santiago",
    end_hour: int = 8,
) -> ReportWindow:
    """Compute [yesterday 08:00:00, today 08:00:00) in local TZ and convert to UTC.

    Constructing both local endpoints explicitly with ZoneInfo ensures DST transition
    days in America/Santiago accurately cover 08:00 local to 08:00 local (23h or 25h UTC).
    """
    tz = ZoneInfo(tz_name)
    ref_date = report_date if report_date is not None else datetime.now(tz).date()
    prev_date = ref_date - timedelta(days=1)

    start_local = datetime(prev_date.year, prev_date.month, prev_date.day, end_hour, 0, 0, tzinfo=tz)
    end_local = datetime(ref_date.year, ref_date.month, ref_date.day, end_hour, 0, 0, tzinfo=tz)

    return ReportWindow(
        tz_name=tz_name,
        start_local=start_local,
        end_local=end_local,
        start_utc=start_local.astimezone(timezone.utc),
        end_utc=end_local.astimezone(timezone.utc),
    )


def _to_float(value: Any, default: float = 0.0) -> float:
    return default if value is None else float(value)


def _to_int(value: Any, default: int = 0) -> int:
    return default if value is None else int(value)


def fetch_report_data(
    conn: Any,
    window: ReportWindow,
    top_n: int = 10,
) -> ReportData:
    """Query PostgreSQL using parameterized statements for all report sections."""
    params_range = (window.start_utc, window.end_utc)
    params_top = (window.start_utc, window.end_utc, top_n)

    with conn.cursor() as cur:
        cur.execute(HOST_SUMMARY_SQL, params_range)
        host_row = cur.fetchone()

        cur.execute(TRAFFIC_TOTALS_SQL, params_range)
        traffic_row = cur.fetchone()

        cur.execute(TOP_VHOSTS_SQL, params_top)
        vhost_rows = cur.fetchall() or []

        cur.execute(TOP_PROBE_IPS_SQL, params_top)
        probe_rows = cur.fetchall() or []

        cur.execute(SPIKES_5XX_SQL, params_top)
        spike_rows = cur.fetchall() or []

    host_summary = {
        "snapshot_count": _to_int(host_row[0]) if host_row else 0,
        "peak_load_1m": _to_float(host_row[1]) if host_row and host_row[1] is not None else None,
        "avg_load_1m": _to_float(host_row[2]) if host_row and host_row[2] is not None else None,
        "avg_cpu_user_pct": _to_float(host_row[3]) if host_row and host_row[3] is not None else None,
        "avg_cpu_sys_pct": _to_float(host_row[4]) if host_row and host_row[4] is not None else None,
        "peak_cpu_iowait_pct": _to_float(host_row[5]) if host_row and host_row[5] is not None else None,
        "min_mem_available_mb": _to_int(host_row[6]) if host_row and host_row[6] is not None else None,
        "max_disk_used_pct": _to_float(host_row[7]) if host_row and host_row[7] is not None else None,
        "peak_php_fpm_workers": _to_int(host_row[8]) if host_row and host_row[8] is not None else None,
        "total_php_fpm_max_children_hits": _to_int(host_row[9]) if host_row else 0,
    }

    traffic_totals = {
        "total_requests": _to_int(traffic_row[0]) if traffic_row else 0,
        "total_404": _to_int(traffic_row[1]) if traffic_row else 0,
        "total_499": _to_int(traffic_row[2]) if traffic_row else 0,
        "total_5xx": _to_int(traffic_row[3]) if traffic_row else 0,
        "total_exploit_probes": _to_int(traffic_row[4]) if traffic_row else 0,
        "unique_ips": _to_int(traffic_row[5]) if traffic_row else 0,
        "active_vhosts": _to_int(traffic_row[6]) if traffic_row else 0,
    }

    top_vhosts = [
        {
            "vhost": str(row[0]),
            "total_requests": _to_int(row[1]),
            "status_404": _to_int(row[2]),
            "status_499": _to_int(row[3]),
            "status_5xx": _to_int(row[4]),
            "exploit_probes": _to_int(row[5]),
        }
        for row in vhost_rows
    ]

    top_probe_ips = [
        {
            "client_ip": str(row[0]),
            "exploit_probes": _to_int(row[1]),
            "total_requests": _to_int(row[2]),
            "status_404": _to_int(row[3]),
            "vhosts_targeted": _to_int(row[4]),
        }
        for row in probe_rows
    ]

    spikes_5xx = [
        {
            "window_start": row[0],
            "vhost": str(row[1]),
            "status_5xx": _to_int(row[2]),
            "total_requests": _to_int(row[3]),
        }
        for row in spike_rows
    ]

    return ReportData(
        window=window,
        host_summary=host_summary,
        traffic_totals=traffic_totals,
        top_vhosts=top_vhosts,
        top_probe_ips=top_probe_ips,
        spikes_5xx=spikes_5xx,
    )


def evaluate_alerts(data: ReportData, config: SentinelConfig) -> list[str]:
    """Evaluate configured operational thresholds against the report data."""
    alerts: list[str] = []
    host = data.host_summary

    if host["snapshot_count"] == 0:
        alerts.append("No host snapshots were recorded during the reporting window.")
    else:
        if host["peak_load_1m"] is not None and host["peak_load_1m"] >= config.alert_load_1m:
            alerts.append(
                f"Peak 1m load ({host['peak_load_1m']:.2f}) reached alert threshold ({config.alert_load_1m:.2f})."
            )
        if host["min_mem_available_mb"] is not None and host["min_mem_available_mb"] <= config.alert_mem_avail_mb:
            alerts.append(
                f"Lowest available memory ({host['min_mem_available_mb']} MiB) <= threshold ({config.alert_mem_avail_mb} MiB)."
            )
        if host["max_disk_used_pct"] is not None and host["max_disk_used_pct"] >= config.alert_disk_used_pct:
            alerts.append(
                f"Peak disk usage ({host['max_disk_used_pct']:.2f}%) >= threshold ({config.alert_disk_used_pct:.2f}%)."
            )
        if host["total_php_fpm_max_children_hits"] >= config.alert_fpm_max_children:
            alerts.append(
                f"PHP-FPM pm.max_children reached {host['total_php_fpm_max_children_hits']} time(s)."
            )

    severe_5xx = [row for row in data.spikes_5xx if row["status_5xx"] >= config.alert_5xx_spike]
    if severe_5xx:
        alerts.append(
            f"Detected {len(severe_5xx)} 5-minute bucket(s) with >= {config.alert_5xx_spike} HTTP 5xx responses."
        )

    return alerts


def _format_local_timestamp(value: Any, tz_name: str) -> str:
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(ZoneInfo(tz_name)).strftime("%Y-%m-%d %H:%M %Z")
    return str(value)


def render_markdown_report(data: ReportData, config: SentinelConfig) -> str:
    """Render a structured Markdown operational report."""
    window = data.window
    host = data.host_summary
    traffic = data.traffic_totals
    alerts = evaluate_alerts(data, config)

    lines: list[str] = [
        f"# VPS Sentinel Daily Report ({window.end_local.strftime('%Y-%m-%d')})",
        "",
        f"- **Local Window ({window.tz_name}):** `{window.start_local.strftime('%Y-%m-%d %H:%M:%S %Z')}` -> `{window.end_local.strftime('%Y-%m-%d %H:%M:%S %Z')}`",
        f"- **UTC Query Bounds:** `{window.start_utc.strftime('%Y-%m-%d %H:%M:%SZ')}` -> `{window.end_utc.strftime('%Y-%m-%d %H:%M:%SZ')}`",
        f"- **Status:** {'ALERT' if alerts else 'OK'}",
        "",
        "## Alerts",
    ]

    if alerts:
        for alert in alerts:
            lines.append(f"- [ALERT] {alert}")
    else:
        lines.append("- [OK] All host, PHP-FPM, and HTTP 5xx metrics remained within thresholds.")

    lines.extend(["", "## Host & PHP-FPM Summary"])
    if host["snapshot_count"] == 0:
        lines.append("No host snapshots recorded for this reporting window.")
    else:
        lines.extend(
            [
                "| Metric | Value |",
                "| --- | ---: |",
                f"| Snapshots Collected | {host['snapshot_count']} |",
                f"| Load 1m (Peak / Avg) | {host['peak_load_1m']:.2f} / {host['avg_load_1m']:.2f} |",
                f"| CPU Avg (User / Sys) | {host['avg_cpu_user_pct']:.2f}% / {host['avg_cpu_sys_pct']:.2f}% |",
                f"| CPU Peak IOwait | {host['peak_cpu_iowait_pct']:.2f}% |",
                f"| Lowest Available Memory | {host['min_mem_available_mb']} MiB |",
                f"| Peak Disk Usage | {host['max_disk_used_pct']:.2f}% |",
                f"| Peak PHP-FPM Workers | {host['peak_php_fpm_workers']} |",
                f"| PHP-FPM `pm.max_children` Hits | {host['total_php_fpm_max_children_hits']} |",
            ]
        )

    lines.extend(["", "## Traffic Overview"])
    if traffic["total_requests"] == 0:
        lines.append("No Nginx traffic rows recorded for this reporting window.")
    else:
        lines.extend(
            [
                "| Metric | Count |",
                "| --- | ---: |",
                f"| Total Requests | {traffic['total_requests']} |",
                f"| HTTP 404 | {traffic['total_404']} |",
                f"| HTTP 499 | {traffic['total_499']} |",
                f"| HTTP 5xx | {traffic['total_5xx']} |",
                f"| Exploit Probes | {traffic['total_exploit_probes']} |",
                f"| Unique Client IPs | {traffic['unique_ips']} |",
                f"| Active Virtual Hosts | {traffic['active_vhosts']} |",
            ]
        )

    lines.extend(["", "## Top Virtual Hosts"])
    if not data.top_vhosts:
        lines.append("No virtual host traffic recorded for this reporting window.")
    else:
        lines.extend(
            [
                "| Virtual Host | Requests | 404 | 499 | 5xx | Exploit Probes |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in data.top_vhosts:
            lines.append(
                f"| {row['vhost']} | {row['total_requests']} | {row['status_404']} | "
                f"{row['status_499']} | {row['status_5xx']} | {row['exploit_probes']} |"
            )

    lines.extend(["", "## Top Client IPs by Exploit Probes"])
    if not data.top_probe_ips:
        lines.append("No exploit probes detected during this reporting window.")
    else:
        lines.extend(
            [
                "| Client IP | Exploit Probes | Total Requests | 404 | Vhosts Targeted |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in data.top_probe_ips:
            lines.append(
                f"| {row['client_ip']} | {row['exploit_probes']} | {row['total_requests']} | "
                f"{row['status_404']} | {row['vhosts_targeted']} |"
            )

    lines.extend(["", "## HTTP 5xx Spikes"])
    if not data.spikes_5xx:
        lines.append("No HTTP 5xx responses recorded during this reporting window.")
    else:
        lines.extend(
            [
                f"| Window ({window.tz_name}) | Virtual Host | 5xx Count | Total Requests | Severity |",
                "| --- | --- | ---: | ---: | --- |",
            ]
        )
        for row in data.spikes_5xx:
            local_ts = _format_local_timestamp(row["window_start"], window.tz_name)
            severity = "SPIKE" if row["status_5xx"] >= config.alert_5xx_spike else "WARN"
            lines.append(
                f"| {local_ts} | {row['vhost']} | {row['status_5xx']} | {row['total_requests']} | {severity} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_report_file(out_path: str | Path, report_text: str) -> None:
    """Atomically write the rendered report to disk."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(report_text, encoding="utf-8")
    os.replace(tmp_path, path)


def _format_aligned_table(headers: list[str], rows: list[list[str]], right_align_cols: set[int]) -> str:
    """Render a compact monospace table suitable for Slack code blocks."""
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    def fmt_row(cells: list[str]) -> str:
        parts = []
        for idx, cell in enumerate(cells):
            if idx in right_align_cols:
                parts.append(cell.rjust(widths[idx]))
            else:
                parts.append(cell.ljust(widths[idx]))
        return "  ".join(parts)

    sep = "  ".join("-" * w for w in widths)
    lines = [fmt_row(headers), sep]
    lines.extend(fmt_row(row) for row in rows)
    return "```\n" + "\n".join(lines) + "\n```"


def build_slack_payload(data: ReportData, config: SentinelConfig) -> dict[str, Any]:
    """Build a rich Slack Block Kit payload for hooks.slack.com webhooks."""
    window = data.window
    host = data.host_summary
    traffic = data.traffic_totals
    alerts = evaluate_alerts(data, config)
    report_day = window.end_local.strftime("%Y-%m-%d")
    status_emoji = ":rotating_light:" if alerts else ":white_check_mark:"
    status_label = "ALERT" if alerts else "OK"

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"VPS Sentinel Daily Report ({report_day})",
                "emoji": True,
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        f"{status_emoji} *Status:* `{status_label}`  |  "
                        f"*Window ({window.tz_name}):* `{window.start_local.strftime('%Y-%m-%d %H:%M')}` -> "
                        f"`{window.end_local.strftime('%Y-%m-%d %H:%M %Z')}`"
                    ),
                }
            ],
        },
        {"type": "divider"},
    ]

    if alerts:
        alert_lines = "\n".join(f":red_circle: {msg}" for msg in alerts)
    else:
        alert_lines = ":large_green_circle: All host, PHP-FPM, and HTTP 5xx metrics remained within thresholds."
    blocks.append(
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Alerts*\n{alert_lines}"},
        }
    )

    blocks.append({"type": "divider"})
    if host["snapshot_count"] == 0:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Host & PHP-FPM Summary*\n_No host snapshots recorded for this reporting window._",
                },
            }
        )
    else:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*Host & PHP-FPM Summary*"},
                "fields": [
                    {"type": "mrkdwn", "text": f"*Load 1m (Peak / Avg)*\n`{host['peak_load_1m']:.2f}` / `{host['avg_load_1m']:.2f}`"},
                    {"type": "mrkdwn", "text": f"*CPU Avg (User / Sys)*\n`{host['avg_cpu_user_pct']:.2f}%` / `{host['avg_cpu_sys_pct']:.2f}%`"},
                    {"type": "mrkdwn", "text": f"*Lowest RAM Available*\n`{host['min_mem_available_mb']} MiB`"},
                    {"type": "mrkdwn", "text": f"*Peak Disk Usage*\n`{host['max_disk_used_pct']:.2f}%`"},
                    {"type": "mrkdwn", "text": f"*PHP-FPM Workers (Peak)*\n`{host['peak_php_fpm_workers']}`"},
                    {"type": "mrkdwn", "text": f"*pm.max_children Hits*\n`{host['total_php_fpm_max_children_hits']}`"},
                ],
            }
        )

    blocks.append({"type": "divider"})
    if traffic["total_requests"] == 0:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Traffic Overview*\n_No Nginx traffic rows recorded for this reporting window._",
                },
            }
        )
    else:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*Traffic Overview*"},
                "fields": [
                    {"type": "mrkdwn", "text": f"*Total Requests*\n`{traffic['total_requests']:,}`"},
                    {"type": "mrkdwn", "text": f"*Exploit Probes*\n`{traffic['total_exploit_probes']:,}`"},
                    {"type": "mrkdwn", "text": f"*HTTP 404 / 499*\n`{traffic['total_404']:,}` / `{traffic['total_499']:,}`"},
                    {"type": "mrkdwn", "text": f"*HTTP 5xx*\n`{traffic['total_5xx']:,}`"},
                    {"type": "mrkdwn", "text": f"*Unique Client IPs*\n`{traffic['unique_ips']:,}`"},
                    {"type": "mrkdwn", "text": f"*Active Virtual Hosts*\n`{traffic['active_vhosts']}`"},
                ],
            }
        )

    if data.top_vhosts:
        table = _format_aligned_table(
            ["Virtual Host", "Reqs", "404", "499", "5xx", "Probes"],
            [
                [
                    row["vhost"][:32],
                    f"{row['total_requests']:,}",
                    f"{row['status_404']:,}",
                    f"{row['status_499']:,}",
                    f"{row['status_5xx']:,}",
                    f"{row['exploit_probes']:,}",
                ]
                for row in data.top_vhosts
            ],
            right_align_cols={1, 2, 3, 4, 5},
        )
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Top Virtual Hosts*\n{table}"[:2950]},
            }
        )

    if data.top_probe_ips:
        table = _format_aligned_table(
            ["Client IP", "Probes", "Reqs", "404", "Vhosts"],
            [
                [
                    row["client_ip"],
                    f"{row['exploit_probes']:,}",
                    f"{row['total_requests']:,}",
                    f"{row['status_404']:,}",
                    str(row["vhosts_targeted"]),
                ]
                for row in data.top_probe_ips
            ],
            right_align_cols={1, 2, 3, 4},
        )
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Top Client IPs by Exploit Probes*\n{table}"[:2950]},
            }
        )

    if data.spikes_5xx:
        table = _format_aligned_table(
            ["Time (Local)", "Virtual Host", "5xx", "Reqs", "Sev"],
            [
                [
                    _format_local_timestamp(row["window_start"], window.tz_name),
                    row["vhost"][:28],
                    str(row["status_5xx"]),
                    str(row["total_requests"]),
                    "SPIKE" if row["status_5xx"] >= config.alert_5xx_spike else "WARN",
                ]
                for row in data.spikes_5xx
            ],
            right_align_cols={2, 3},
        )
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*HTTP 5xx Spikes*\n{table}"[:2950]},
            }
        )

    fallback_text = (
        f"VPS Sentinel Daily Report ({report_day}) — {status_label} | "
        f"Requests: {traffic['total_requests']:,}, 5xx: {traffic['total_5xx']:,}, "
        f"Probes: {traffic['total_exploit_probes']:,}"
    )
    return {
        "text": fallback_text,
        "blocks": blocks,
    }


def send_webhook(
    webhook_url: str,
    report_text: str,
    data: ReportData,
    config: SentinelConfig | None = None,
    timeout: int = 10,
) -> int:
    """POST the daily report as JSON to the configured webhook URL.

    Uses Slack Block Kit automatically for hooks.slack.com endpoints, and a
    generic JSON payload for other webhooks.
    """
    if "hooks.slack.com" in webhook_url.lower() and config is not None:
        payload: dict[str, Any] = build_slack_payload(data, config)
    else:
        payload = {
            "title": f"VPS Sentinel Daily Report ({data.window.end_local.strftime('%Y-%m-%d')})",
            "text": report_text,
            "content": report_text[:1900],
            "window_start_local": data.window.start_local.isoformat(),
            "window_end_local": data.window.end_local.isoformat(),
            "window_start_utc": data.window.start_utc.isoformat(),
            "window_end_utc": data.window.end_utc.isoformat(),
            "host_summary": data.host_summary,
            "traffic_totals": data.traffic_totals,
        }
    encoded = json.dumps(payload).encode("utf-8")
    req = urllib_request.Request(
        webhook_url,
        data=encoded,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "vps-nginx-fpm-sentinel/1.0",
        },
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            if status_code < 200 or status_code >= 300:
                raise RuntimeError(f"Webhook returned non-2xx HTTP status: {status_code}")
            return int(status_code)
    except urllib_error.URLError as exc:
        raise RuntimeError(f"Webhook delivery failed: {exc}") from exc


def run_daily_report(
    config: SentinelConfig,
    *,
    report_date: date | None = None,
    output_file: str | None = None,
    enable_webhook: bool = True,
    conn_factory: Any = None,
) -> tuple[str, ReportData]:
    """Fetch metrics for the daily window, render Markdown, and dispatch outputs."""
    window = compute_report_window(
        report_date=report_date,
        tz_name=config.report_tz,
        end_hour=config.report_end_hour,
    )
    context = conn_factory(config) if conn_factory is not None else db_connection(config)
    with context as conn:
        data = fetch_report_data(conn, window, top_n=config.report_top_n)

    report_text = render_markdown_report(data, config)

    target_file = output_file if output_file is not None else config.report_out_file
    if target_file:
        write_report_file(target_file, report_text)
        LOGGER.info("Wrote daily report to %s", target_file)

    if enable_webhook and config.webhook_url:
        status_code = send_webhook(
            config.webhook_url,
            report_text,
            data,
            config=config,
            timeout=config.webhook_timeout,
        )
        LOGGER.info("Delivered daily report webhook (HTTP %d)", status_code)

    return report_text, data


def _parse_iso_date(raw: str) -> date:
    try:
        return date.fromisoformat(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid date '{raw}'. Expected YYYY-MM-DD.") from exc


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate daily operational report ending at 08:00 America/Santiago."
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file to load before reading environment variables.",
    )
    parser.add_argument(
        "--date",
        type=_parse_iso_date,
        default=None,
        help="Local report end date (YYYY-MM-DD in SENTINEL_REPORT_TZ). Defaults to today.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the rendered Markdown report (overrides SENTINEL_REPORT_OUT_FILE).",
    )
    parser.add_argument(
        "--no-webhook",
        action="store_true",
        help="Skip webhook POST even if SENTINEL_WEBHOOK_URL is configured.",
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
        report_text, _ = run_daily_report(
            config,
            report_date=args.date,
            output_file=args.output,
            enable_webhook=not args.no_webhook,
        )
    except Exception as exc:
        LOGGER.error("Daily report generation failed: %s", exc)
        return 1

    print(report_text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
