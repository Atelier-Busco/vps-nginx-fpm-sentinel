"""Unit tests for src/collector.py."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from src.collector import (
    HostSnapshot,
    TrafficAggregate,
    collect_traffic_aggregates,
    compute_cpu_percentages,
    count_fpm_max_children_hits,
    count_php_fpm_workers,
    floor_to_5min_utc,
    is_exploit_probe,
    load_state,
    parse_nginx_access_line,
    parse_proc_stat_cpu,
    persist_collection,
    read_mem_available_mb,
    read_new_lines_incremental,
    run_collector,
)
from src.config import SentinelConfig


class FakeCursor:
    def __init__(self, fail_on_execute: bool = False) -> None:
        self.executed: list[tuple[str, object]] = []
        self.fail_on_execute = fail_on_execute

    def __enter__(self) -> "FakeCursor":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        if self.fail_on_execute:
            raise RuntimeError("Simulated DB execute failure")
        self.executed.append((sql, params))

    def executemany(self, sql: str, seq_of_params: list[object]) -> None:
        if self.fail_on_execute:
            raise RuntimeError("Simulated DB executemany failure")
        self.executed.append((sql, list(seq_of_params)))


class FakeConnection:
    def __init__(self, fail_on_execute: bool = False) -> None:
        self.cursor_obj = FakeCursor(fail_on_execute=fail_on_execute)
        self.committed = False
        self.rolled_back = False

    def cursor(self) -> FakeCursor:
        return self.cursor_obj

    def commit(self) -> None:
        self.committed = True

    def rollback(self) -> None:
        self.rolled_back = True


class CollectorUnitTests(unittest.TestCase):
    def test_proc_readers_and_cpu_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meminfo = Path(tmp) / "meminfo"
            meminfo.write_text(
                "MemTotal:       8192000 kB\n"
                "MemFree:        1024000 kB\n"
                "MemAvailable:   3145728 kB\n",
                encoding="utf-8",
            )
            self.assertEqual(read_mem_available_mb(meminfo), 3072)

            stat_a = Path(tmp) / "stat_a"
            stat_b = Path(tmp) / "stat_b"
            stat_a.write_text("cpu  100 10 50 800 40 0 0 0 0 0\n", encoding="utf-8")
            stat_b.write_text("cpu  150 20 70 840 60 5 5 0 0 0\n", encoding="utf-8")
            first = parse_proc_stat_cpu(stat_a)
            second = parse_proc_stat_cpu(stat_b)
            # Deltas: user=50, nice=10 (60), sys=20+5+5 (30), idle=40, iowait=20 -> total=150
            user_pct, sys_pct, iowait_pct = compute_cpu_percentages(first, second)
            self.assertEqual((user_pct, sys_pct, iowait_pct), (40.0, 20.0, 13.33))
            # Zero-delta guard
            self.assertEqual(compute_cpu_percentages(first, first), (0.0, 0.0, 0.0))

    def test_count_php_fpm_workers_from_mock_proc(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            for pid, cmd in (
                ("101", b"php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)\x00"),
                ("102", b"php-fpm: pool www\x00"),
                ("103", b"php-fpm: pool www\x00"),
                ("104", b"nginx: worker process\x00"),
            ):
                pdir = proc_root / pid
                pdir.mkdir()
                (pdir / "cmdline").write_bytes(cmd)
            (proc_root / "not_a_pid").mkdir()

            self.assertEqual(count_php_fpm_workers("php-fpm: pool www", proc_root), 2)

    def test_exploit_probe_detection_covers_spec_patterns_and_url_encoding(self) -> None:
        probe_requests = [
            "GET /.env HTTP/1.1",
            "GET /.env.production HTTP/1.1",
            "GET /%2eenv HTTP/1.1",
            "GET /.git/config HTTP/1.1",
            "GET /wp-config.php HTTP/1.1",
            "GET /appsettings.json HTTP/1.1",
            "GET /.aws/credentials HTTP/1.1",
            "GET /terraform.tfstate HTTP/1.1",
            "GET /serverless.yml HTTP/1.1",
            "GET /app/settings.py HTTP/1.1",
            "GET /vault.json HTTP/1.1",
            "GET /config/database.yml HTTP/1.1",
            "GET /toggle HTTP/1.1",
            "GET /toggle-debug?x=1 HTTP/1.1",
        ]
        for req in probe_requests:
            self.assertTrue(is_exploit_probe(req), f"Expected probe match for: {req}")

        benign_requests = [
            "GET / HTTP/1.1",
            "GET /index.php?page=home HTTP/1.1",
            "POST /api/v1/orders HTTP/1.1",
            "GET /assets/app.min.js HTTP/1.1",
        ]
        for req in benign_requests:
            self.assertFalse(is_exploit_probe(req), f"Unexpected probe match for: {req}")

    def test_incremental_read_handles_repeat_partial_truncation_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "access.log"
            log_file.write_text("line1\nline2\npartial_without_newline", encoding="utf-8")

            # First read consumes only complete lines.
            lines_1, entry_1 = read_new_lines_incremental(log_file, None)
            self.assertEqual(lines_1, ["line1", "line2"])

            # Second read with no new newline returns nothing.
            lines_2, entry_2 = read_new_lines_incremental(log_file, entry_1)
            self.assertEqual(lines_2, [])
            self.assertEqual(entry_2["offset"], entry_1["offset"])

            # Completing the partial line reads it cleanly.
            with open(log_file, "a", encoding="utf-8") as handle:
                handle.write("_completed\n")
            lines_3, entry_3 = read_new_lines_incremental(log_file, entry_2)
            self.assertEqual(lines_3, ["partial_without_newline_completed"])

            # Truncation (copytruncate) resets offset to 0.
            log_file.write_text("after_truncate\n", encoding="utf-8")
            lines_4, entry_4 = read_new_lines_incremental(log_file, entry_3)
            self.assertEqual(lines_4, ["after_truncate"])

            # Rotation (new inode with larger content) also resets offset to 0.
            rotated = Path(tmp) / "access.log.new"
            rotated.write_text("rotated_line_1\nrotated_line_2\nrotated_line_3\n", encoding="utf-8")
            rotated.replace(log_file)
            lines_5, _ = read_new_lines_incremental(log_file, entry_4)
            self.assertEqual(lines_5, ["rotated_line_1", "rotated_line_2", "rotated_line_3"])

    def test_running_collector_twice_does_not_reprocess_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vhost_dir = root / "vhosts" / "shop.example.cl" / "logs"
            vhost_dir.mkdir(parents=True)
            access_log = vhost_dir / "access.log"
            access_log.write_text(
                '203.0.113.10 - - [01/Dec/2026:15:32:10 +0000] "GET /.env HTTP/1.1" 404 150 "-" "curl/8.5"\n'
                '203.0.113.10 - - [01/Dec/2026:15:33:15 +0000] "GET /checkout HTTP/1.1" 502 552 "-" "Mozilla/5.0"\n'
                '2001:db8::5 - - [01/Dec/2026:15:34:01 +0000] "GET /slow HTTP/1.1" 499 0 "-" "Mozilla/5.0"\n',
                encoding="utf-8",
            )
            fpm_log = root / "php8.3-fpm.log"
            fpm_log.write_text(
                "[01-Dec-2026 15:31:00] WARNING: [pool www] server reached pm.max_children setting (20)\n",
                encoding="utf-8",
            )
            state_file = root / "state.json"

            cfg = SentinelConfig.from_env(
                {
                    "SENTINEL_VHOST_LOG_GLOB": str(root / "vhosts" / "*" / "logs" / "access.log"),
                    "SENTINEL_PHP_FPM_LOG": str(fpm_log),
                    "SENTINEL_STATE_FILE": str(state_file),
                    "SENTINEL_CPU_SAMPLE_SECONDS": "0.05",
                }
            )

            connections: list[FakeConnection] = []

            @contextmanager
            def fake_conn_factory(_config: SentinelConfig):
                conn = FakeConnection()
                connections.append(conn)
                yield conn

            fixed_now = datetime(2026, 12, 1, 15, 35, 0, tzinfo=timezone.utc)
            with mock.patch("src.collector.sample_cpu_percentages", return_value=(12.5, 3.2, 0.8)), mock.patch(
                "src.collector.read_load_1m", return_value=0.75
            ), mock.patch("src.collector.read_mem_available_mb", return_value=2048), mock.patch(
                "src.collector.read_disk_used_pct", return_value=42.1
            ), mock.patch("src.collector.count_php_fpm_workers", return_value=6):
                snap_1, rows_1 = run_collector(cfg, now_utc=fixed_now, conn_factory=fake_conn_factory)
                snap_2, rows_2 = run_collector(cfg, now_utc=fixed_now, conn_factory=fake_conn_factory)

            # First run parses all lines.
            self.assertEqual(snap_1.php_fpm_max_children_hits, 1)
            self.assertEqual(len(rows_1), 2)
            by_ip = {row.client_ip: row for row in rows_1}
            self.assertEqual(by_ip["203.0.113.10"].total_requests, 2)
            self.assertEqual(by_ip["203.0.113.10"].status_404, 1)
            self.assertEqual(by_ip["203.0.113.10"].status_5xx, 1)
            self.assertEqual(by_ip["203.0.113.10"].exploit_probes, 1)
            self.assertEqual(by_ip["203.0.113.10"].window_start, datetime(2026, 12, 1, 15, 30, tzinfo=timezone.utc))
            self.assertEqual(by_ip["2001:db8::5"].status_499, 1)

            # Second consecutive run does NOT re-process previously read bytes.
            self.assertEqual(snap_2.php_fpm_max_children_hits, 0)
            self.assertEqual(rows_2, [])

            # Verify parameterized SQL statements contain %s and no raw IP/vhost interpolation.
            for conn in connections:
                self.assertTrue(conn.committed)
                for sql, _params in conn.cursor_obj.executed:
                    self.assertIn("%s", sql)
                    self.assertNotIn("203.0.113.10", sql)
                    self.assertNotIn("shop.example.cl", sql)

    def test_db_failure_rolls_back_and_does_not_advance_state_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vhost_dir = root / "vhosts" / "api.example.cl" / "logs"
            vhost_dir.mkdir(parents=True)
            access_log = vhost_dir / "access.log"
            access_log.write_text(
                '198.51.100.7 - - [01/Dec/2026:15:30:05 +0000] "GET /wp-config.php HTTP/1.1" 404 100 "-" "bot"\n',
                encoding="utf-8",
            )
            state_file = root / "state.json"

            cfg = SentinelConfig.from_env(
                {
                    "SENTINEL_VHOST_LOG_GLOB": str(root / "vhosts" / "*" / "logs" / "access.log"),
                    "SENTINEL_PHP_FPM_LOG": str(root / "missing-fpm.log"),
                    "SENTINEL_STATE_FILE": str(state_file),
                }
            )
            failing_conn = FakeConnection(fail_on_execute=True)

            @contextmanager
            def failing_factory(_config: SentinelConfig):
                yield failing_conn

            with mock.patch("src.collector.sample_cpu_percentages", return_value=(1.0, 1.0, 0.0)), mock.patch(
                "src.collector.read_load_1m", return_value=0.1
            ), mock.patch("src.collector.read_mem_available_mb", return_value=1024), mock.patch(
                "src.collector.read_disk_used_pct", return_value=30.0
            ), mock.patch("src.collector.count_php_fpm_workers", return_value=2):
                with self.assertRaises(RuntimeError):
                    run_collector(cfg, conn_factory=failing_factory)

            self.assertTrue(failing_conn.rolled_back)
            self.assertFalse(failing_conn.committed)
            self.assertFalse(state_file.exists())


if __name__ == "__main__":
    unittest.main()
