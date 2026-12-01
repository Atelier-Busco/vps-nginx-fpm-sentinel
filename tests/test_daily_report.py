"""Unit tests for src/daily_report.py."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import date, datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from src.config import SentinelConfig
from src.daily_report import (
    compute_report_window,
    fetch_report_data,
    render_markdown_report,
    run_daily_report,
)


class FakeReportCursor:
    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.executed: list[tuple[str, object]] = []
        self._current: object = None

    def __enter__(self) -> "FakeReportCursor":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        self.executed.append((sql, params))
        self._current = self._responses.pop(0)

    def fetchone(self) -> object:
        return self._current

    def fetchall(self) -> list[object]:
        return list(self._current)  # type: ignore[arg-type]


class FakeReportConnection:
    def __init__(self, responses: list[object]) -> None:
        self.cursor_obj = FakeReportCursor(responses)

    def cursor(self) -> FakeReportCursor:
        return self.cursor_obj


class DailyReportUnitTests(unittest.TestCase):
    def test_santiago_window_dst_summer_winter_and_transition(self) -> None:
        # Summer time in Chile (CLST = UTC-3): 08:00 local == 11:00 UTC
        summer = compute_report_window(date(2026, 12, 1), tz_name="America/Santiago", end_hour=8)
        self.assertEqual(summer.start_utc, datetime(2026, 11, 30, 11, 0, tzinfo=timezone.utc))
        self.assertEqual(summer.end_utc, datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc))
        self.assertEqual((summer.end_utc - summer.start_utc).total_seconds(), 24 * 3600)

        # Winter standard time in Chile (CLT = UTC-4): 08:00 local == 12:00 UTC
        winter = compute_report_window(date(2026, 7, 15), tz_name="America/Santiago", end_hour=8)
        self.assertEqual(winter.start_utc, datetime(2026, 7, 14, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(winter.end_utc, datetime(2026, 7, 15, 12, 0, tzinfo=timezone.utc))
        self.assertEqual((winter.end_utc - winter.start_utc).total_seconds(), 24 * 3600)

        # Spring-forward DST day in Chile (Sept 2026: UTC-4 -> UTC-3) spans 23h UTC
        spring_dst = compute_report_window(date(2026, 9, 6), tz_name="America/Santiago", end_hour=8)
        self.assertEqual(spring_dst.start_local.hour, 8)
        self.assertEqual(spring_dst.end_local.hour, 8)
        self.assertEqual((spring_dst.end_utc - spring_dst.start_utc).total_seconds(), 23 * 3600)

    def test_zero_rows_report_runs_cleanly(self) -> None:
        cfg = SentinelConfig.from_env({})
        empty_responses = [
            (0, None, None, None, None, None, None, None, None, 0),  # host_snapshots
            (0, 0, 0, 0, 0, 0, 0),  # traffic_totals
            [],  # top_vhosts
            [],  # top_probe_ips
            [],  # spikes_5xx
        ]
        conn = FakeReportConnection(empty_responses)
        window = compute_report_window(date(2026, 12, 1))
        data = fetch_report_data(conn, window, top_n=cfg.report_top_n)
        report = render_markdown_report(data, cfg)

        self.assertIn("No host snapshots recorded for this reporting window.", report)
        self.assertIn("No Nginx traffic rows recorded for this reporting window.", report)
        self.assertIn("No exploit probes detected during this reporting window.", report)
        self.assertIn("No HTTP 5xx responses recorded during this reporting window.", report)

        for sql, _params in conn.cursor_obj.executed:
            self.assertIn("%s", sql)

    def test_populated_report_renders_metrics_alerts_file_and_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "reports" / "daily.md"
            cfg = SentinelConfig.from_env(
                {
                    "SENTINEL_REPORT_OUT_FILE": str(out_file),
                    "SENTINEL_WEBHOOK_URL": "https://hooks.example.test/sentinel",
                    "SENTINEL_ALERT_LOAD_1M": "2.0",
                    "SENTINEL_ALERT_5XX_SPIKE": "5",
                }
            )

            spike_utc = datetime(2026, 12, 1, 2, 15, tzinfo=timezone.utc)  # 23:15 local on Nov 30
            responses = [
                (288, 2.45, 0.88, 18.4, 4.1, 2.3, 1400, 68.5, 16, 2),
                (12450, 310, 19, 14, 87, 412, 3),
                [
                    ("shop.example.cl", 9000, 200, 12, 12, 60),
                    ("blog.example.cl", 3450, 110, 7, 2, 27),
                ],
                [
                    ("203.0.113.99", 55, 120, 115, 2),
                ],
                [
                    (spike_utc, "shop.example.cl", 9, 410),
                ],
            ]
            conn = FakeReportConnection(responses)

            @contextmanager
            def fake_factory(_config: SentinelConfig):
                yield conn

            captured_webhook: dict[str, object] = {}

            class FakeHTTPResponse:
                status = 200

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return None

            def fake_urlopen(req, timeout=10):
                captured_webhook["url"] = req.full_url
                captured_webhook["timeout"] = timeout
                captured_webhook["body"] = json.loads(req.data.decode("utf-8"))
                return FakeHTTPResponse()

            with mock.patch("src.daily_report.urllib_request.urlopen", side_effect=fake_urlopen):
                report, _data = run_daily_report(
                    cfg,
                    report_date=date(2026, 12, 1),
                    conn_factory=fake_factory,
                )

            self.assertIn("Status:** ALERT", report)
            self.assertIn("Peak 1m load (2.45)", report)
            self.assertIn("PHP-FPM pm.max_children reached 2 time(s).", report)
            self.assertIn("shop.example.cl", report)
            self.assertIn("203.0.113.99", report)
            self.assertIn("2026-11-30 23:15", report)
            self.assertIn("| SPIKE |", report)

            self.assertTrue(out_file.is_file())
            self.assertEqual(out_file.read_text(encoding="utf-8"), report)
            self.assertEqual(captured_webhook["url"], "https://hooks.example.test/sentinel")
            self.assertIn("VPS Sentinel Daily Report (2026-12-01)", captured_webhook["body"]["title"])

    def test_slack_webhook_uses_block_kit_payload(self) -> None:
        cfg = SentinelConfig.from_env(
            {
                "SENTINEL_WEBHOOK_URL": "https://hooks.slack.com/services/T000/B000/XXX",
            }
        )
        spike_utc = datetime(2026, 12, 1, 2, 15, tzinfo=timezone.utc)
        responses = [
            (288, 1.25, 0.50, 10.0, 2.0, 0.5, 4096, 40.0, 6, 0),
            (500, 12, 1, 5, 20, 42, 2),
            [("atelierbusco.com", 500, 12, 1, 5, 20)],
            [("45.138.12.14", 20, 50, 10, 1)],
            [(spike_utc, "atelierbusco.com", 5, 100)],
        ]
        conn = FakeReportConnection(responses)

        @contextmanager
        def fake_factory(_config: SentinelConfig):
            yield conn

        captured: dict[str, object] = {}

        class FakeHTTPResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return None

        def fake_urlopen(req, timeout=10):
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return FakeHTTPResponse()

        with mock.patch("src.daily_report.urllib_request.urlopen", side_effect=fake_urlopen):
            run_daily_report(cfg, report_date=date(2026, 12, 1), conn_factory=fake_factory)

        body = captured["body"]
        self.assertIsInstance(body, dict)
        self.assertIn("blocks", body)
        self.assertEqual(body["blocks"][0]["type"], "header")
        self.assertIn("VPS Sentinel Daily Report (2026-12-01)", body["text"])
        serialized = json.dumps(body["blocks"])
        self.assertIn("atelierbusco.com", serialized)
        self.assertIn("45.138.12.14", serialized)
        self.assertIn("```", serialized)


if __name__ == "__main__":
    unittest.main()
