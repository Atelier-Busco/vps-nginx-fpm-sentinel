"""Static validation tests for PostgreSQL DDL schema and environment template."""

from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent


class SchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schema_sql = (REPO_ROOT / "sql" / "schema.sql").read_text(encoding="utf-8")
        self.env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")

    def test_schema_contains_required_tables_and_types(self) -> None:
        expected_tokens = [
            "BEGIN;",
            "COMMIT;",
            "CREATE TABLE IF NOT EXISTS host_snapshots",
            "CREATE TABLE IF NOT EXISTS traffic_windows",
            "id BIGSERIAL PRIMARY KEY",
            "captured_at TIMESTAMPTZ NOT NULL",
            "load_1m NUMERIC(6, 2) NOT NULL",
            "cpu_user_pct NUMERIC(5, 2) NOT NULL",
            "cpu_sys_pct NUMERIC(5, 2) NOT NULL",
            "cpu_iowait_pct NUMERIC(5, 2) NOT NULL",
            "mem_available_mb INTEGER NOT NULL",
            "disk_used_pct NUMERIC(5, 2) NOT NULL",
            "php_fpm_workers INTEGER NOT NULL",
            "php_fpm_max_children_hits INTEGER NOT NULL",
            "window_start TIMESTAMPTZ NOT NULL",
            "vhost VARCHAR(150) NOT NULL",
            "client_ip VARCHAR(45) NOT NULL",
            "total_requests INTEGER NOT NULL",
            "status_404 INTEGER NOT NULL",
            "status_499 INTEGER NOT NULL",
            "status_5xx INTEGER NOT NULL",
            "exploit_probes INTEGER NOT NULL",
            "CONSTRAINT uq_traffic_windows_bucket UNIQUE (window_start, vhost, client_ip)",
        ]
        for token in expected_tokens:
            self.assertIn(token, self.schema_sql)

    def test_schema_contains_time_series_indexes_and_balanced_parens(self) -> None:
        for idx in (
            "idx_host_snapshots_captured_at",
            "idx_traffic_windows_window_ip",
            "idx_traffic_windows_window_5xx",
            "idx_traffic_windows_window_probes",
        ):
            self.assertIn(idx, self.schema_sql)
        self.assertEqual(self.schema_sql.count("("), self.schema_sql.count(")"))

    def test_env_example_contains_postgresql_and_santiago_defaults(self) -> None:
        for expected in (
            "SENTINEL_DB_HOST=",
            "SENTINEL_DB_PORT=5432",
            "SENTINEL_DB_NAME=",
            "SENTINEL_DB_USER=",
            "SENTINEL_DB_PASSWORD=",
            "SENTINEL_STATE_FILE=",
            "SENTINEL_REPORT_TZ=America/Santiago",
            "SENTINEL_REPORT_END_HOUR=8",
            "SENTINEL_WEBHOOK_URL=",
        ):
            self.assertIn(expected, self.env_example)


if __name__ == "__main__":
    unittest.main()
