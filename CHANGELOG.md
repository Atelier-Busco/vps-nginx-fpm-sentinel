# Changelog

All notable changes to `vps-nginx-fpm-sentinel` are documented in this file.

## [0.1.0] - 2026-12-01

### Added
- **Database Schema (`feat/db-schema`):** PostgreSQL DDL (`sql/schema.sql`) for `host_snapshots` and `traffic_windows` using `BIGSERIAL`, `TIMESTAMPTZ`, `NUMERIC`/`INTEGER`, unique bucket constraint (`uq_traffic_windows_bucket`), and time-series/partial indexes, plus `.env.example` and `requirements.txt` (`psycopg[binary]`).
- **Metrics Collector (`feat/collector-core`):** Added `src/config.py`, `src/db.py`, and `src/collector.py` implementing Linux `/proc` host metrics, PHP-FPM worker and `pm.max_children` monitoring, incremental Nginx access log parsing with byte-offset/inode rotation tracking, exploit-probe classification, and transactional parameterized PostgreSQL upserts.
- **Daily Operational Report (`feat/daily-report`):** Added `src/daily_report.py` evaluating DST-safe `America/Santiago` reporting windows ending at `08:00:00` local time, querying UTC timestamps with parameterized SQL, handling zero-row windows gracefully, and supporting stdout, atomic file output, and JSON webhook delivery.
- **Systemd Deployment (`feat/systemd-deploy`):** Added hardened oneshot services and timers (`deploy/vps-sentinel-collector.{service,timer}` every 5 minutes and `deploy/vps-sentinel-report.{service,timer}` daily at `08:00:00 America/Santiago`).
- **Tests & Documentation (`feat/tests-and-docs`):** Added stdlib `unittest` suite (`tests/test_schema.py`, `tests/test_collector.py`, `tests/test_daily_report.py`) and complete production/open-source setup guide (`README.md`).
