# Specification: vps-nginx-fpm-sentinel

## 1. Deliverables & File Structure
- `sql/schema.sql`: DDL for `host_snapshots` and `traffic_windows` (compatible with PostgreSQL and MySQL/MariaDB).
- `src/collector.py`: 5-minute metrics and incremental log parser that writes aggregated rows to the database.
- `src/daily_report.py`: Queries the prior 24 hours ending at `08:00` `America/Santiago` and outputs a structured Markdown/text report (stdout and optional file/webhook).
- `deploy/vps-sentinel-collector.service` & `deploy/vps-sentinel-collector.timer`: systemd timer running every 5 minutes.
- `deploy/vps-sentinel-report.service` & `deploy/vps-sentinel-report.timer`: systemd timer running daily at `08:00:00` in `America/Santiago`.
- `.env.example`: Environment variable template for DB connection, paths, thresholds, and optional webhook URL.
- `README.md`: Setup, permissions, systemd installation, and open-source usage instructions.

## 2. Database Schema
### Table `host_snapshots`
- `id`: Auto-incrementing 64-bit integer primary key.
- `captured_at`: Timestamp (`UTC`) when the snapshot was taken.
- `load_1m`: 1-minute load average (`DECIMAL(6,2)`).
- `cpu_user_pct`, `cpu_sys_pct`, `cpu_iowait_pct`: CPU utilization percentages (`DECIMAL(5,2)`).
- `mem_available_mb`: Available memory in MiB (`INT`).
- `disk_used_pct`: Root filesystem usage percentage (`DECIMAL(5,2)`).
- `php_fpm_workers`: Active `php-fpm: pool www` worker count (`INT`).
- `php_fpm_max_children_hits`: Count of `reached pm.max_children` warnings observed since last run (`INT`).

### Table `traffic_windows`
- `id`: Auto-incrementing 64-bit integer primary key.
- `window_start`: 5-minute bucket start timestamp (`UTC`).
- `vhost`: Virtual host directory/domain name (`VARCHAR(150)`).
- `client_ip`: Source IP address (`VARCHAR(45)`).
- `total_requests`, `status_404`, `status_499`, `status_5xx`, `exploit_probes`: Integer counters (`INT`).

## 3. Functional Requirements
### Collector (`src/collector.py`)
1. Read `os.getloadavg()`, `/proc/meminfo` (`MemAvailable`), `os.statvfs("/")`, and CPU delta from `/proc/stat` across a short sample interval (e.g., 1 second).
2. Count active `php-fpm: pool www` processes and scan new lines in `/var/log/php8.3-fpm.log` for `reached pm.max_children`.
3. Scan `/var/www/vhosts/*/logs/access.log` incrementally using persisted byte offsets in `SENTINEL_STATE_FILE`.
4. Classify requests by HTTP status (`404`, `499`, `>=500`) and flag `exploit_probes` when paths match sensitive probe patterns (`.env`, `.git`, `wp-config`, `appsettings.json`, `.aws`, `terraform`, `serverless`, `settings.py`, `vault.json`, `config/`, or `/toggle*` probe paths).
5. Insert 1 row into `host_snapshots` and aggregated rows into `traffic_windows` per run.

### Daily Report (`src/daily_report.py`)
1. Compute the reporting window in `America/Santiago` ending at `08:00:00` local time on the execution date (previous 24 hours: `08:00` yesterday to `08:00` today in `America/Santiago`, converted to `UTC` for SQL queries).
2. Summarize peak and average `load_1m`, lowest `mem_available_mb`, `disk_used_pct`, total `php_fpm_max_children_hits`, top `vhost` by requests/404/499/5xx, top `client_ip` by `exploit_probes`, and any `5xx` spikes.
3. Print the formatted report to `stdout`, optionally write to `SENTINEL_REPORT_OUT_FILE`, and optionally POST JSON/text to `SENTINEL_WEBHOOK_URL` if configured.

## 4. Acceptance Criteria
- Running `python3 src/collector.py` twice in a row does not re-process previously read log bytes unless a log file was truncated/rotated.
- `python3 src/daily_report.py` runs cleanly even when `traffic_windows` has zero rows for the window.
- All SQL statements use bound parameters (`%s`) and contain no string-interpolated user/log values.