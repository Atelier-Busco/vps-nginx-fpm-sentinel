# vps-nginx-fpm-sentinel

[![CI](https://github.com/Atelier-Busco/vps-nginx-fpm-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Atelier-Busco/vps-nginx-fpm-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Lightweight observability and security-probe collector for Ubuntu 24.04 LTS VPS hosts running **Nginx** virtual hosts and **PHP 8.3 FPM**, backed by **PostgreSQL** (`psycopg[binary]`).

- Samples Linux host health (`loadavg`, `/proc/stat`, `/proc/meminfo`, root disk usage, active `php-fpm: pool www` workers, and incremental `reached pm.max_children` warnings) every **5 minutes**.
- Incrementally parses per-vhost Nginx access logs (`/var/www/vhosts/*/logs/access.log`) using persisted byte offsets and inode tracking (safely handling `logrotate` truncation and recreation), storing aggregated 5-minute `(window_start, vhost, client_ip)` counters instead of raw log lines.
- Stores all timestamps in **UTC** (`TIMESTAMPTZ`) in PostgreSQL and generates a daily Markdown operational report covering the prior 24 hours ending at **`08:00:00 America/Santiago`** (DST-safe), with optional file output and JSON webhook delivery.

## Project Structure

```text
.
├── .env.example
├── requirements.txt
├── sql/
│   └── schema.sql
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── db.py
│   ├── collector.py
│   └── daily_report.py
├── deploy/
│   ├── vps-sentinel-collector.service
│   ├── vps-sentinel-collector.timer
│   ├── vps-sentinel-report.service
│   └── vps-sentinel-report.timer
└── tests/
    ├── test_schema.py
    ├── test_collector.py
    └── test_daily_report.py
```

## Prerequisites

- Ubuntu 24.04 LTS (or Linux with Python 3.10+ / 3.12+ and systemd)
- PostgreSQL 14+ (local or managed remote instance)
- Nginx virtual host logs under `/var/www/vhosts/*/logs/access.log` (configurable via `SENTINEL_VHOST_LOG_GLOB`)
- PHP 8.3 FPM log at `/var/log/php8.3-fpm.log` (configurable via `SENTINEL_PHP_FPM_LOG`)

## 1. PostgreSQL Setup

Create a dedicated database and least-privilege role:

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE sentinel_user WITH LOGIN PASSWORD 'replace_with_strong_password';
CREATE DATABASE vps_sentinel OWNER sentinel_user;
SQL
```

Apply the schema:

```bash
psql -h 127.0.0.1 -U sentinel_user -d vps_sentinel -v ON_ERROR_STOP=1 -f sql/schema.sql
```

## 2. Application Installation & Permissions

Install into `/opt/vps-nginx-fpm-sentinel` using a dedicated unprivileged service user (`sentinel`):

```bash
sudo useradd --system --home-dir /opt/vps-nginx-fpm-sentinel --shell /usr/sbin/nologin --groups adm sentinel

sudo mkdir -p /opt/vps-nginx-fpm-sentinel /etc/vps-sentinel /var/lib/vps-sentinel /var/log/vps-sentinel
sudo cp -r . /opt/vps-nginx-fpm-sentinel/
sudo chown -R sentinel:adm /opt/vps-nginx-fpm-sentinel /var/lib/vps-sentinel /var/log/vps-sentinel

sudo -u sentinel python3 -m venv /opt/vps-nginx-fpm-sentinel/.venv
sudo -u sentinel /opt/vps-nginx-fpm-sentinel/.venv/bin/pip install --upgrade pip
sudo -u sentinel /opt/vps-nginx-fpm-sentinel/.venv/bin/pip install -r /opt/vps-nginx-fpm-sentinel/requirements.txt
```

### Log Read Permissions

The `sentinel` user belongs to the `adm` group, which grants read-only access to `/var/log/php8.3-fpm.log` on Ubuntu. If your virtual host logs under `/var/www/vhosts/*/logs/access.log` are not readable by `adm`, grant read-only POSIX ACLs without running the collector as `root`:

```bash
sudo setfacl -m g:adm:rx /var/www/vhosts /var/www/vhosts/*/ /var/www/vhosts/*/logs
sudo setfacl -d -m g:adm:r /var/www/vhosts/*/logs
sudo setfacl -m g:adm:r /var/www/vhosts/*/logs/access.log
```

## 3. Environment Configuration

Copy `.env.example` to `/etc/vps-sentinel/sentinel.env` and restrict permissions:

```bash
sudo cp /opt/vps-nginx-fpm-sentinel/.env.example /etc/vps-sentinel/sentinel.env
sudo chown root:sentinel /etc/vps-sentinel/sentinel.env
sudo chmod 0640 /etc/vps-sentinel/sentinel.env
sudo nano /etc/vps-sentinel/sentinel.env
```

### Key Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SENTINEL_DB_HOST` | `127.0.0.1` | PostgreSQL hostname |
| `SENTINEL_DB_PORT` | `5432` | PostgreSQL port |
| `SENTINEL_DB_NAME` | `vps_sentinel` | PostgreSQL database name |
| `SENTINEL_DB_USER` | `sentinel_user` | PostgreSQL username |
| `SENTINEL_DB_PASSWORD` | *(empty)* | PostgreSQL password |
| `SENTINEL_DB_SSLMODE` | `prefer` | PostgreSQL SSL mode (`prefer`, `require`, `verify-full`) |
| `SENTINEL_DB_CONNECT_TIMEOUT` | `5` | Connection timeout in seconds |
| `SENTINEL_VHOST_LOG_GLOB` | `/var/www/vhosts/*/logs/access.log` | Glob pattern for Nginx access logs |
| `SENTINEL_PHP_FPM_LOG` | `/var/log/php8.3-fpm.log` | PHP-FPM error/warning log path |
| `SENTINEL_PHP_FPM_POOL_MATCH` | `php-fpm: pool www` | Substring matched against `/proc/<pid>/cmdline` |
| `SENTINEL_STATE_FILE` | `/var/lib/vps-sentinel/state.json` | Persisted byte-offset and inode state file |
| `SENTINEL_REPORT_TZ` | `America/Santiago` | IANA timezone for daily report window |
| `SENTINEL_REPORT_END_HOUR` | `8` | Local hour (`0-23`) where the 24h report window ends |
| `SENTINEL_REPORT_OUT_FILE` | *(empty)* | Optional path to write the rendered Markdown report |
| `SENTINEL_WEBHOOK_URL` | *(empty)* | Optional HTTPS webhook URL for JSON report POST |

## 4. Manual Verification

Test the collector without writing to PostgreSQL or advancing offsets:

```bash
sudo -u sentinel /opt/vps-nginx-fpm-sentinel/.venv/bin/python3 \
  /opt/vps-nginx-fpm-sentinel/src/collector.py \
  --env-file /etc/vps-sentinel/sentinel.env \
  --dry-run
```

Run a real collection cycle (running it twice consecutively will not re-process already-read log bytes):

```bash
sudo -u sentinel /opt/vps-nginx-fpm-sentinel/.venv/bin/python3 \
  /opt/vps-nginx-fpm-sentinel/src/collector.py \
  --env-file /etc/vps-sentinel/sentinel.env
```

Generate a daily report on demand (optionally targeting a specific `America/Santiago` end date):

```bash
sudo -u sentinel /opt/vps-nginx-fpm-sentinel/.venv/bin/python3 \
  /opt/vps-nginx-fpm-sentinel/src/daily_report.py \
  --env-file /etc/vps-sentinel/sentinel.env \
  --date 2026-12-01 \
  --no-webhook
```

## 5. Systemd Installation

Install and enable both timers:

```bash
sudo cp /opt/vps-nginx-fpm-sentinel/deploy/vps-sentinel-*.service /etc/systemd/system/
sudo cp /opt/vps-nginx-fpm-sentinel/deploy/vps-sentinel-*.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vps-sentinel-collector.timer vps-sentinel-report.timer
```

Verify active schedules and logs:

```bash
systemctl list-timers 'vps-sentinel-*'
journalctl -u vps-sentinel-collector.service -n 30 --no-pager
journalctl -u vps-sentinel-report.service -n 50 --no-pager
```

## 6. Running Unit Tests

All unit tests run offline using the Python standard library (`unittest`):

```bash
python3 -m py_compile src/*.py tests/*.py
python3 -m unittest discover -s tests -v
```

## Security Notes

- Every SQL statement uses PostgreSQL bound parameters (`%s`); log lines, client IPs, and virtual host names are never interpolated into SQL strings.
- Zero credentials are stored in source code; keep `/etc/vps-sentinel/sentinel.env` owned by `root:sentinel` with mode `0640`.
- Systemd services run unprivileged (`User=sentinel`) with `NoNewPrivileges=true`, `PrivateTmp=true`, and `ProtectSystem=strict`.

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local testing and Pull Request guidelines.
- See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## License

Released under the [MIT License](LICENSE).
