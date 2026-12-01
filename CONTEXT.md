# Project Context: vps-nginx-fpm-sentinel

## Purpose
Lightweight observability and security-probe collector for Linux VPS hosts running Nginx virtual hosts and PHP-FPM. It samples host health and Nginx/PHP-FPM activity every 5 minutes into a relational database and generates a consolidated daily operational report at 08:00 Chile local time (`America/Santiago`).

## Target Environment
- OS: Ubuntu 24.04 LTS (x86_64) on cloud VMs (e.g., Azure Linux VM).
- Web & Runtime Stack: Nginx (`/etc/nginx/sites-enabled/*`, per-vhost logs under `/var/www/vhosts/*/logs/access.log` and `/var/www/vhosts/*/logs/error.log`), PHP 8.3 FPM (`/var/log/php8.3-fpm.log`), optional Redis / PM2 processes.
- Database Target: PostgreSQL or MySQL/MariaDB (configurable via environment variables, using parameterized queries and indexed time-series tables).
- Schedule & Timezone:
  - Collector runs every 5 minutes (`*/5 * * * *`).
  - Daily report runs at `08:00` local time in `America/Santiago` (`TZ=America/Santiago` or explicit conversion from UTC).

## Architectural Principles
- Low overhead: standard Python 3.12+ library with minimal external DB driver dependency (`psycopg` or `mysql-connector-python`).
- Incremental log parsing: track byte offsets per log file in a persistent state JSON file; reset offset to `0` if file size shrinks due to log rotation or truncation.
- Aggregated storage: store 5-minute host snapshots and aggregated per-vhost / per-IP / per-5-minute traffic metrics rather than dumping raw access log lines.
- Fail-safe execution: short DB connection timeouts, zero secrets hardcoded in source code, and complete configuration via environment variables.