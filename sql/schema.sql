-- PostgreSQL schema for vps-nginx-fpm-sentinel
-- All timestamps are stored in UTC using TIMESTAMPTZ.
-- Daily reporting windows are evaluated in America/Santiago (ending at 08:00:00 local time)
-- and converted to UTC when querying these tables.

BEGIN;

CREATE TABLE IF NOT EXISTS host_snapshots (
    id BIGSERIAL PRIMARY KEY,
    captured_at TIMESTAMPTZ NOT NULL,
    load_1m NUMERIC(6, 2) NOT NULL CHECK (load_1m >= 0),
    cpu_user_pct NUMERIC(5, 2) NOT NULL CHECK (cpu_user_pct >= 0 AND cpu_user_pct <= 100),
    cpu_sys_pct NUMERIC(5, 2) NOT NULL CHECK (cpu_sys_pct >= 0 AND cpu_sys_pct <= 100),
    cpu_iowait_pct NUMERIC(5, 2) NOT NULL CHECK (cpu_iowait_pct >= 0 AND cpu_iowait_pct <= 100),
    mem_available_mb INTEGER NOT NULL CHECK (mem_available_mb >= 0),
    disk_used_pct NUMERIC(5, 2) NOT NULL CHECK (disk_used_pct >= 0 AND disk_used_pct <= 100),
    php_fpm_workers INTEGER NOT NULL DEFAULT 0 CHECK (php_fpm_workers >= 0),
    php_fpm_max_children_hits INTEGER NOT NULL DEFAULT 0 CHECK (php_fpm_max_children_hits >= 0)
);

CREATE INDEX IF NOT EXISTS idx_host_snapshots_captured_at
    ON host_snapshots (captured_at DESC);

CREATE TABLE IF NOT EXISTS traffic_windows (
    id BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    vhost VARCHAR(150) NOT NULL,
    client_ip VARCHAR(45) NOT NULL,
    total_requests INTEGER NOT NULL DEFAULT 0 CHECK (total_requests >= 0),
    status_404 INTEGER NOT NULL DEFAULT 0 CHECK (status_404 >= 0),
    status_499 INTEGER NOT NULL DEFAULT 0 CHECK (status_499 >= 0),
    status_5xx INTEGER NOT NULL DEFAULT 0 CHECK (status_5xx >= 0),
    exploit_probes INTEGER NOT NULL DEFAULT 0 CHECK (exploit_probes >= 0),
    CONSTRAINT uq_traffic_windows_bucket UNIQUE (window_start, vhost, client_ip)
);

CREATE INDEX IF NOT EXISTS idx_traffic_windows_window_ip
    ON traffic_windows (window_start, client_ip);

CREATE INDEX IF NOT EXISTS idx_traffic_windows_window_5xx
    ON traffic_windows (window_start)
    WHERE status_5xx > 0;

CREATE INDEX IF NOT EXISTS idx_traffic_windows_window_probes
    ON traffic_windows (window_start)
    WHERE exploit_probes > 0;

COMMIT;
