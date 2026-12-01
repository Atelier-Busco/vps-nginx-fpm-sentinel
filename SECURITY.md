# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using **GitHub Security Advisories** (`Security` tab -> `Report a vulnerability`) in this repository. Include:

- A clear description of the issue and affected component (`src/collector.py`, `src/daily_report.py`, `sql/schema.sql`, or `deploy/`).
- Steps to reproduce or a minimal proof of concept.
- Potential impact (e.g., privilege escalation, SQL injection, secret exposure, or DoS).

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Hardening Reminders for Operators

- Keep `/etc/vps-sentinel/sentinel.env` owned by `root:sentinel` with permissions `0640`.
- Never commit `.env` files, SSH keys (`*.pem`), or database credentials to version control.
- Run systemd services under the unprivileged `sentinel` user with read-only log access (`adm` group / POSIX ACLs).
