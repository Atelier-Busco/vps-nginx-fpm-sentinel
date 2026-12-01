# Contributing to vps-nginx-fpm-sentinel

Thank you for considering contributing! This project aims to stay lightweight, predictable, and easy to operate on Linux VPS hosts.

## Guiding Principles

- **Minimal dependencies:** Prefer Python standard library modules plus `psycopg[binary]`.
- **SQL safety:** Every SQL query must use bound parameters (`%s`); never interpolate log data, IPs, or hostnames into SQL strings.
- **Timezone discipline:** Store all database timestamps in `UTC` (`TIMESTAMPTZ`) and handle reporting windows with `zoneinfo.ZoneInfo`.
- **Compatibility:** Keep code compatible with Python 3.10 through 3.12+.

## Local Development & Testing

Run syntax checks and the offline unit test suite before opening a Pull Request:

```bash
python3 -m py_compile src/*.py tests/*.py
python3 -m unittest discover -s tests -v
```

## Pull Request Workflow

1. Fork the repository and create a descriptive feature branch (e.g., `feat/my-improvement` or `fix/log-parser-edge-case`).
2. Keep commits atomic and written in English using conventional prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
3. Add or update unit tests in `tests/` for any behavioral change.
4. Update `README.md` or `CHANGELOG.md` if configuration, CLI flags, or deployment steps change.
5. Open a Pull Request against `main` with a clear summary of the problem, solution, and verification steps.
