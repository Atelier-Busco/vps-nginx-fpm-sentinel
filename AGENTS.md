# Agent Instructions for Antigravity

- Follow `CONTEXT.md` and `SPEC.md` strictly as the source of truth.
- Implement complete, runnable code with zero placeholders or `TODO` stubs in production modules.
- Write all code, comments, CLI flags, environment variable names, log messages, and Git commits in clear English.
- Keep dependencies minimal; prefer Python standard library plus a single DB driver (`psycopg[binary]` or `mysql-connector-python`).
- Ensure all timestamps handle `UTC` storage and `America/Santiago` (`zoneinfo.ZoneInfo("America/Santiago")`) reporting accurately.
- Verify syntax and unit logic with `python3 -m py_compile` and a test suite (`pytest` or `unittest`) before finishing.