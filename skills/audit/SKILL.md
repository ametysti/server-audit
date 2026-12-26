---
name: audit
description: Short slash command (/audit) for read-only Linux security, database, container, CVE, and post-quantum auditing with audit.sh. Supports optional arguments such as <user@host>, --full, --db, --diff <state.json>, and --fix.
---

# Audit

Short slash command wrapper around `audit.sh`. Read [server-audit/SKILL.md](../server-audit/SKILL.md) for the full PQ distro matrix, proxy traps, database checks, and manual remediation runbook.

## Rules
1. Always run `audit.sh` read-only first (offline by default, zero writes, zero outbound calls).
2. Never print, log, store, or echo secret values, tokens, private keys, connection strings, `Config.Env` values, or full password hashes.
3. Wait for explicit user approval before modifying any live server. For manual edits (firewalls, proxies, databases), show diff, validation command, and rollback plan first.
4. Only query official endpoints when opt-in flags are requested (`api.osv.dev` for `--check-cves`, CISA KEV and FIRST EPSS for `--check-kev-epss`, and `haproxy.org`, `vinyl-cache.org`, and GitHub `prometheus/node_exporter` for `--check-upstream`).
5. Report `[FAIL]`, then `[WARN]`, then passed checks and any `partial_coverage` / `skipped_checks`. Separate `--fix` items from manual changes.

## Command arguments
Map arguments passed after `/audit` as follows:
- `/audit` -> run `./audit.sh` read-only locally (if running on a non-Linux workstation, ask which `<user@host>` to audit over SSH).
- `/audit <user@host>` -> run remotely over SSH without leaving files: `ssh <user@host> 'tr -d "\r" | bash -s' < audit.sh`
- `/audit --full` -> add `--check-cves --check-kev-epss --check-upstream` (combine with `<user@host>` when given).
- `/audit --db` -> run with `--only-db`.
- `/audit --diff <state.json>` -> run with `--compare-state <state.json> --format json`.
- `/audit --fix` -> run read-only first, summarize `[FAIL]`/`[WARN]` findings and exact `--fix` scope (sysctl baseline, SSH hardening drop-in with RSA/ECDSA lockout guard and `sshd -t` rollback, `TS_SSH_DISABLE_FORWARDING=1`, HAProxy systemd drop-in without restart, and safe `chmod o-rwx` / `chmod 0600` tightening on `.env`, SSH private keys, and user credential files), and wait for explicit approval before executing `sudo ./audit.sh --fix`.

Without a local checkout, fetch and inspect `https://raw.githubusercontent.com/ametysti/server-audit/main/audit.sh` before running.
Exit codes: `0` clean, `1` FAIL findings, `2` usage/runtime error, `3` warnings only, `4` partial audit (no FAIL, incomplete coverage).
