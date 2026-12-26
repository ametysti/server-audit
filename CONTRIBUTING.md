# Contributing

Thanks for contributing to `server-audit`.

## Repository layout

- `skills/server-audit/scripts/`: editable modular source (`audit.sh`, `core.sh`, `helpers_py.sh`, `checks/*.sh`, `report.sh`, `py/*.py`).
- `audit.sh`: 4-line root launcher delegating to `skills/server-audit/scripts/audit.sh`.
- `scripts/build.sh`: builds the standalone single-file `dist/audit.sh` bundle for releases.
- `tests/test_audit.sh`: zero-dependency syntax, hygiene, unit, fixture, redaction, state-diff, and optional `--smoke` tests.
- `examples/`: optional systemd scheduler examples and synthetic sample reports/configs.

## Privacy and synthetic fixture rules

This is a public repository. All pull requests, commits, issues, and test fixtures must:

- Use **synthetic fixtures only** (e.g., `example.invalid`, `192.0.2.x`, `alice`, `deploy-bot`).
- Never include real hostnames, private domains, Tailscale tailnet IDs or IPs, production paths, raw logs, API tokens, private keys, or real password hashes.
- Never hard-code checks for one operator's private applications; discover services generically.

## Supply chain and safety rules

- Default mode must make zero outbound network calls and zero filesystem writes.
- Do not add third-party runtime dependencies, unofficial mirrors, or telemetry.
- Never auto-edit firewall rules, reverse proxy configs, or database configs in `--fix`.
- Never execute automatic rollbacks, account locks, password resets, or baseline overwrites.
- Redact secrets recursively before rendering or writing any output.

## Conventions

- Pure LF (`\n`) line endings, UTF-8 without BOM.
- Plain technical prose, no em-dashes, no `# --- ... ---` banner comments.
- Never pipe commands directly into `grep -q` under `set -euo pipefail`; capture output into a variable first.
- Never put a standalone line equal to `PY` inside `skills/server-audit/scripts/py/*.py` (used as the heredoc delimiter by `scripts/build.sh`).
- Guard optional Linux commands cleanly so minimal containers emit zero bytes to stderr.
- Keep `scripts/build.sh` module lists synchronized when adding new `.sh` or `.py` files.

## Testing

Before opening a PR, run:

```bash
bash tests/test_audit.sh --smoke
```

If `shellcheck` is installed, it runs automatically with `-s bash -S warning -e SC1091,SC2034`.
