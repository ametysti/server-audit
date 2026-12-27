# Agent guidelines

Maintenance and contribution rules for `server-audit`.

## Repository layout

- `skills/server-audit/scripts/`: modular editable source and runtime layout (`audit.sh` entrypoint, `core.sh`, `helpers_py.sh`, `checks/*.sh`, `report.sh`, and standalone `py/*.py`). Bundled directly by `npx skills add` with no duplicates or generated files in git.
- `audit.sh`: 4-line root launcher delegating to `skills/server-audit/scripts/audit.sh`.
- `scripts/build.sh`: zero-dependency bundler that builds a standalone single-file `dist/audit.sh` (gitignored) for GitHub Releases (`--out <path>`).
- `skills/server-audit/SKILL.md`: full audit and remediation runbook paired with `audit.sh`.
- `tests/test_audit.sh`: zero-dependency regression, syntax, optional `shellcheck`, release-bundle build, hygiene, redaction, and optional `--smoke` test suite.
- `.github/workflows/ci.yml`: CI workflow running `shellcheck`, `tests/test_audit.sh --smoke`, and a multi-distro container matrix (multi-file and standalone bundle).
- `.github/workflows/release.yml`: tag-triggered workflow publishing standalone `audit.sh` and `SHA256SUMS` to GitHub Releases.
- `LICENSE`: MIT License.

## Supply chain and network rules

- Default mode makes zero outbound network calls and zero filesystem writes.
- `--probe-origin`, `--probe-http`, and `--probe-dns` are opt-in and only connect to the user-specified target(s).
- `--probe-tls-local` is opt-in and only runs bounded `openssl s_client` handshakes against local listeners on the audited host.
- `--probe-metadata` is opt-in and only checks reachability of link-local cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) without reading response bodies.
- `--check-cves` only queries `https://api.osv.dev` (IPv6-native, distro-aware package matching, discovered lockfiles, and container images via local `trivy`/`grype`/`syft` or read-only `/proc/<pid>/root` extraction).
- `--check-kev-epss` is opt-in (used with `--check-cves`) and only queries these official endpoints with explicit timeouts:
  - `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - `https://api.first.org/data/v1/epss`
- `--check-upstream` uses HTTPS with explicit `--max-time` bounds and only queries:
  - `https://www.haproxy.org/`
  - `https://vinyl-cache.org/releases/index.html`
  - `https://api.github.com/repos/prometheus/node_exporter/releases/latest` (official Atom fallback on HTTP 403/429: `https://github.com/prometheus/node_exporter/releases.atom`)
  - `https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest` (official Atom fallback on HTTP 403/429: `https://github.com/dani-garcia/vaultwarden/releases.atom`)
- Do not add unofficial mirrors, external scripts, telemetry, or third-party dependencies.

## Safety rules

- Never auto-edit firewall rules (`nftables`, `ufw`, `firewalld`), reverse proxy configs (`haproxy.cfg`, Nginx, Caddy, Traefik, Apache), or database configs in `--fix`.
- Never execute automatic rollbacks, production restores, account locks, password resets, or FIM baseline overwrites.
- Never print, log, store, or echo database passwords, tokens, private keys, connection strings, `Config.Env` values, full password hashes, or auth file contents. Redact secrets recursively before rendering or writing text, JSON, Markdown, or state output.
- Write opt-in state and report files (`--state-file`, `--json-out`, `--markdown-out`, `--cbom-out`) atomically with `0600` permissions (`0700` for newly created parent directories).
- Keep exit codes distinct: `0` clean, `1` FAIL findings, `2` usage/runtime error, `3` warnings only, `4` partial audit (no FAIL, incomplete coverage).
- Validate `sshd` changes with `sshd -t` and roll back immediately on failure.
- Never run major/minor HAProxy branch upgrades or migrate Varnish to Vinyl Cache automatically.
- Keep checks distro- and version-aware so unsupported flags (for example, `X25519MLKEM768` on OpenSSL < 3.5) are never recommended.

## Privacy rules

Public repository. Never commit hostnames, private domains, Tailscale tailnet IDs or IPs, or real keys.

## Testing and conventions

- Use pure LF (`\n`) line endings, UTF-8 without BOM, plain technical prose, no em-dashes, and no `# --- ... ---` banner comments.
- Never put a standalone line equal to `PY` in `skills/server-audit/scripts/py/*.py` (`scripts/build.sh` heredoc delimiter).
- Require synthetic fixtures only in tests and examples; never commit real hostnames, users, domains, IPs, paths, logs, or credentials.
- Never pipe commands directly into `grep -q` under `set -euo pipefail`; capture output into a variable first to avoid SIGPIPE races.
- Validate with `bash tests/test_audit.sh --smoke` (tests both multi-file execution and a temporary standalone release bundle) and run `./audit.sh` read-only across supported Linux distributions before merging changes.
