# Agent guidelines

Maintenance and contribution rules for `server-audit`.

## Repository layout

- `audit.sh`: self-contained audit script. Default runs are offline and read-only (no outbound network calls, no filesystem writes). Optional flags enable network checks, structured output, state tracking, and `--fix`.
- `skills/server-audit/SKILL.md`: full audit and remediation runbook paired with `audit.sh`.
- `skills/audit/SKILL.md`: short `/audit` slash command wrapper for `audit.sh`.
- `LICENSE`: MIT License.

## Supply chain and network rules

- Default mode makes zero outbound network calls and zero filesystem writes.
- `--probe-origin` is opt-in and only connects to the user-specified target.
- `--check-cves` only queries `https://api.osv.dev` (IPv6-native, distro-aware package matching and discovered lockfiles).
- `--check-kev-epss` is opt-in (used with `--check-cves`) and only queries these official endpoints with explicit timeouts:
  - `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - `https://api.first.org/data/v1/epss`
- `--check-upstream` uses HTTPS with explicit `--max-time` bounds and only queries:
  - `https://www.haproxy.org/`
  - `https://vinyl-cache.org/releases/index.html`
  - `https://api.github.com/repos/prometheus/node_exporter/releases/latest`
- Do not add unofficial mirrors, external scripts, telemetry, or third-party dependencies.

## Safety rules

- Never auto-edit firewall rules (`nftables`, `ufw`, `firewalld`), reverse proxy configs (`haproxy.cfg`, Nginx, Caddy, Traefik, Apache), or database configs in `--fix`.
- Never print, log, store, or echo database passwords, tokens, private keys, connection strings, `Config.Env` values, full password hashes, or auth file contents. Redact secrets recursively before rendering or writing text, JSON, Markdown, or state output.
- Write opt-in state and report files (`--state-file`, `--json-out`, `--markdown-out`) atomically with `0600` permissions (`0700` for newly created parent directories).
- Keep exit codes distinct: `0` clean, `1` FAIL findings, `2` usage/runtime error, `3` warnings only, `4` partial audit (no FAIL, incomplete coverage).
- Validate `sshd` changes with `sshd -t` and roll back immediately on failure.
- Never run major/minor HAProxy branch upgrades or migrate Varnish to Vinyl Cache automatically.
- Keep checks distro- and version-aware so unsupported flags (for example, `X25519MLKEM768` on OpenSSL < 3.5) are never recommended.

## Privacy rules

Public repository. Never commit hostnames, private domains, Tailscale tailnet IDs or IPs, or real keys.

## Testing and conventions

- Use pure LF (`\n`) line endings, UTF-8 without BOM, plain technical prose, no em-dashes, and no `# --- ... ---` banner comments.
- Never pipe commands directly into `grep -q` under `set -euo pipefail`; capture output into a variable first to avoid SIGPIPE races.
- Validate with `bash -n audit.sh` and run `./audit.sh` read-only across supported Linux distributions before merging changes.
