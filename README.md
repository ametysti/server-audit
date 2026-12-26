# server-audit

Linux security and post-quantum cryptography audit script (`audit.sh`) with companion agent skills (`skills/server-audit/SKILL.md` and `skills/audit/SKILL.md`).

Default runs are offline, read-only, and make no outbound network calls or filesystem writes. Checks only run for services that are installed and adapt to the detected distro and version.

## What it checks

Covers OS and updates, crypto and post-quantum TLS, accounts/secrets/persistence, kernel and SSH, firewalls and proxies, databases, containers, logging/readiness, and opt-in OSV CVE scanning.

<details>
<summary>Full check list</summary>

- System and updates: OS and kernel details, offline pending updates (`apt`, `dnf`, `apk`, `pacman`), cross-distro reboot and stale-kernel checks (`/var/run/reboot-required`, `needs-restarting -r`, missing `/lib/modules/$(uname -r)`), disk and RAM headroom, failed systemd units, and `unattended-upgrades` / `dnf-automatic`.
- Crypto and TLS: OpenSSL version and `X25519MLKEM768` support, RHEL/Fedora `update-crypto-policies`, local TLS certificate expiry and weak keys/SHA-1 signatures, and Let's Encrypt renewal timers or cron jobs.
- Accounts, permissions, and persistence: non-root UID 0 users, empty `/etc/shadow` hashes, `NOPASSWD: ALL`, `/etc/ld.so.preload`, SUID/SGID files in temp paths, world-writable cron or unit files, web-root `.git` directories and SQL dumps (`*.sql`, `*.sql.gz`, `*.dump`), world-readable `.env`/`.env.*` files (excluding `.example`, `.sample`, `.template`), systemd `EnvironmentFile` permissions (secret-like key names only for `/etc/default/*` and `/etc/sysconfig/*`), SSH private and host key permissions, user cloud/DB/CLI credential files, and world-readable TLS private keys.
- Kernel, MAC, and SSH: `sysctl` baseline (including `tcp_syncookies`, protected links/FIFOs/regular files, `unprivileged_bpf_disabled`, `randomize_va_space`, `accept_source_route`), `/dev/shm` and separate `/tmp`/`/var/tmp` mount options, AppArmor/SELinux status, and context-aware OpenSSH (`sshd -t`, `sshd -T`, `AuthorizedKeysCommand`, forced `command=` entries, PQ KEX via `ssh -Q kex`, `authorized_keys` strength including OpenSSH 10.6+ `mldsa44-ed25519`, public password-auth failures, quiet on Tailscale-only hosts).
- Network, firewalls, and proxies: `nftables`, `ufw`, and `firewalld`, CDN origin-bypass checks (populated sets, no open 80/443 rules, guarded real-IP headers), Tailscale (`TS_SSH_DISABLE_FORWARDING=1`), WireGuard, `fail2ban`/`crowdsec`, wildcard listeners (`:2375`, `:2019`, `:5900`, `:10250`, DB/broker ports, `:11434`, `:8888`, `:6333`, `:6334`, `:19530`, `:8188`, `:9100`, public `:22`), HAProxy, Nginx, Caddy, Traefik, Apache, and Vinyl Cache 9 / legacy Varnish.
- Databases (read-only, PQ TLS 1.3): PostgreSQL, MySQL/MariaDB, ClickHouse, Redis/Valkey, Dragonfly, MongoDB, Memcached, and Elasticsearch/OpenSearch, never echoing secrets.
- Containers and service inventory: Docker and root/rootless Podman (running and stopped, never reading `Config.Env`), runtime socket mounts, sensitive host RW bind mounts, dangerous `CapAdd`, `seccomp=unconfined`/`apparmor=unconfined`, host PID/IPC namespaces, wildcard DB/AI ports, `/var/run/docker.sock` permissions, non-root `docker` group members, systemd system/user units, AI/ML service classification, proxy route correlation, package ownership, custom binary SHA-256 hashes and Go build metadata, language lockfiles/SBOMs, and cron/timers.
- Logging and readiness: `auditd` rules, persistent `systemd-journald` storage, active log shippers, FIM tools (`aide`, `wazuh-agent`, `tripwire`), NTP sync, backup timers and failed backup units, Prometheus `node_exporter` sandboxing, and optional systemd timers.
- Opt-in network checks and reporting: OSV CVE scanning (`--check-cves` against `https://api.osv.dev` for host distro packages and discovered lockfiles: `package-lock.json`, `requirements.txt`, `go.mod`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `composer.lock`, `Gemfile.lock`), CISA KEV and FIRST EPSS enrichment (`--check-kev-epss`), upstream checks (`--check-upstream`), direct-origin probes (`--probe-origin`), JSON/Markdown output, state diffs, exceptions, and recursive secret redaction.

</details>

## Usage

```bash
chmod +x audit.sh
./audit.sh                                  # offline, read-only, zero writes
./audit.sh --format json                    # structured JSON output to stdout
./audit.sh --check-cves --check-kev-epss    # OSV CVEs + CISA KEV/EPSS enrichment
sudo ./audit.sh --fix                       # apply safe, idempotent fixes only (needs root)
```

Run over SSH without copying files onto the server:

```bash
ssh root@<host> 'tr -d "\r" | bash -s' < audit.sh
```

<details>
<summary>More options (reports, state tracking, DB-only, origin probe)</summary>

```bash
./audit.sh --format markdown                                      # Markdown report to stdout
./audit.sh --json-out audit.json --markdown-out audit.md          # save reports (mode 0600)
./audit.sh --state-file state.json --changes-only                 # track state (mode 0600), alert on changes
./audit.sh --compare-state state.json --format json               # read-only diff against saved state
./audit.sh --exceptions exceptions.json --state-file state.json   # apply approved exceptions with expiry
./audit.sh --only-db                                              # audit only database sockets and data stores
./audit.sh --skip-db                                              # skip database and data-store audits
./audit.sh --check-upstream                                       # compare installed versions against official upstream sites
./audit.sh --check-cves                                           # query OSV for unpatched distro and lockfile CVEs
./audit.sh --check-cves --check-kev-epss --cve-max-packages 0     # add CISA KEV/EPSS, scan all packages
./audit.sh --probe-origin <origin-ip>                             # run from outside the CDN to test direct 80/443 bypass
```

</details>

## Safe fixes (`--fix`)

- Applies: `/etc/sysctl.d/99-hardening.conf` (matching all live checks) plus `sysctl --system`, `/etc/ssh/sshd_config.d/99-hardening.conf` (keeps `rsa-sha2-512/256` or ECDSA in `PubkeyAcceptedAlgorithms` when active in `authorized_keys`, rolls back on `sshd -t` failure), `TS_SSH_DISABLE_FORWARDING=1` in `/etc/default/tailscaled`, HAProxy systemd sandboxing drop-in without restarting HAProxy, `chmod o-rwx` on world-readable `.env`/`.env.*` files, and `chmod 0600` on loose SSH private keys and user cloud/DB/CLI credential files.
- Never modifies: firewall rules, reverse proxy configs, database configs, TLS private key permissions, or major/minor HAProxy branch upgrades.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Clean (no unaccepted FAIL/WARN findings and no partial-audit gaps) |
| `1` | FAIL finding(s) present (takes precedence over partial and warnings) |
| `2` | Usage or audit runtime error (bad flags, unreadable/invalid state or exceptions, missing `python3` for Python-dependent options) |
| `3` | Warnings only (no FAIL findings and no partial-audit gaps) |
| `4` | Partial audit (no FAIL findings, but one or more checks were skipped, unsupported, capped, or failed) |

With `--changes-only`, `FAIL` and `WARN` exit codes evaluate alertable findings (`alert == true`); partial coverage still returns `4` unless an alertable `FAIL` is present.

## Exceptions

Accepted exceptions stay visible in reports (`status: accepted_exception`) and do not trigger non-zero exit codes. Expired or invalidated exceptions alert again.

<details>
<summary>Exceptions file format</summary>

```json
{
  "exceptions": [
    {
      "finding_id": "example.finding.id",
      "target": "*",
      "reason": "Documented compensating control in place",
      "approver": "security-owner",
      "approval_date": "2026-01-15",
      "expiry_date": "2026-07-15",
      "invalidation_conditions": {
        "fix_available": true,
        "in_kev": true,
        "exposure_changes_to": ["public"],
        "severity_increases": true
      }
    }
  ]
}
```

</details>

## Agent skills

Two `SKILL.md` skills ship in this repo (compatible with Antigravity, Claude Code, Codex, Cursor, and Gemini CLI):

- `skills/server-audit/SKILL.md` (`/server-audit`): full audit and remediation runbook
- `skills/audit/SKILL.md` (`/audit`): short slash command wrapper

Install with `skills`:

```bash
npx skills add ametysti/server-audit
```

Or copy the skill directories into `.agents/skills/` (workspace), `~/.gemini/config/skills/` (Antigravity), or `~/.claude/skills/` (Claude Code).

```text
/audit                        # read-only local audit (asks for host on non-Linux)
/audit root@<host>            # remote read-only audit over SSH (leaves no files)
/audit root@<host> --full     # + --check-cves --check-kev-epss --check-upstream
/audit --db                   # databases and data stores only
/audit --diff state.json      # compare against a saved state file
/audit --fix                  # read-only first, waits for approval before --fix
```

## License

MIT License. See [LICENSE](LICENSE).
