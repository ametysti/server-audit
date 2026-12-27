# server-audit

Linux security and post-quantum cryptography audit script (`audit.sh`) with a companion agent skill (`skills/server-audit/SKILL.md`).

Default runs are offline, read-only, and make no outbound network calls or filesystem writes. Checks only run for services that are installed and adapt to the detected distro and version.

## What it checks

Covers OS and updates, crypto and post-quantum TLS, accounts/secrets/persistence, kernel and SSH, firewalls and proxies, databases, containers, logging/readiness, and opt-in OSV CVE scanning.

<details>
<summary>Full check list</summary>

- System and updates: OS and kernel details, offline pending updates (`apt`, `dnf`, `apk`), cross-distro reboot and stale-kernel checks (`/var/run/reboot-required`, `needs-restarting -r`, `dnf needs-restarting -r`, missing `/lib/modules/$(uname -r)`), root and non-root local disk and inode usage, RAM headroom, missing swap on <= 4 GiB RAM hosts, recent kernel OOM kills, failed systemd units, systemd crash loops (`NRestarts >= 5`), custom unsandboxed public root services, and `unattended-upgrades` / `dnf-automatic`.
- Crypto and TLS: OpenSSL version and `X25519MLKEM768` support, RHEL/Alma/Rocky `update-crypto-policies`, local TLS certificate expiry and weak keys/SHA-1 signatures, and Let's Encrypt renewal timers or cron jobs.
- Accounts, permissions, and persistence: non-root UID 0 users, empty `/etc/shadow` hashes, legacy password hash algorithms (DES/MD5/SHA-256, usernames only), core auth file permissions (`/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/gshadow`), missing sticky bit on `/tmp`, `/var/tmp`, and `/dev/shm`, `NOPASSWD: ALL`, `/etc/ld.so.preload`, SUID/SGID files in temp paths, SUID/SGID and Linux file capability (`getcap`) GTFOBins checks, custom systemd generators and user lingering, writable `/etc/update-motd.d` scripts, suspicious executable Python `.pth` files (`site-packages`/`dist-packages`/venvs, paths only), world-writable cron/crontab/unit files, cron remote script pipes and temp-dir execution (filenames only), web-root `.git` directories and SQL dumps (`*.sql`, `*.sql.gz`, `*.dump`), world-readable `.env`/`.env.*` files (excluding `.example`, `.sample`, `.template`), `chmod 777` paths in web/app roots, systemd `EnvironmentFile` permissions (secret-like key names only for `/etc/default/*` and `/etc/sysconfig/*`), `.ssh` directory, `authorized_keys`, SSH private key, and host key permissions, user cloud/DB/AI/CLI credential files (including `gh`, `gcloud`, `azure`, Vault, Hugging Face, Claude/Codex auth files), `lastlog`/`lastlog2` inactive admin checks, and world-readable TLS private keys.
- Applications and web roots: exposed `.svn`/`.hg` directories, `phpinfo.php` and config/env backups, private keys inside `/var/www`, SQLite databases in public docroots, WordPress `wp-config.php` permissions and `WP_DEBUG`, PHP web SAPI `php.ini` (`allow_url_include`, `display_errors`, `expose_php`), and debug/development mode flags in `.env` files (`APP_DEBUG`, `DEBUG`, `FLASK_DEBUG`, `NODE_ENV`, `APP_ENV`, `RAILS_ENV`, never echoing secret values).
- Kernel, MAC, and SSH: `sysctl` baseline (including `tcp_syncookies`, protected links/FIFOs/regular files, `unprivileged_bpf_disabled`, `randomize_va_space`, `accept_source_route`, `io_uring_disabled`, and cross-distro unprivileged user namespace knobs), pinned/loaded eBPF visibility (`/sys/fs/bpf`, `bpftool`), `/dev/shm` and separate `/tmp`/`/var/tmp` mount options, AppArmor/SELinux status, and context-aware OpenSSH (`sshd -t`, `sshd -T` including `PermitEmptyPasswords no`, `AuthorizedKeysCommand`, forced `command=` entries, PQ KEX via `ssh -Q kex`, `authorized_keys` strength including OpenSSH 10.6+ `mldsa44-ed25519`, public password-auth failures, quiet on Tailscale-only hosts).
- Network, firewalls, and proxies: `nftables`, `ufw`, `firewalld`, standalone `iptables`, conflicting active/enabled/installed firewall managers (including `iptables-legacy` alongside `nftables` and third-party managers like `shorewall`, `ferm`, `csf`, `firehol`, `arno-iptables-firewall`, `awall`), dual-stack IPv6 gaps (`ufw` `IPV6=no`, `nftables` missing `inet`/`ip6` input drop), `--prefer-firewall` guidance favoring `nftables`, CDN origin-bypass checks (populated sets, no open 80/443 rules, guarded real-IP headers), Tailscale (`1.106+` `hybrid-pq` ML-KEM-768 + X25519 check and `TS_SSH_DISABLE_FORWARDING=1`), WireGuard, `fail2ban`/`crowdsec`, wildcard listeners (`:2375`, `:2019`, `:5900`, `:10250`, `:23`, `:21`, `:69`, `:445`, `:2049`, `:873`, `:5601`, `:8086`, DB/broker ports, `:11434`, `:4000`, `:5678`, `:8265`, `:7860`, `:8888`, `:6333`, `:6334`, `:19530`, `:8188`, `:9090`, `:9093`, `:9100`, public `:22`), runtime AI/MCP checks (`OLLAMA_HOST` wildcard binds, unauthenticated non-loopback `vllm`, network-exposed MCP processes), insecure NFS `/etc/exports`, missing DNS nameservers in `/etc/resolv.conf`, HAProxy (including unauthenticated stats), Nginx (including off-by-slash `alias` traversal, `autoindex on`, unguarded `stub_status`, missing dotfile deny), Caddy, Traefik, Apache (including `Options Indexes`, unguarded `server-status`/`server-info`), and Vinyl Cache 9 / legacy Varnish.
- Databases (read-only, PQ TLS 1.3): PostgreSQL, MySQL/MariaDB, ClickHouse, Redis/Valkey, Dragonfly, MongoDB, Memcached, and Elasticsearch/OpenSearch, never echoing secrets.
- Containers and service inventory: Docker and root/rootless Podman (running and stopped, never reading `Config.Env`), runtime socket mounts, sensitive host RW bind mounts, raw/elevated host device mappings and GPU passthrough, dangerous `CapAdd`, `seccomp=unconfined`/`apparmor=unconfined`, missing `no-new-privileges`, host PID/IPC/network namespaces, unhealthy or restart-looping containers, missing restart policy on exposed containers, missing memory limits and unpinned `:latest` tags (info), Docker daemon `json-file` log rotation (`max-size`), `no-new-privileges`, and `userns-remap`, world-readable compose files with hardcoded secret-like keys (never echoing values), wildcard DB/AI/automation ports, root-run public AI/ML containers, `/var/run/docker.sock` permissions, non-root `docker` group members, systemd system/user units, AI/ML/MCP service classification, proxy route correlation, package ownership, custom binary SHA-256 hashes and Go build metadata, language lockfiles/SBOMs, and cron/timers.
- Logging and readiness: `auditd` rules, persistent `systemd-journald` storage, oversized non-journal log files (>= 500 MiB allocated) in `/var/log`, `logrotate` presence, active log shippers, FIM tools (`aide`, `wazuh-agent`, `tripwire`), NTP sync, backup timers and failed backup units, and Prometheus `node_exporter` / `prometheus-node-exporter` sandboxing.
- Opt-in network checks and reporting: OSV CVE scanning (`--check-cves` against `https://api.osv.dev` for host distro packages including Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux, and RHEL, and discovered lockfiles: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `go.mod`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `composer.lock`, `Gemfile.lock`), CISA KEV and FIRST EPSS enrichment (`--check-kev-epss`), upstream checks (`--check-upstream`), direct-origin probes (`--probe-origin`), JSON/Markdown output, state diffs, exceptions, and recursive secret redaction.

</details>

## Tested distributions

Read-only default mode has been exercised on the following distributions. Root runs provide full coverage; non-root runs intentionally report `partial_coverage` (exit code `4` when there are no FAIL findings) because `/etc/shadow`, `sshd -T`, sudoers, `authorized_keys`, and listener ownership require root.

| Distribution | Version | Coverage tested |
| :--- | :--- | :--- |
| Debian | 12 (`bookworm`) | root and non-root (live host + populated Podman container) |
| Debian | 13 (`trixie`) | root, full coverage (live host + populated Podman container) |
| Ubuntu | 22.04.5 LTS (`jammy`) | root, populated Podman container (multi-file + bundle) |
| Ubuntu | 24.04.5 LTS (`noble`) | root and non-root (live host + populated Podman container) |
| Ubuntu | 26.04.1 LTS (`resolute`) | root, populated Podman container (multi-file + bundle) |
| Rocky Linux | 9.9, 10.3 | root, populated Podman container (multi-file + bundle; 9 also live host) |
| AlmaLinux | 9.9, 10.3 | root, populated Podman container (multi-file + bundle) |
| Amazon Linux | 2023 | root, populated Podman container (multi-file + bundle) |
| Alpine Linux | 3.20 / 3.25 | root, populated Podman container (multi-file + bundle; 3.20 also live host) |

The CI server matrix runs both bare minimal containers and populated server containers (with `python3`, `openssl`, `openssh-server`, `iproute2`/`iproute`, `nftables`, `procps`/`procps-ng`, `logrotate`, and `ca-certificates`) for Debian 12, Debian 13, Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Rocky Linux 9, Rocky Linux 10, AlmaLinux 9, AlmaLinux 10, Amazon Linux 2023, and Alpine latest. Other Linux server distributions are supported by design through distro-aware checks, but are not listed as verified until exercised.

## Usage

```bash
chmod +x audit.sh
./audit.sh                                  # offline, read-only, zero writes
./audit.sh --format json                    # structured JSON output to stdout
./audit.sh --check-cves --check-kev-epss    # OSV CVEs + CISA KEV/EPSS enrichment
sudo ./audit.sh --fix                       # apply safe, idempotent fixes only (needs root)
```

Run remotely over SSH (streams the multi-file scripts and removes the temp directory on exit):

```bash
tar cz -C skills/server-audit/scripts . | ssh root@<host> 'd=$(mktemp -d); trap "rm -rf \"$d\"" EXIT; tar xz -C "$d" && bash "$d/audit.sh"'
```

Or download the standalone single-file `audit.sh` bundle from GitHub Releases (with `SHA256SUMS`) and pipe it over SSH:

```bash
ssh root@<host> 'tr -d "\r" | bash -s' < audit.sh
```

<details>
<summary>More options (reports, state tracking, DB-only, origin probe)</summary>

```bash
./audit.sh --format markdown                                      # Markdown report to stdout
./audit.sh --json-out audit.json --markdown-out audit.md          # save reports (mode 0600)
./audit.sh --cbom-out cbom.json                                   # export CycloneDX 1.6 CBOM (mode 0600)
./audit.sh --state-file state.json --changes-only                 # track state (mode 0600), alert on changes
./audit.sh --compare-state state.json --format json               # read-only diff against saved state
./audit.sh --exceptions exceptions.json --state-file state.json   # apply approved exceptions with expiry
./audit.sh --only-db                                              # audit only database sockets and data stores
./audit.sh --skip-db                                              # skip database and data-store audits
./audit.sh --prefer-firewall <nftables|iptables|ufw|firewalld>    # set preferred host firewall manager
./audit.sh --check-upstream                                       # compare installed versions against official upstream sites
./audit.sh --check-cves                                           # query OSV for unpatched distro and lockfile CVEs
./audit.sh --check-cves --check-kev-epss --cve-max-packages 0     # add CISA KEV/EPSS, scan all packages
./audit.sh --probe-origin <origin-ip>                             # run from outside the CDN to test direct 80/443 bypass
./audit.sh --probe-http https://example.invalid                   # opt-in scoped HTTP/TLS/PQ/header/cookie check
./audit.sh --probe-dns example.invalid                            # opt-in scoped DNS CAA/DNSSEC/CNAME/mail check
./audit.sh --probe-tls-local                                      # opt-in live s_client PQ check on local TLS listeners
./audit.sh --probe-metadata                                       # opt-in link-local cloud metadata reachability check
./audit.sh --backup-evidence backup-evidence.json                 # attest remote backup age, restore test, and ops metadata
./audit.sh --verify-backup-archive /path/to/backup.tar.gz         # opt-in isolated restore test in a temporary 0700 dir
```

</details>

## Safe fixes (`--fix`)

- Applies: `/etc/sysctl.d/99-hardening.conf` (security-only baseline; skips disabling `ip_forward`/IPv6 forwarding on Docker/Podman/WireGuard/Tailscale/bridge forwarding hosts and omits `vm.swappiness`/`vm.vfs_cache_pressure`) plus `sysctl --system`, `/etc/ssh/sshd_config.d/99-hardening.conf` (includes supported ML-DSA algorithms in `PubkeyAcceptedAlgorithms` and `HostKeyAlgorithms`, keeps `rsa-sha2-512/256`, ECDSA, or ML-DSA keys active in `authorized_keys`, rolls back on `sshd -t` failure), `TS_SSH_DISABLE_FORWARDING=1` in `/etc/default/tailscaled`, HAProxy systemd sandboxing drop-in without restarting HAProxy, `chmod o-rwx` on world-readable `.env`/`.env.*` files, `chmod 0700` on loose `.ssh` directories, `chmod go-w` on writable `authorized_keys`, and `chmod 0600` on loose SSH private keys and user cloud/DB/CLI credential files.
- Never modifies: firewall rules, reverse proxy configs, database configs, PHP/app configs, TLS private key permissions, or major/minor HAProxy branch upgrades.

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

## Agent skill

Ships `skills/server-audit/SKILL.md` (`/server-audit`) with a bundled copy of `audit.sh` at `skills/server-audit/scripts/audit.sh`, compatible with Antigravity, Claude Code, Codex, Cursor, and Gemini CLI.

Install with `skills` (works offline immediately after install):

```bash
npx skills add ametysti/server-audit
```

Or copy `skills/server-audit/` into `.agents/skills/` (workspace), `~/.gemini/config/skills/` (Antigravity), or `~/.claude/skills/` (Claude Code).

```text
/server-audit                        # read-only local audit (asks for host on non-Linux)
/server-audit root@<host>            # remote read-only audit over SSH (leaves no files)
/server-audit root@<host> --full     # + --check-cves --check-kev-epss --check-upstream
/server-audit --db                   # databases and data stores only
/server-audit --diff state.json      # compare against a saved state file
/server-audit --fix                  # read-only first, waits for approval before --fix
```

## Development and tests

Editable source lives directly in `skills/server-audit/scripts/` (`audit.sh`, `core.sh`, `helpers_py.sh`, `checks/*.sh`, `report.sh`, and `py/*.py`). Root `audit.sh` is a 4-line launcher. Optional scheduling templates and synthetic samples live under `examples/` (never installed automatically). See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md). Standalone single-file bundles are built for GitHub Releases with `scripts/build.sh` (into gitignored `dist/`):

```bash
bash tests/test_audit.sh --smoke              # syntax, hygiene, unit tests, release bundle + smoke tests
bash scripts/build.sh --out dist/audit.sh     # build standalone single-file release bundle
```

## License

MIT License. See [LICENSE](LICENSE).
