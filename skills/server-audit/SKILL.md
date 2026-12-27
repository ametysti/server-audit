---
name: server-audit
description: Read-only Linux security, database, and post-quantum audit using audit.sh (Debian, Ubuntu, RHEL/Rocky/Alma, Fedora, Alpine, Arch). Checks SSH, TLS proxies, databases (PostgreSQL, MySQL/MariaDB, ClickHouse, Redis/Valkey, Dragonfly, MongoDB, Memcached, Elasticsearch/OpenSearch), firewalls, containers, and upstream versions.
---

# Server audit

## Rules
1. Run `audit.sh` read-only first (offline by default).
2. Prioritize post-quantum (PQ) cryptography and automated/AI-speed intrusion vectors: exposed DB/admin/AI/vector/legacy-plaintext ports, insecure NFS exports, container escapes (runtime socket mounts, sensitive host RW mounts, dangerous capabilities, host PID/IPC/network namespaces), unhealthy/restart-looping services, `.git`/`.svn`/`.hg`/`.env`/DB-dump/`phpinfo.php`/backup/private-key web-root leaks, `.env` debug/dev flags, WordPress/PHP web SAPI mistakes, Nginx `alias` traversal/`autoindex`/`stub_status`/dotfiles, Apache `Indexes`/status, HAProxy unauthenticated stats, dual-stack IPv6 firewall gaps, loose `.ssh`/`authorized_keys`/SSH/credential/TLS key perms, missing temp sticky bit, legacy shadow hash algorithms, `chmod 777` web/app roots, cron remote pipes and `/tmp` scripts, `/etc/ld.so.preload`, `NOPASSWD: ALL`, unpatched OS and lockfile packages, disk/inode exhaustion, missing swap/OOM kills, oversized logs/missing logrotate, disabled MAC, TLS cert expiry, logging/auditd/FIM/time/backup gaps, and missing PQ on capable OpenSSL/OpenSSH/Go stacks.
3. Trust live probes (`ssh -Q kex`, `openssl list -kem-algorithms`, `caddy build-info`, `traefik version`) over OS tables. Never suggest `X25519MLKEM768` on OpenSSL < 3.5.
4. Report `[FAIL]`, then `[WARN]`, then passed checks. Separate `--fix` items from manual changes.
5. Wait for user approval before changing a live server. For manual edits, show diff, validation command, and rollback first.
6. `--check-upstream` only hits `haproxy.org`, `vinyl-cache.org`, and the GitHub Releases API for `prometheus/node_exporter` and `dani-garcia/vaultwarden` (falling back to their official `releases.atom` XML feeds on HTTP 403/429 rate limits). `--check-cves` only hits `https://api.osv.dev` (IPv6-native, understands distro backports). `--check-kev-epss` only hits `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` and `https://api.first.org/data/v1/epss`. No unofficial mirrors or third-party scripts.
7. Keep hostnames, private domains, Tailscale IDs/IPs, and real keys out of public repos.

## Slash command usage
`/server-audit` accepts optional arguments:
- `/server-audit` -> run `./audit.sh` read-only locally (or ask for `<user@host>` on a non-Linux workstation).
- `/server-audit <user@host>` -> run remotely over SSH without leaving files.
- `/server-audit --full` -> add `--check-cves --check-kev-epss --check-upstream`.
- `/server-audit --db` -> run `--only-db`.
- `/server-audit --diff <state.json>` -> run `--compare-state <state.json> --format json`.
- `/server-audit --fix` -> run read-only first, present exact `--fix` scope, and wait for approval before running `sudo ./audit.sh --fix`.

## Run
```bash
./audit.sh                                                       # offline, read-only (zero writes, zero network)
./audit.sh --format json                                         # structured JSON inventory + findings to stdout
./audit.sh --format markdown                                     # Markdown report generated from structured data
./audit.sh --json-out audit.json --markdown-out audit.md         # write reports with mode 0600
./audit.sh --state-file state.json --changes-only                # persist state (0600) and alert only on changes
./audit.sh --compare-state state.json --format json              # read-only diff against previous state
./audit.sh --exceptions exceptions.json --state-file state.json  # apply approved exceptions with expiry checks
./audit.sh --only-db                                             # DB sockets + data stores only
./audit.sh --skip-db                                             # skip DB audits
./audit.sh --prefer-firewall <nftables|iptables|ufw|firewalld>   # preferred host firewall manager
./audit.sh --check-upstream                                      # + official version check
./audit.sh --check-cves                                          # + OSV CVE scan with service context
./audit.sh --check-cves --check-kev-epss --cve-max-packages 0    # + KEV/EPSS enrichment, no package cap
./audit.sh --probe-origin <origin-ip>                            # test direct HTTP/HTTPS bypass (from outside CDN)
./audit.sh --probe-http https://example.invalid                  # opt-in scoped HTTP/TLS/header/cookie check
./audit.sh --probe-dns example.invalid                           # opt-in scoped DNS CAA/DNSSEC/CNAME check
./audit.sh --backup-evidence backup-evidence.json                # attest remote backup age, restore test, ops metadata
./audit.sh --verify-backup-archive /path/to/backup.tar.gz        # isolated restore test (0700 temp dir, no content dump)
sudo ./audit.sh --fix                                            # safe fixes only (needs approval)
tar cz -C skills/server-audit/scripts . | ssh root@<host> 'd=$(mktemp -d); trap "rm -rf \"$d\"" EXIT; tar xz -C "$d" && bash "$d/audit.sh"'                # remote multi-file, cleans up on exit
tar cz -C skills/server-audit/scripts . | ssh root@<host> 'd=$(mktemp -d); trap "rm -rf \"$d\"" EXIT; tar xz -C "$d" && bash "$d/audit.sh" --format json'
```
Exit codes: `0` clean, `1` FAIL findings, `2` usage/runtime error, `3` warnings only, `4` partial audit (no FAIL, incomplete coverage).
Prefer the bundled `scripts/audit.sh` inside the installed skill directory (or `./audit.sh` in a repo checkout). Only if neither local copy exists, download and verify the standalone `audit.sh` and `SHA256SUMS` from GitHub Releases before running.

## Service discovery follow-up
Use `inventory.services` (and the text/Markdown inventory summary) for every discovered service, including unfamiliar and `unknown` ones. Never treat a port number, container name, or image name alone as proof of identity; always verify against the recorded `identity_evidence` (digest, OCI labels, unit file, package ownership, executable path, hash, listeners, proxy routes). Never silently ignore `unknown` services.

For each discovered service:
1. Confirm identity and running version from the recorded evidence (mark undetermined fields as `unknown` rather than guessing).
2. Determine installation source (`container`, `distribution_package`, `custom_build`, `language_package`, `release_archive`, or `unknown`) and update mechanism (automatic vs manual).
3. Select upstream release and security-advisory sources appropriate to that artifact.
4. Check whether advisories affect the running version and enabled features.
5. Review configuration risk from discovered config and deployment paths without printing secret values.
6. Assess exposure (`public`, `vpn_private_overlay_only`, `container_network_only`, `localhost_only`, `local_only`), privilege, authentication, admin-interface reachability, rate limiting, trusted-proxy handling, data/config permissions, logging, and backup/restore evidence.
7. Recommend fixes with verification and rollback steps, but apply nothing without operator approval.

## Structured output, state, exceptions, and partial coverage
- Consume `--format json` (`schema_version`, `result`, `exit_code`, `summary`, `coverage`, `inventory`, `findings`, `exceptions`, `changes`, `cve_summary`, `backup_evidence`, `rollback_readiness`, `audit_fim`, `upstream_summary`, `http_tls_dns`, `provider_boundary_checklist`, `skipped_checks`, `partial_coverage`) for triage and automation.
- Report `partial_coverage` and `skipped_checks` explicitly: distinguish what was checked, skipped (for example non-root permissions), unsupported (for example unmapped OS ecosystem), timed out, capped (packages omitted by `--cve-max-packages`), or unverified (such as cloud/provider security groups or external check paths when not probed).
- In `--changes-only` mode with `--state-file`, unchanged findings stay suppressed until a material change occurs (new finding, severity increase, newly available fix, KEV confirmation, exposure change, exception expiry/invalidation, or `--reminder-days` elapsing).
- Review `exceptions.accepted` (must remain visible in reports), `exceptions.expired`, and `exceptions.invalidated`. Expired or invalidated exceptions alert again and require re-approval or remediation.
- State and report files contain sensitive host inventory metadata and are written with `0600` permissions (`0700` for newly created parent directories).

## Credential auditing safety limits
- Never print, log, store, or transmit secret values, API tokens, private keys, connection strings, or full password hashes.
- Never brute-force, credential-stuff, or test default/guessed passwords against live logins during audits.
- Never send passwords, hashes, tokens, or private keys to external password-strength or breach-check services.
- Do not infer password strength from modern salted hashes alone (including database SCRAM hashes); report strength as `unknown` unless plaintext policy evidence or an explicitly authorized controlled test exists.
- Do not inspect end-to-end-encrypted user data or master passwords.
- Password resets, token rotation, revocation, and account locking require explicit operator approval and a rollback plan.

## When fixing ("fix this")
Never guess directives, defaults, or side effects.
1. **Verify version and schema:** inspect exact installed versions (`-v`/`-V`, `openssl version`, `ssh -Q kex`, `caddy build-info`) and confirm syntax against official docs for that version before editing.
2. **Map full active config:** read main files, `conf.d`/`*.d` drop-ins, systemd overrides, `ss -tulpn`, and dependent services so no include overrides your edit or leaves a loophole.
3. **Apply atomically with zero downtime:**
   - Back up with `cp -a <file> <file>.bak` (keep secret perms; never place backups in web roots).
   - Validate before reload: `sshd -t`, `haproxy -c -f`, `nginx -t`, `caddy validate`, `apache2ctl -t`/`httpd -t`, `nft -c -f`, `systemd-analyze verify`.
   - Prefer graceful/atomic reload (`systemctl reload`, `nginx -s reload`, `caddy reload`, `nft -f`) over restart. Roll back immediately on any validation or reload error.
   - For SSH or firewall edits, keep the current session open and confirm a new connection works before closing.
4. **Verify no open ends:**
   - Re-run `./audit.sh` read-only; confirm the target cleared with no new `[FAIL]`/`[WARN]`.
   - Check `systemctl is-active`, `ss -tulpn`, and `journalctl -u <svc> --since "2 min ago"`.
   - Check effective config (`sshd -T`, `nginx -T`, `nft list ruleset`) and live PQ handshake (`openssl s_client`, `ssh -vv`) to confirm no override, wildcard bind, or loose permission remains.

## `--fix` scope
**Applies (when missing or overly permissive):** `/etc/sysctl.d/99-hardening.conf` (matches full live sysctl baseline including `tcp_syncookies`, protected links/FIFOs/regular, `unprivileged_bpf_disabled`, `randomize_va_space`, `accept_source_route`) + `sysctl --system`; `/etc/ssh/sshd_config.d/99-hardening.conf` (detected PQ KEX, preserves `rsa-sha2-512/256` or ECDSA in `PubkeyAcceptedAlgorithms` when existing `authorized_keys` contain them to avoid lockout, rolls back on `sshd -t` failure, reloads SSH); `TS_SSH_DISABLE_FORWARDING=1` in `/etc/default/tailscaled` + restart; `/etc/systemd/system/haproxy.service.d/hardening.conf` + `daemon-reload` (no HAProxy restart); `chmod o-rwx` on world-readable `.env`/`.env.*` files; `chmod 0700` on loose `.ssh` directories; `chmod go-w` on writable `authorized_keys`; `chmod 0600` on overly permissive SSH private keys and user cloud/DB/CLI credential files.

**Refuses (manual only):** firewalls (`nftables`/`ufw`/`firewalld`), proxy configs (`haproxy.cfg`, Nginx, Caddy, Traefik, Apache), database configs, PHP/app configs, TLS private key permissions, HAProxy branch upgrades, Varnish to Vinyl Cache 9 migration.

## Database checks (read-only, PQ-aware, never echo secrets)
On OpenSSL 3.5+ hosts, data stores using TLS 1.3 inherit `X25519MLKEM768` unless overridden or capped at TLS 1.2.
- **PostgreSQL:** `listen_addresses`, `ssl = on`, `scram-sha-256`, no TCP `trust` or non-TLS `0.0.0.0/0`; PG 18+ `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` (avoid capping `ssl_max_protocol_version` at `TLSv1.2`).
- **MySQL/MariaDB:** no `skip-grant-tables`, loopback `bind-address`, `local_infile` off, `tls_version` includes `TLSv1.3` (no TLS 1.0/1.1).
- **ClickHouse:** `config.d`/`users.d`, `listen_host` + TLS ports, remove or hash `default` user, keep `tlsv1_3` enabled and avoid classical-only `<ecdhCurve>`.
- **Redis / Valkey / Dragonfly:** loopback `--bind`, `--requirepass`/ACL (no `--admin_nopass`), `protected-mode`, TLS 1.3 on non-loopback, config perms not world-readable.
- **MongoDB:** loopback `bindIp`, `authorization: enabled`, TLS on non-loopback without `TLS1_3` in `disabledProtocols`.
- **Memcached:** `-l 127.0.0.1` and `-U 0` (UDP disabled).
- **Elasticsearch / OpenSearch:** built-in security enabled, restrict `network.host`, keep `TLSv1.3` in `supported_protocols`.

## Distro PQ matrix
| OS | OpenSSL | OpenSSH | PQ status |
| :--- | :--- | :--- | :--- |
| Debian 12 (`bookworm`) | 3.0 | 9.2 (`sntrup761`) | SSH interim; TLS PQ needs Go 1.24+ proxy or CDN |
| Debian 13 (`trixie`) / 14 | 3.5+ | 10.x (`mlkem768`) | Native ML-KEM hybrid for SSH and TLS |
| Ubuntu 22.04 / 24.04 LTS | 3.0 | 8.9 / 9.6 (`sntrup761` on 9.0+) | TLS PQ needs Go 1.24+ proxy or CDN |
| Ubuntu 26.04 LTS | 3.5 | 10.x (`mlkem768`) | Native ML-KEM hybrid for SSH and TLS |
| RHEL/Rocky/Alma 9.6+ | 3.0+ | 8.7+ | `update-crypto-policies --set DEFAULT:PQ` |
| RHEL/Rocky/Alma 10.1+, Fedora | 3.5+ | 9.9+ | PQ in `DEFAULT` (`update-crypto-policies --show`) |
| Alpine | rolling | rolling | Check live probes |

## Proxy PQ rules and traps
- **HAProxy** (OpenSSL 3.5+ via `haproxy -vv`): `ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384`, `ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets`. Test: `haproxy -c -f /etc/haproxy/haproxy.cfg`.
- **Nginx** (OpenSSL 3.5+ via `nginx -V`): leave `ssl_ecdh_curve` unset (`auto`) or put `X25519MLKEM768` first (`ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;`). Trap: classical-only list disables PQ; `X25519MLKEM768` on OpenSSL < 3.5 fails startup. Test: `nginx -t`.
- **Caddy** (Go 1.24+ via `caddy build-info`): `X25519MLKEM768` default. Trap: custom `curves` without `x25519mlkem768` disables PQ. Test: `caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile`.
- **Traefik** (Go 1.24+ via `traefik version`): `X25519MLKEM768` default. Trap: custom `curvePreferences` replaces defaults. Keep `api.insecure` false.
- **Apache** (OpenSSL 3.5+): `SSLProtocol -all +TLSv1.2 +TLSv1.3` and `SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:prime256v1:secp384r1`. Trap: legacy `Curves` overrides OpenSSL 3.5 defaults. Test: `apache2ctl -t` / `httpd -t`.

## Verify negotiated PQ
```bash
openssl s_client -connect <host>:443 -servername <host> -tls1_3 -groups X25519MLKEM768 </dev/null
openssl s_client -connect <host>:5432 -starttls postgres -tls1_3 -groups X25519MLKEM768 </dev/null
ssh -vv -o BatchMode=yes root@<host> true 2>&1 | grep "kex: algorithm:"
```

## Triage context
- **CDN-fronted HTTP origin:** Cloudflare/Bunny terminate public PQ TLS; port 80 behind a strict CDN allowlist is intentional. Verify no open 80/443 rule or unguarded `set_real_ip_from`/forwarded-header config allows direct-to-origin bypass, and run `--probe-origin <origin-ip>` from an external non-CDN host to confirm ports 80/443 reject direct traffic.
- **SSH keys and password auth:** On public `sshd`, password auth and weak keys (DSA, RSA < 2048) are `[FAIL]`; migrate to `ssh-keygen -t mldsa44-ed25519` on OpenSSH 10.6+ (when `ssh -Q key` lists `mldsa`) or `sk-ssh-ed25519@openssh.com`/`ssh-ed25519` on OpenSSH 10.0-10.5. Tailscale-only hosts report `[INFO]` instead of false alarms.
- **CVE triage (`--check-cves`, `--check-kev-epss`):** Scores come from CVSS v3 vectors in OSV, joined against discovered host services for exposure context. Do not elevate raw CVE counts or `not yet assigned` distribution records without checking exposure, fixability, known exploitation (KEV/EPSS), or configuration relevance. A CVE with a distro fix (`[FAIL]` for HIGH/CRITICAL or public KEV, `[WARN]` for MEDIUM or non-public KEV) means upgrade packages now. A CVE with no distro fix yet is `[WARN]` only when CRITICAL (9.0+) or in KEV on an exposed/internal service; verify whether the affected code path is reachable before treating it as urgent. Records marked `unimportant`, `end-of-life`, or `ignored` are counted separately. Under `--check-cves`, OSV also scans discovered application lockfiles (`package-lock.json`, `requirements.txt`, `go.mod`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `composer.lock`, `Gemfile.lock`), emitting `cve.lockfile.fixable.*` and `cve.lockfile.unfixed.*` findings. Container image OS packages and custom binaries still require separate scanning.
- **Custom paths and containers:** `audit.sh` builds a structured inventory from systemd system/user units, Docker plus root/rootless Podman containers (running and stopped, never reading `Config.Env`), deployment definitions, TCP/UDP listeners, reverse-proxy routes, package ownership, custom binary hashes, lockfiles/SBOMs, and cron/timers.
- **Backup, log, FIM, and incident readiness interpretation:** When recovery evidence (backup snapshot age, restore-test result, audit logs, file-integrity baselines, or incident runbooks) is not discovered or not verified, treat it as explicitly `unknown` rather than healthy.
- **SSH exposure:** Never block port 22 without working VPN (Tailscale/WireGuard) or console access. Public SSH should use key-only auth + `fail2ban`/`crowdsec`.
- **Tailscale post-quantum (`1.106+`):** Native X25519 + ML-KEM-768 hybrid handshake (`hybrid-pq` / `wg-v1-ts-pqh-v1`) is automatic when both peers run 1.106+ and falls back to classical WireGuard for older peers. Verify with `tailscale status --verbose` (never log peer names or tailnet IPs).
- **Firewall conflicts & preference:** Never run multiple firewall managers (`nftables`, `ufw`, `firewalld`, `iptables-persistent`/`netfilter-persistent`, `shorewall`, `ferm`, `csf`, `firehol`, `arno-iptables-firewall`, `awall`) or mix `iptables-legacy` rules with `nftables`. Native `nftables` is preferred over `iptables`/`ufw`/`firewalld`; override guidance with `--prefer-firewall`.
- **Docker + `ufw`:** Published container ports bypass `ufw` by default; bind to `127.0.0.1` or filter in `DOCKER-USER`.
- **Caching proxies (Vinyl Cache 9):** Skip in front of dynamic auth/password apps (no benefit, adds attack surface).
- **IPv6-only hosts:** `--check-upstream` timeout on IPv4-only endpoints is `[WARN]`, not a host issue.
