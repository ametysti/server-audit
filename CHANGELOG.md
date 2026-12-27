# Changelog

All notable changes to `server-audit` are documented in this file.

## Unreleased - 2026-12-28

### Added

- SSH hardening depth: `LoginGraceTime`, `MaxStartups`, `ClientAliveInterval`, `StrictModes`, `GatewayPorts`, `X11UseLocalhost`, `UseDNS`, `GSSAPIAuthentication`, weak ciphers/MACs/KEX checks, host key file strength, `.rhosts`/`hosts.equiv` wildcard trust, `TrustedUserCAKeys` and `AuthorizedKeysCommand` writability, and OpenSSH version-range advisories (regreSSHion, CVE-2025-26465/26466, Terrapin; distro backport verification required).
- Account and privilege-escalation depth: PAM `nullok`, group/world-writable critical configs (`sudoers`, `sshd`, PAM, loader, DNS, package-manager, sysctl), expanded world-writable system paths, SUID/SGID GTFOBins and custom-path binaries, and local privesc version advisories for pkexec, sudo, and glibc.
- Service exposure depth: Vault, Nomad, Kubernetes API/kubelet, etcd peer, Portainer/Supervisor/MinIO, Grafana, CouchDB, Webmin, Proxmox, and Docker registry ports; anonymous FTP, default SNMP communities, unauthenticated rsync, remote RabbitMQ guest, disabled Consul ACLs, Vault TLS disabled, and etcd client-cert-auth checks.
- AI, MCP, and automation server checks: exposed LiteLLM (`:4000`), n8n (`:5678`), Ray dashboard (`:8265`), and Gradio/Langflow (`:7860`) listeners; wildcard `OLLAMA_HOST` systemd detection, unauthenticated non-loopback `vllm`, network-exposed MCP server processes, and public root-run AI/ML containers.
- Modern Linux persistence, kernel, and supply-chain checks: suspicious executable Python `.pth` files in `site-packages`/`dist-packages`/venvs (paths only), high-risk Linux file capabilities (`getcap`), custom/writable systemd generators, systemd user lingering, writable `/etc/update-motd.d` scripts, `kernel.io_uring_disabled`, cross-distro unprivileged user namespace checks (`unprivileged_userns_clone`, Ubuntu `apparmor_restrict_unprivileged_userns`, RHEL `user.max_user_namespaces`), eBPF pinned/loaded program visibility, and expanded AI/cloud CLI credential paths (`gh`, `gcloud`, `azure`, Vault, Hugging Face, Claude, Codex) plus `lastlog2` support for EL 10.
- Container hardening depth: raw/elevated host device mappings, GPU passthrough visibility, missing `no-new-privileges:true` summary, and Docker daemon `no-new-privileges`/`userns-remap` checks.
- OSV CVE expansion: RHEL (`Red Hat`) host/container ecosystem mapping and pure-Python `pnpm-lock.yaml` (v6/v9) and `yarn.lock` (v1/Berry) lockfile parsers.
- Live sysctl checks and `--fix` baseline entries for `kernel.perf_event_paranoid`, `vm.mmap_min_addr`, `send_redirects`, `log_martians`, `tcp_rfc1337`, and `icmp_echo_ignore_broadcasts`, plus generalized `node_exporter` / `prometheus-node-exporter` and EL 10 `dnf needs-restarting` detection.
- Server-focused CI matrix testing both bare minimal and populated server containers across 11 Linux server distributions (Debian 12/13, Ubuntu 22.04/24.04/26.04, Rocky Linux 9/10, AlmaLinux 9/10, Amazon Linux 2023, Alpine latest).
- Agent guidance in `SKILL.md` for triage workflow, role-based playbooks, AI-assisted attack paths, and interpretation of the new findings.

### Removed

- Desktop and personal-host checks removed for server focus: Fedora and Arch (`pacman`) support, `x11vnc`, RDP (`:3389`), swap hibernation (`resume=`), and personal hardcoded timers/scripts (`cdn-whitelist.timer`, `cdn-whitelist.sh`, `unattended-reboot.timer`, `bark-monitor.timer`).

## 0.2.0 - 2026-12-26

### Added

- Container image CVE scanning in `cve.py` (local `trivy`/`grype`/`syft` plus built-in read-only `/proc/<pid>/root` dpkg/apk extraction against `https://api.osv.dev`), per-image digest/scan metadata, separate `cve.container.*` findings, and explicit partial coverage when images cannot be scanned.
- Backup and restore evidence checker (`backup_rollback_check.py`) with `--backup-evidence` metadata attestation, remote vs local staging freshness distinction, and opt-in isolated `--verify-backup-archive` testing (0700 temp dir, traversal protection, no content printing, guaranteed cleanup).
- Generic rollback readiness checks across discovered stateful services (tag/digest pinning, retained previous image, healthchecks, pre-update snapshots, auto-update risk, VCS tracking and tracked-secret detection, and alert handlers).
- Metadata-only credential and password-policy depth (`credentials_check.py`): PAM password quality and lockout policy, `/etc/shadow` expiry metadata (usernames only, never hashes), dangerous non-`ALL` sudo rules and `env_keep`/`SETENV`, stale/unexpected admin group members, and placeholder/reused/stale credential metadata (never printing values).
- `auditd`, FIM, and journald/alert integrity checks (`audit_fim_log_check.py`): lost/backlog events, 12-area rule coverage matrix, privileged `auid` exec tracking, `auditd.conf` disk-full/silent-loss actions, immutable mode status, FIM watched-path coverage, baseline age/permissions, mismatch summary parsing, journald size/retention limits, and alert-path verification.
- File capabilities (`getcap`), sensitive POSIX ACLs (`getfacl`), SUID/SGID files, and sensitive directory permission inventory in `discovery.py` with state-diff drift alerting in `report.py`.
- Provider boundary manual checklist and `unverified` coverage reporting plus firewall egress policy check (`vpn_firewall.sh`).
- Offline Nginx HSTS/CSP/admin-metrics route checks (`nginx_check.py`), local Let's Encrypt SAN/domain check (`network_proxy.sh`), and opt-in scoped `--probe-http` / `--probe-dns` probes (`net_probes.py`, stripping cookie values).
- Generic inventory-driven upstream/security-update checker (`upstream_check.py`) using only approved official endpoints and local package-manager security metadata.
- Explicit `coverage` status map (`verified` | `partial` | `unverified`) across JSON, Markdown, and text outputs.
- Open-source governance and examples: `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `examples/scheduled-audit/`, `examples/exceptions.example.json`, `examples/backup-evidence.example.json`, `examples/sample-report.json`, and `examples/sample-report.md`.
- Synthetic fixture suites under `tests/fixtures/` and expanded redaction, parser, state-diff, and zero-write default-mode tests.

### Changed

- Pinned GitHub Actions in `.github/workflows/ci.yml` and `.github/workflows/release.yml` by commit SHA and added release build provenance attestation.
- Expanded recursive redaction in `report.py` for `Set-Cookie`, `aws_secret_access_key`, and `aws_session_token`.
- Updated Podman check in `containers_logging.sh` to report missing `log_size_max`.

## 0.1.0 - Initial Release

- Initial Linux security and post-quantum audit script, modular architecture (`skills/server-audit/scripts/`), standalone bundle builder (`scripts/build.sh`), agent skill (`skills/server-audit/SKILL.md`), CI matrix, and release workflow.
