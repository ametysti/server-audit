# Changelog

All notable changes to `server-audit` are documented in this file.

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
