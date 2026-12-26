# Server Audit Report (Synthetic Example)

- Schema version: `1.0`
- Finished at: `2026-06-01T03:00:04Z`
- Result: **partial** (exit code `4`)
- OS: `Debian GNU/Linux 13 (synthetic)` | kernel: `6.12.0-synthetic` | arch: `x86_64`

## Summary

| Metric | Value |
| :--- | ---: |
| Passed | 12 |
| Warnings (unaccepted) | 0 (0) |
| Failed (unaccepted) | 0 (0) |
| Info | 4 |
| Services discovered (unknown) | 1 (0) |
| Partial coverage items | 1 |

## Coverage Status

| Area | Status |
| :--- | :--- |
| `acls` | `verified` |
| `auditd` | `verified` |
| `backups` | `verified` |
| `capabilities` | `verified` |
| `container_cves` | `partial` |
| `fim` | `verified` |
| `http_tls_dns` | `unverified` |
| `provider_boundary` | `unverified` |
| `rollback` | `verified` |
| `upstream` | `unverified` |

## Partial Coverage and Skipped Checks

- Partial (`container_cve` / `no_scanner_available`): Container image `ghcr.io/example/api:1.2.3` not scanned (synthetic sample)
