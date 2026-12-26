# Security Policy

## Reporting a vulnerability

Please do not open a public GitHub issue for security vulnerabilities, secret-redaction bypasses, or unsafe `--fix` behaviors.

Report privately via GitHub Security Advisories on this repository (Security tab -> Report a vulnerability). Include:

- Affected version or commit SHA.
- Reproduction steps using **synthetic** inputs only (never real hostnames, domains, keys, logs, or credentials).
- Expected vs actual behavior and impact.

## Supported versions

Security fixes are applied to the latest `main` branch and the most recent tagged release.

## Design and safety guarantees

- Default execution makes zero outbound network calls and zero filesystem writes.
- `--fix` is strictly opt-in, requires root, rolls back `sshd` changes if `sshd -t` fails, and never edits firewalls, reverse proxies, or database configs.
- Secret values, API tokens, private keys, connection strings, `Config.Env` values, and full password hashes are never intentionally printed, logged, stored, or transmitted; recursive redaction runs before rendering text, JSON, Markdown, or state output.
- State and report outputs (`--state-file`, `--json-out`, `--markdown-out`) are written atomically with `0600` permissions (`0700` for newly created parent directories).
- Optional network probes (`--probe-origin`, `--probe-http`, `--probe-dns`), OSV/KEV/EPSS lookups (`--check-cves`, `--check-kev-epss`), and upstream checks (`--check-upstream`) are opt-in and bounded by explicit timeouts.

## Out of scope

- Findings from intentionally running `--fix` without operator review.
- Third-party vulnerabilities in locally installed optional scanners (`trivy`, `grype`, `syft`).
