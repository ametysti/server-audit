#!/bin/bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BUILD_SH="$REPO_ROOT/scripts/build.sh"
AUDIT_SH="$REPO_ROOT/audit.sh"
SKILL_DIR="$REPO_ROOT/skills/server-audit/scripts"
SKILL_AUDIT_SH="$SKILL_DIR/audit.sh"

DO_SMOKE="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --smoke) DO_SMOKE="true" ;;
        -h|--help)
            cat <<'EOF'
Usage: bash tests/test_audit.sh [--smoke]

Options:
  --smoke  Also run read-only '--format json' smoke tests against both
           multi-file ./audit.sh and a temporary standalone release bundle.
EOF
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to run tests/test_audit.sh" >&2
    exit 2
fi

fail_test() {
    echo "[FAIL] $1" >&2
    exit 1
}

pass_test() {
    echo "[OK] $1"
}

tmp_bundle="$(mktemp)"
smoke_dir=""
cleanup() {
    rm -f "$tmp_bundle"
    [[ -n "$smoke_dir" ]] && rm -rf "$smoke_dir"
}
trap cleanup EXIT

# 1. Shell syntax check (root launcher, build script, tests, and all skill modules)
sh_files=("$AUDIT_SH" "$BUILD_SH" "$REPO_ROOT/tests/test_audit.sh")
while IFS= read -r shf; do
    [[ -n "$shf" ]] && sh_files+=("$shf")
done < <(find "$SKILL_DIR" -type f -name '*.sh' | sort)
for shf in "${sh_files[@]}"; do
    bash -n "$shf" || fail_test "bash -n $shf failed"
done
pass_test "bash syntax check (${#sh_files[@]} shell files)"

# 2. Optional ShellCheck (run if installed; always enforced in CI)
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -s bash -S warning -e SC1091,SC2034 "${sh_files[@]}" || fail_test "shellcheck failed"
    pass_test "shellcheck (warning severity)"
fi

# 3. Python syntax check (uses ast.parse so no __pycache__ is created)
python3 - <<'PY'
import ast
import pathlib
import sys

py_files = sorted(pathlib.Path("skills/server-audit/scripts/py").glob("*.py"))
if not py_files:
    print("ERROR: no Python modules found under skills/server-audit/scripts/py/", file=sys.stderr)
    sys.exit(1)
for p in py_files:
    try:
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    except SyntaxError as e:
        print(f"SYNTAX ERROR in {p}: {e}", file=sys.stderr)
        sys.exit(1)
PY
pass_test "Python AST syntax check (skills/server-audit/scripts/py/*.py, no __pycache__)"

# 4. Standalone release bundle build check
bash "$BUILD_SH" --out "$tmp_bundle" >/dev/null || fail_test "scripts/build.sh failed"
bash -n "$tmp_bundle" || fail_test "bash -n on standalone release bundle failed"
pass_test "standalone release bundle build and syntax check"

# 5. Repository hygiene check
python3 - <<'PY'
import pathlib
import re
import sys

files = [
    "audit.sh",
    "scripts/build.sh",
    "skills/server-audit/SKILL.md",
    "README.md",
    "AGENTS.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "tests/test_audit.sh",
    ".gitignore",
    ".gitattributes",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
]
files.extend(str(p) for p in sorted(pathlib.Path("skills/server-audit/scripts").rglob("*.sh")))
files.extend(str(p) for p in sorted(pathlib.Path("skills/server-audit/scripts").rglob("*.py")))
if pathlib.Path("examples").exists():
    for ext in ("*.md", "*.json", "*.sh", "*.service", "*.timer"):
        files.extend(str(p) for p in sorted(pathlib.Path("examples").rglob(ext)))

errors = []
banner_re = re.compile(r"^\s*#\s*-{3,}")
pipe_grep_q_re = re.compile(r"(?<!\|)\|\s*grep\s+-[A-Za-z]*q\b")

for rel in files:
    p = pathlib.Path(rel)
    if not p.exists():
        errors.append(f"missing expected file: {rel}")
        continue
    raw = p.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"UTF-8 BOM found: {rel}")
    if b"\r" in raw:
        errors.append(f"CRLF/CR line ending found: {rel}")
    text = raw.decode("utf-8")
    if "\u2014" in text:
        errors.append(f"em-dash found: {rel}")
    if rel.endswith(".py") and any(ln == "PY" for ln in text.splitlines()):
        errors.append(f"standalone PY line (breaks build.sh heredoc) in {rel}")
    if rel.endswith(".sh"):
        in_py = False
        for i, line in enumerate(text.splitlines(), 1):
            if banner_re.search(line):
                errors.append(f"banner comment in {rel}:{i}")
            if re.search(r"<<'PY'\s*\|\|\s*true", line):
                in_py = True
                continue
            if in_py and line == "PY":
                in_py = False
                continue
            stripped = line.lstrip()
            if not in_py and not stripped.startswith("#") and pipe_grep_q_re.search(line):
                errors.append(f"direct pipe into grep -q in {rel}:{i}: {line.strip()}")

if errors:
    for e in errors:
        print(f"HYGIENE ERROR: {e}", file=sys.stderr)
    sys.exit(1)
PY
pass_test "repository hygiene (LF, no BOM, no em-dash, no banners, no piped grep -q)"

# 6. CLI validation tests (both multi-file launcher and standalone release bundle)
for target_script in "$AUDIT_SH" "$SKILL_AUDIT_SH" "$tmp_bundle"; do
    help_out="$(bash "$target_script" --help)"
    grep -q -- '--prefer-firewall' <<< "$help_out" || fail_test "--help missing --prefer-firewall ($target_script)"
    grep -q -- '--check-cves' <<< "$help_out" || fail_test "--help missing --check-cves ($target_script)"
    grep -q -- '--cbom-out' <<< "$help_out" || fail_test "--help missing --cbom-out ($target_script)"
    grep -q -- '--probe-tls-local' <<< "$help_out" || fail_test "--help missing --probe-tls-local ($target_script)"
    grep -q -- '--probe-metadata' <<< "$help_out" || fail_test "--help missing --probe-metadata ($target_script)"
done

expect_rc2() {
    local desc="$1"
    shift
    local rc=0
    bash "$AUDIT_SH" "$@" >/dev/null 2>&1 || rc=$?
    [[ "$rc" -eq 2 ]] || fail_test "$desc expected exit 2, got $rc"
}

expect_rc2 "unknown flag" --not-a-real-flag
expect_rc2 "--only-db with --skip-db" --only-db --skip-db
expect_rc2 "--state-file with --compare-state" --state-file a.json --compare-state b.json
expect_rc2 "--prefer-firewall bogus" --prefer-firewall bogus
expect_rc2 "--prefer-firewall missing value" --prefer-firewall
expect_rc2 "--format bogus" --format bogus
expect_rc2 "--probe-http invalid scheme" --probe-http ftp://example.invalid
expect_rc2 "--probe-dns invalid chars" --probe-dns "bad domain!"
expect_rc2 "--backup-evidence missing file" --backup-evidence /nonexistent-backup-evidence.json
expect_rc2 "--verify-backup-archive missing file" --verify-backup-archive /nonexistent-backup.tar.gz
expect_rc2 "--cbom-out missing value" --cbom-out
pass_test "CLI option validation (multi-file and release bundle)"

# 7. Helper function unit tests (sourced directly from core.sh)
# shellcheck source=../skills/server-audit/scripts/core.sh
source "$SKILL_DIR/core.sh"

for v in go1.24.0 go1.25.1 go2.0.0; do
    has_go_pq "$v" || fail_test "has_go_pq expected true for $v"
done
for v in go1.23.9 unknown ""; do
    if has_go_pq "$v"; then fail_test "has_go_pq expected false for $v"; fi
done

for v in "OpenSSL 3.5.0" "3.6.1" "4.0.0"; do
    is_openssl_35_plus "$v" || fail_test "is_openssl_35_plus expected true for $v"
done
for v in "OpenSSL 3.0.15" "3.4.9" "1.1.1w" "unknown"; do
    if is_openssl_35_plus "$v"; then fail_test "is_openssl_35_plus expected false for $v"; fi
done

for v in 1.106.0 v1.106.4 1.107.0 2.0.0 1.106.0-t12345; do
    is_tailscale_pq_capable "$v" || fail_test "is_tailscale_pq_capable expected true for $v"
done
for v in 1.105.9 1.94.2 0.99.0 unknown ""; do
    if is_tailscale_pq_capable "$v"; then fail_test "is_tailscale_pq_capable expected false for $v"; fi
done
pass_test "version helper unit tests (sourced core.sh)"

# 8. Tailscale JSON + verbose parser unit tests
TS_PY="$SKILL_DIR/py/tailscale_parse.py"
out1="$(printf '%s\n@@SA_TS_VERBOSE@@\n%s\n' \
    '{"Version":"1.106.4-tdeadbeef","BackendState":"Running","Peer":{"k1":{"HostName":"secret-host-a","TailscaleIPs":["100.64.0.1"],"Active":true,"Protocol":"wg-v1-ts-pqh-v1"},"k2":{"HostName":"secret-host-b","Active":false,"Protocol":"wg-v1"}}}' \
    '' | python3 "$TS_PY")"
[[ "$out1" == "$(printf '1.106.4-tdeadbeef\tRunning\t1\t1\t0')" ]] || fail_test "Tailscale case 1 mismatch: $out1"

out2="$(printf '%s\n@@SA_TS_VERBOSE@@\n%s\n' \
    '{"Version":"1.106.4","BackendState":"Running","Peer":{"k1":{"HostName":"secret-a","Active":true,"Protocol":"wg-v1-ts-pqh-v1"},"k2":{"HostName":"secret-b","Active":true,"Protocol":"wg-v1"}}}' \
    '' | python3 "$TS_PY")"
[[ "$out2" == "$(printf '1.106.4\tRunning\t2\t1\t1')" ]] || fail_test "Tailscale case 2 mismatch: $out2"

out3="$(printf '%s\n@@SA_TS_VERBOSE@@\n%s\n' \
    '{"Version":"1.106.4","BackendState":"Running","Peer":{"k1":{"HostName":"secret-a","Active":true},"k2":{"HostName":"secret-b","Active":true}}}' \
    "100.64.0.1 secret-a u@ active; hybrid-pq; direct 1.2.3.4:41641
100.64.0.2 secret-b u@ active; direct 1.2.3.5:41641" | python3 "$TS_PY")"
[[ "$out3" == "$(printf '1.106.4\tRunning\t2\t1\t1')" ]] || fail_test "Tailscale case 3 mismatch: $out3"

out4="$(printf '%s\n@@SA_TS_VERBOSE@@\n%s\n' \
    '{"Version":"1.106.4","BackendState":"Running","Peer":{"k1":{"Active":false}}}' \
    '' | python3 "$TS_PY")"
[[ "$out4" == "$(printf '1.106.4\tRunning\t0\t0\t0')" ]] || fail_test "Tailscale case 4 mismatch: $out4"

for o in "$out1" "$out2" "$out3" "$out4"; do
    case "$o" in
        *secret*|*100.64.*) fail_test "Tailscale parser leaked peer info: $o" ;;
    esac
done
pass_test "Tailscale JSON/verbose parser unit tests"

# 9. report.py redaction, schema, and exit-code unit tests
python3 - "$SKILL_DIR/py/report.py" <<'PY'
import json
import os
import subprocess
import sys

report_py = sys.argv[1]

def run_fin(findings_tsv, fmt="json", partial="false"):
    payload = (
        "@@SA_BOUNDARY_9e8f1c2d:FINDINGS@@\n"
        + findings_tsv
        + "\n@@SA_BOUNDARY_9e8f1c2d:SKIPPED@@\n\n"
        + "@@SA_BOUNDARY_9e8f1c2d:PARTIAL@@\n"
        + ("area\treason\tdetail\n" if partial == "true" else "")
        + "@@SA_BOUNDARY_9e8f1c2d:INVENTORY@@\n{}\n"
        + "@@SA_BOUNDARY_9e8f1c2d:CVE@@\n{}\n"
    )
    env = os.environ.copy()
    env.update({
        "SA_SCHEMA_VERSION": "1.0",
        "SA_STARTED_AT": "2026-01-01T00:00:00Z",
        "SA_FORMAT": fmt,
        "SA_PARTIAL_AUDIT": partial,
        "SA_IS_ROOT": "false",
        "SA_OS_ID": "test",
        "SA_OS_PRETTY": "Test Linux",
        "SA_KERNEL": "6.0.0",
        "SA_ARCH": "x86_64",
        "SA_OSSL_VER": "OpenSSL 3.5.0",
        "SA_HAS_OSSL_PQ": "true",
    })
    return subprocess.run(
        [sys.executable, report_py],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )

fake_pem = "-----BEGIN PRIVATE KEY-----FAKEKEYMATERIAL12345-----END PRIVATE KEY-----"
fake_url_secret = "supersecretdbpw"
fake_bearer = "eyJhbGciOiJIUzI1NiJ9.fakebearerpayload"
fake_pw = "mysecretval99"
fake_gh = "ghp_" + "12345678901234567890123456"
fake_hash = "$6$saltsalt$hashedpasswordvalue1234567890"

fail_msg = (
    f"leaked {fake_pem} postgres://admin:{fake_url_secret}@db.local/app "
    f"Authorization: Bearer {fake_bearer} password={fake_pw} {fake_gh} {fake_hash}"
)
fail_tsv = f"FAIL\ttest.redaction\ttest\ttarget\t{fail_msg}\tev\trisk\trec\tmanual\ttrue\n"

for fmt in ("json", "markdown"):
    proc = run_fin(fail_tsv, fmt=fmt)
    assert proc.returncode == 1, f"{fmt}: expected rc 1, got {proc.returncode}: {proc.stderr}"
    for secret in ("FAKEKEYMATERIAL12345", fake_url_secret, fake_bearer, fake_pw, fake_gh, fake_hash):
        assert secret not in proc.stdout, f"{fmt}: secret leaked in output: {secret}"
    if fmt == "json":
        doc = json.loads(proc.stdout)
        assert doc["schema_version"] == "1.0"
        assert doc["exit_code"] == 1

warn_proc = run_fin("WARN\ttest.warn\ttest\ttgt\twarning message\t\t\t\tmanual\ttrue\n")
assert warn_proc.returncode == 3, f"expected rc 3, got {warn_proc.returncode}"

partial_proc = run_fin("PASS\ttest.ok\ttest\ttgt\tall good\t\t\t\t\tfalse\n", partial="true")
assert partial_proc.returncode == 4, f"expected rc 4, got {partial_proc.returncode}"

clean_proc = run_fin("PASS\ttest.ok\ttest\ttgt\tall good\t\t\t\t\tfalse\n")
assert clean_proc.returncode == 0, f"expected rc 0, got {clean_proc.returncode}"
PY
pass_test "report.py redaction, schema, and exit codes"

# 10. nginx_check.py unit tests
python3 - "$SKILL_DIR/py/nginx_check.py" <<'PY'
import subprocess
import sys

nginx_py = sys.argv[1]

def run_nginx(cfg):
    proc = subprocess.run(
        [sys.executable, nginx_py],
        input=cfg,
        text=True,
        capture_output=True,
        check=True,
    )
    out = []
    for line in proc.stdout.splitlines():
        if line.strip():
            parts = line.split("\t", 1)
            out.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return out

bad_cfg = """
server {
    root /var/www/html;
    autoindex on;
    location /static {
        alias /var/www/static/;
    }
    location /nginx_status {
        stub_status;
    }
}
"""
bad_res = run_nginx(bad_cfg)
bad_codes = {c for c, _ in bad_res}
for expected in ("alias_traversal", "autoindex_on", "stub_status_exposed", "dotfiles_unblocked"):
    assert expected in bad_codes, f"missing {expected} in {bad_res}"

good_cfg = """
server {
    root /var/www/html;
    location /static/ {
        alias /var/www/static/;
    }
    location ~ ^/assets {
        alias /var/www/assets/;
    }
    location /nginx_status {
        stub_status on;
        allow 127.0.0.1;
        deny all;
    }
    location ~ /\\. {
        deny all;
    }
}
"""
good_res = run_nginx(good_cfg)
assert good_res == [], f"expected clean nginx config, got {good_res}"
PY
pass_test "nginx_check.py unit tests"

# 11. New module fixture and parser unit tests (P1, P2, P3, P4, P6, P8, P9)
python3 - "$SKILL_DIR/py" "$REPO_ROOT/tests/fixtures" <<'PY'
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile

py_dir, fix_dir = sys.argv[1], sys.argv[2]

# 11a. P3 credentials_check.py Debian fixture + secret non-leakage
proc = subprocess.run(
    [sys.executable, os.path.join(py_dir, "credentials_check.py"), "--root", os.path.join(fix_dir, "credentials_debian")],
    text=True, capture_output=True, check=True,
)
for secret in ("SYNTHETICHASHNEVERLEAKED", "SYNTHETIC_REUSED_TOKEN_987654321", "changeme"):
    assert secret not in proc.stdout and secret not in proc.stderr, f"P3 leaked secret: {secret}"
deb_doc = json.loads(proc.stdout)
deb_ids = {f["id"] for f in deb_doc["findings"]}
for exp_id in (
    "accounts.password_strength_unknown",
    "accounts.pam.no_pwquality",
    "accounts.pam.no_lockout",
    "accounts.pam.nullok",
    "accounts.sudo.dangerous_env_keep",
    "accounts.sudo.dangerous_nopasswd_cmd",
    "accounts.sudo.wildcard_command",
    "accounts.password_never_expires",
    "accounts.unexpected_admin_group_member",
    "accounts.cred.placeholder_value",
    "accounts.cred.reused_secret_metadata",
):
    assert exp_id in deb_ids, f"Debian fixture missing {exp_id}: {deb_ids}"

# 11b. P3 credentials_check.py RHEL fixture (locked account must not trigger password_never_expires)
proc_rhel = subprocess.run(
    [sys.executable, os.path.join(py_dir, "credentials_check.py"), "--root", os.path.join(fix_dir, "credentials_rhel")],
    text=True, capture_output=True, check=True,
)
assert "SYNTHETICRHELHASH" not in proc_rhel.stdout
rhel_doc = json.loads(proc_rhel.stdout)
rhel_ids = {f["id"] for f in rhel_doc["findings"]}
assert "accounts.pam.weak_minlen" in rhel_ids, f"RHEL fixture missing weak_minlen: {rhel_ids}"
assert "accounts.pam.no_pwquality" not in rhel_ids, f"RHEL fixture false positive no_pwquality: {rhel_ids}"
assert "accounts.pam.no_lockout" not in rhel_ids, f"RHEL fixture false positive no_lockout: {rhel_ids}"

# 11b2. Folded .env debug flag check inside credentials_check.py (must not leak secrets)
with tempfile.TemporaryDirectory() as td:
    app_dir = os.path.join(td, "opt", "webapp")
    os.makedirs(app_dir, exist_ok=True)
    with open(os.path.join(app_dir, ".env"), "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "APP_DEBUG=true\n"
            "export NODE_ENV=\"development\"\n"
            "# DEBUG=true\n"
            "DB_PASSWORD=supersecretvalue999\n"
        )
    p_dbg = subprocess.run(
        [sys.executable, os.path.join(py_dir, "credentials_check.py"), "--root", td],
        text=True, capture_output=True, check=True,
    )
    assert "supersecretvalue999" not in p_dbg.stdout, "debug flag check leaked secret value!"
    assert "DB_PASSWORD" not in p_dbg.stdout, "debug flag check leaked secret key!"
    dbg_doc = json.loads(p_dbg.stdout)
    dbg_hits = [f for f in dbg_doc["findings"] if f["id"] == "apps.env_debug_or_dev_mode"]
    assert len(dbg_hits) == 1, dbg_doc["findings"]
    assert dbg_hits[0]["category"] == "apps", dbg_hits[0]
    assert "APP_DEBUG=true,NODE_ENV=development" in dbg_hits[0]["message"], dbg_hits[0]

# 11c. P6 audit_fim_log_check.py fixture
af_root = os.path.join(fix_dir, "audit_fim")
proc_af = subprocess.run(
    [sys.executable, os.path.join(py_dir, "audit_fim_log_check.py"), "--root", af_root, "--mock-cmd-json", os.path.join(af_root, "mock_cmds.json")],
    text=True, capture_output=True, check=True,
)
af_doc = json.loads(proc_af.stdout)
af_ids = {f["id"] for f in af_doc["findings"]}
for exp_id in (
    "logging.auditd.lost_events",
    "logging.auditd.high_backlog",
    "logging.auditd.missing_rule_coverage",
    "logging.auditd.disk_full_halts_host",
    "logging.auditd.silent_event_loss",
    "fim.missing_watched_paths",
    "logging.journald.no_size_retention_limit",
):
    assert exp_id in af_ids, f"audit_fim fixture missing {exp_id}: {af_ids}"

# 11d. P2/P4 backup_rollback_check.py fixture + isolated archive verification
inv_txt = open(os.path.join(fix_dir, "backup_rollback", "inventory.json"), "r", encoding="utf-8").read()
ev_file = os.path.join(fix_dir, "backup_rollback", "evidence_failed.json")
with tempfile.TemporaryDirectory() as td:
    arch = os.path.join(td, "backup.tar.gz")
    secret_marker = "SYNTHETIC_ARCHIVE_CONTENT_MUST_NOT_APPEAR"
    with tarfile.open(arch, "w:gz") as tf:
        payload = secret_marker.encode("utf-8")
        ti = tarfile.TarInfo("etc/app.conf")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    proc_br = subprocess.run(
        [sys.executable, os.path.join(py_dir, "backup_rollback_check.py"),
         "--backup-evidence", ev_file, "--verify-backup-archive", arch],
        input=inv_txt, text=True, capture_output=True, check=True,
    )
    assert secret_marker not in proc_br.stdout and secret_marker not in proc_br.stderr, "archive contents leaked!"
    br_doc = json.loads(proc_br.stdout)
    br_ids = {f["id"] for f in br_doc["findings"]}
    for exp_id in (
        "backup.snapshot_stale",
        "backup.restore_test_failed",
        "backup.archive_verify_passed",
        "rollback.container_unpinned_tag",
        "rollback.no_previous_image_retained",
        "rollback.no_healthcheck",
        "rollback.auto_update_stateful_risk",
    ):
        assert exp_id in br_ids, f"backup_rollback fixture missing {exp_id}: {br_ids}"
    assert br_doc["meta"]["backup_evidence"]["archive_verification"]["temp_cleaned"] is True

# 11e. P1 cve.py container package parsers
dpkg_sample = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-1~deb12u1\n\nPackage: libssl3\nSource: openssl\nStatus: install ok installed\nVersion: 3.0.13-1~deb12u1\n\nPackage: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n"
p_dpkg = subprocess.run([sys.executable, os.path.join(py_dir, "cve.py"), "--test-parse-container", "dpkg"], input=dpkg_sample, text=True, capture_output=True, check=True)
assert json.loads(p_dpkg.stdout) == [["openssl", "3.0.13-1~deb12u1"]], p_dpkg.stdout

apk_sample = "P:busybox\nV:1.36.1-r29\n\nP:openssl\nV:3.3.2-r0\n"
p_apk = subprocess.run([sys.executable, os.path.join(py_dir, "cve.py"), "--test-parse-container", "apk"], input=apk_sample, text=True, capture_output=True, check=True)
assert json.loads(p_apk.stdout) == [["busybox", "1.36.1-r29"], ["openssl", "3.3.2-r0"]], p_apk.stdout

os_sample = 'ID=debian\nVERSION_ID="12"\n'
p_os = subprocess.run([sys.executable, os.path.join(py_dir, "cve.py"), "--test-parse-container", "os"], input=os_sample, text=True, capture_output=True, check=True)
assert json.loads(p_os.stdout)["ecosystem"] == "Debian:12", p_os.stdout

# 11e2. P1 cve.py container triage suppresses unfixed unimportant / non-critical noise
triage_in = {
    "ecosystem": "Debian:13",
    "packages_queried": 4,
    "cvm": {
        "DEBIAN-CVE-2026-0001": ["Debian:13:openssl@3.5.0-1"],
        "DEBIAN-CVE-2026-0002": ["Debian:13:coreutils@9.7-3"],
        "DEBIAN-CVE-2026-0003": ["Debian:13:glibc@2.41-12"],
        "DEBIAN-CVE-2026-0004": ["Debian:13:sqlite3@3.46.1-7"],
    },
    "details": {
        "DEBIAN-CVE-2026-0001": {
            "upstream": ["CVE-2026-0001"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
            "affected": [{"package": {"ecosystem": "Debian:13", "name": "openssl"}, "ecosystem_specific": {"urgency": "high"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.0-2"}]}]}],
        },
        "DEBIAN-CVE-2026-0002": {
            "upstream": ["CVE-2026-0002"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"}],
            "affected": [{"package": {"ecosystem": "Debian:13", "name": "coreutils"}, "ecosystem_specific": {"urgency": "unimportant"}, "ranges": [{"events": [{"introduced": "0"}]}]}],
        },
        "DEBIAN-CVE-2026-0003": {
            "upstream": ["CVE-2026-0003"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}],
            "affected": [{"package": {"ecosystem": "Debian:13", "name": "glibc"}, "ecosystem_specific": {"urgency": "not yet assigned"}, "ranges": [{"events": [{"introduced": "0"}]}]}],
        },
        "DEBIAN-CVE-2026-0004": {
            "upstream": ["CVE-2026-0004"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "Debian:13", "name": "sqlite3"}, "ecosystem_specific": {"urgency": "high"}, "ranges": [{"events": [{"introduced": "0"}]}]}],
        },
    },
}
p_tr = subprocess.run([sys.executable, os.path.join(py_dir, "cve.py"), "--test-triage-container"], input=json.dumps(triage_in), text=True, capture_output=True, check=True)
tr_doc = json.loads(p_tr.stdout)
assert tr_doc["rec"]["fixable"] == 1, tr_doc
assert tr_doc["rec"]["ignored_count"] == 1, tr_doc
assert tr_doc["rec"]["unfixed"] == 2, tr_doc
assert tr_doc["rec"]["security_release_status"] == "fix_available_rebuild_needed", tr_doc
tr_by_id = {f["id"]: f["level"] for f in tr_doc["findings"]}
assert tr_by_id.get("cve.container.fixable.cve-2026-0001.example-app") == "FAIL", tr_by_id
assert tr_by_id.get("cve.container.unfixed.cve-2026-0004.example-app") == "WARN", tr_by_id
assert not any("cve-2026-0002" in k or "cve-2026-0003" in k for k in tr_by_id), tr_by_id

# 11f. P8 nginx_check.py TLS HSTS/CSP/admin route checks + net_probes cookie stripping
tls_ng = """
server {
    ssl_certificate /etc/ssl/certs/example.crt;
    location /metrics {
        proxy_pass http://127.0.0.1:9100;
    }
}
"""
p_ng = subprocess.run([sys.executable, os.path.join(py_dir, "nginx_check.py")], input=tls_ng, text=True, capture_output=True, check=True)
ng_codes = {ln.split("\t", 1)[0] for ln in p_ng.stdout.splitlines() if ln.strip()}
for exp_c in ("admin_metrics_exposed", "missing_hsts", "missing_csp"):
    assert exp_c in ng_codes, f"nginx missing {exp_c}: {ng_codes}"

p_ck = subprocess.run([sys.executable, os.path.join(py_dir, "net_probes.py"), "--test-parse-cookie"],
                      input="session=SUPERSECRETCOOKIEVAL123; Path=/; HttpOnly", text=True, capture_output=True, check=True)
assert "SUPERSECRETCOOKIEVAL123" not in p_ck.stdout, "cookie value leaked!"
ck_doc = json.loads(p_ck.stdout)
assert ck_doc == {"name": "session", "secure": False, "httponly": True, "samesite": "missing"}, ck_doc

p_ip = subprocess.run([sys.executable, os.path.join(py_dir, "net_probes.py"), "--test-classify-ip"],
                      input="10.0.0.5", text=True, capture_output=True, check=True)
assert json.loads(p_ip.stdout)["class"] == "private_or_internal"

# 11g. P9 report.py state-diff drift alerting + coverage map + Set-Cookie redaction
with tempfile.TemporaryDirectory() as td:
    st_path = os.path.join(td, "prev_state.json")
    prev_state = {
        "schema_version": "1.0",
        "updated_at": "2026-01-01T00:00:00Z",
        "findings": {},
        "services": [{"id": "container:podman:app:demo", "version": "1.0.0", "image_digest": "sha256:abc123", "category": "application_service"}],
        "custom_binary_hashes": {},
        "listeners": [],
        "host_snapshot": {
            "users": [],
            "sudo_rules_hash": "abc",
            "ssh_authorized_keys_fingerprints": [],
            "firewall_hash": "def",
            "proxy_config_hashes": {},
            "file_capabilities": {},
            "sensitive_acls": {},
            "suid_sgid_files": [],
            "sensitive_dir_perms": {"/etc/ssh": "0o755:root:root"},
        },
    }
    with open(st_path, "w", encoding="utf-8") as sf:
        json.dump(prev_state, sf)
    inv_now = {
        "services": [{"id": "container:podman:app:demo", "version": "1.0.0", "container": {"image_digest": "sha256:abc123"}, "category": "application_service"}],
        "listeners": [],
        "custom_binaries": [],
        "host_snapshot": {
            "users": [],
            "sudo_rules_hash": "abc",
            "ssh_authorized_keys_fingerprints": [],
            "firewall_hash": "def",
            "proxy_config_hashes": {},
            "file_capabilities": {"/usr/local/bin/tool": "cap_sys_admin+ep"},
            "sensitive_acls": {"/etc/sudoers": ["user:alice:r--"]},
            "suid_sgid_files": ["/usr/local/bin/suidtool"],
            "sensitive_dir_perms": {"/etc/ssh": "0o777:root:root"},
        },
    }
    payload = (
        "@@SA_BOUNDARY_9e8f1c2d:FINDINGS@@\n"
        "INFO\ttest.cookie\ttest\ttgt\tSet-Cookie: sid=SECRETCOOKIETEST999; HttpOnly\t\t\t\t\tfalse\n"
        "@@SA_BOUNDARY_9e8f1c2d:SKIPPED@@\n\n"
        "@@SA_BOUNDARY_9e8f1c2d:PARTIAL@@\n\n"
        "@@SA_BOUNDARY_9e8f1c2d:INVENTORY@@\n" + json.dumps(inv_now) + "\n"
        "@@SA_BOUNDARY_9e8f1c2d:CVE@@\n{}\n"
    )
    env = os.environ.copy()
    env.update({
        "SA_SCHEMA_VERSION": "1.0", "SA_STARTED_AT": "2026-01-02T00:00:00Z",
        "SA_FORMAT": "json", "SA_COMPARE_STATE": st_path, "SA_CHANGES_ONLY": "true",
    })
    p_st = subprocess.run([sys.executable, os.path.join(py_dir, "report.py")], input=payload, text=True, capture_output=True, env=env, check=False)
    assert p_st.returncode == 3, f"expected rc 3 for P9 state drift, got {p_st.returncode}: {p_st.stderr}"
    assert "SECRETCOOKIETEST999" not in p_st.stdout, "Set-Cookie value leaked!"
    st_doc = json.loads(p_st.stdout)
    assert "coverage" in st_doc and st_doc["coverage"]["provider_boundary"] == "unverified"
    assert st_doc["changes"]["container_digests_changed"] == [], st_doc["changes"]["container_digests_changed"]
    assert st_doc["changes"]["file_capabilities_added"] == ["/usr/local/bin/tool"]
    assert st_doc["changes"]["sensitive_acls_added"] == ["/etc/sudoers"]
    assert st_doc["changes"]["suid_sgid_added"] == ["/usr/local/bin/suidtool"]
    assert len(st_doc["changes"]["sensitive_dir_perms_changed"]) == 1

# 11h. Vaultwarden upstream source classification (GitHub JSON API + Atom XML fallback on 403)
import contextlib
import importlib.util
import urllib.error
spec = importlib.util.spec_from_file_location("upstream_check", os.path.join(py_dir, "upstream_check.py"))
uc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uc)
vw_inv = {"services": [{
    "id": "container:podman:vw:vaultwarden",
    "installation_source": "container",
    "version": "1.38.0",
    "container": {
        "image": "docker.io/vaultwarden/server:latest",
        "oci_labels": {"org.opencontainers.image.source": "https://github.com/dani-garcia/vaultwarden"},
    },
}]}
assert uc.is_vaultwarden_service(vw_inv["services"][0])
assert uc.find_vaultwarden_version(vw_inv) == "1.38.0"
seen_urls = []
def _fake_fetch(url, timeout=15, headers=None):
    seen_urls.append(url)
    return json.dumps({"tag_name": "v1.38.0", "body": "Release notes"})
uc.fetch_text = _fake_fetch
uc.check_local_security_updates = lambda add_finding: set()
old_env = os.environ.copy()
for k in ("SA_HAPROXY_VER", "SA_VINYL_VER", "SA_NODE_EXP_VER", "SA_VAULTWARDEN_VER"):
    os.environ.pop(k, None)
old_stdin = sys.stdin
sys.stdin = io.StringIO("@@SA_UPSTREAM_INV@@\n" + json.dumps(vw_inv) + "\n@@SA_UPSTREAM_CVE@@\n{}\n")
buf = io.StringIO()
try:
    with contextlib.redirect_stdout(buf):
        uc.main()
finally:
    sys.stdin = old_stdin
    os.environ.clear()
    os.environ.update(old_env)
vw_doc = json.loads(buf.getvalue())
assert seen_urls == ["https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest"], seen_urls
assert vw_doc["coverage"]["upstream"] == "verified", vw_doc
assert not any(f["id"] == "upstream.unknown_advisory_source" for f in vw_doc["findings"]), vw_doc
assert any(f["id"] == "upstream.vaultwarden_current" for f in vw_doc["findings"]), vw_doc

seen_atom_urls = []
def _fake_fetch_403_atom(url, timeout=15, headers=None):
    seen_atom_urls.append(url)
    if "api.github.com" in url:
        raise urllib.error.HTTPError(url, 403, "rate limit exceeded", {}, None)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        '<entry><link href="https://github.com/dani-garcia/vaultwarden/releases/tag/1.39.0-rc.1"/>'
        '<title>1.39.0-rc.1</title><content>Pre-release</content></entry>'
        '<entry><link href="https://github.com/dani-garcia/vaultwarden/releases/tag/1.38.0"/>'
        '<title>1.38.0</title><content>Stable release</content></entry>'
        '</feed>'
    )
uc.fetch_text = _fake_fetch_403_atom
old_stdin = sys.stdin
sys.stdin = io.StringIO("@@SA_UPSTREAM_INV@@\n" + json.dumps(vw_inv) + "\n@@SA_UPSTREAM_CVE@@\n{}\n")
buf2 = io.StringIO()
try:
    with contextlib.redirect_stdout(buf2):
        uc.main()
finally:
    sys.stdin = old_stdin
    os.environ.clear()
    os.environ.update(old_env)
vw_atom_doc = json.loads(buf2.getvalue())
assert seen_atom_urls == [
    "https://api.github.com/repos/dani-garcia/vaultwarden/releases/latest",
    "https://github.com/dani-garcia/vaultwarden/releases.atom",
], seen_atom_urls
assert vw_atom_doc["coverage"]["upstream"] == "verified", vw_atom_doc
assert any(f["id"] == "upstream.vaultwarden_current" for f in vw_atom_doc["findings"]), vw_atom_doc

# 11i. Sensitive directory world-writable check in discovery.py
with tempfile.TemporaryDirectory() as td:
    ww_dir = os.path.join(td, "etc_systemd_system")
    os.makedirs(ww_dir, mode=0o777, exist_ok=True)
    os.chmod(ww_dir, 0o777)
    disc_src = open(os.path.join(py_dir, "discovery.py"), "r", encoding="utf-8").read()
    assert "accounts.sensitive_dir_world_writable" in disc_src
    assert "systemd.root_service_writable_path" in disc_src
    assert "/usr/local/bin" in disc_src and "/usr/local/sbin" in disc_src
PY
pass_test "fixture, container parser, cookie/DNS, P9 state-diff, and redaction unit tests"

# 11b-extra. P0/P1/P2 unit tests (ML-DSA sshd --fix, forwarding-safe sysctl, WireGuard PSK redaction, metadata fw rules)
# shellcheck source=../skills/server-audit/scripts/checks/ssh.sh
source "$SKILL_DIR/checks/ssh.sh"
# shellcheck source=../skills/server-audit/scripts/checks/kernel_mac.sh
source "$SKILL_DIR/checks/kernel_mac.sh"
# shellcheck source=../skills/server-audit/scripts/checks/vpn_firewall.sh
source "$SKILL_DIR/checks/vpn_firewall.sh"
# shellcheck source=../skills/server-audit/scripts/checks/accounts_cron.sh
source "$SKILL_DIR/checks/accounts_cron.sh"
# shellcheck source=../skills/server-audit/scripts/checks/network_proxy.sh
source "$SKILL_DIR/checks/network_proxy.sh"

ssh_tmp="$(mktemp -d)"
printf 'ssh-mldsa44-ed25519 AAAAC3NzaFAKEKEYDATA user@example\nssh-rsa AAAAB3NzaFAKEKEYDATA user@example\n' > "$ssh_tmp/authorized_keys"
touch "$ssh_tmp/ssh_host_mldsa44-ed25519_key"
ssh_conf_out="$(build_sshd_hardening_conf $'mlkem768x25519-sha256\ncurve25519-sha256' $'ssh-mldsa44-ed25519\nssh-ed25519' $'ssh-mldsa44-ed25519\nssh-ed25519' "$ssh_tmp" "$ssh_tmp/authorized_keys")"
grep -qE '^PubkeyAcceptedAlgorithms .*ssh-mldsa44-ed25519' <<< "$ssh_conf_out" || fail_test "sshd --fix missing ML-DSA in PubkeyAcceptedAlgorithms"
grep -qE '^HostKeyAlgorithms .*ssh-mldsa44-ed25519' <<< "$ssh_conf_out" || fail_test "sshd --fix missing ML-DSA in HostKeyAlgorithms"
grep -qE "^HostKey ${ssh_tmp}/ssh_host_mldsa44-ed25519_key$" <<< "$ssh_conf_out" || fail_test "sshd --fix missing ML-DSA HostKey directive"
rm -rf "$ssh_tmp"

sys_fwd_out="$(build_sysctl_hardening_conf "docker,wireguard")"
if grep -qE '^(net\.ipv4\.ip_forward|net\.ipv6\.conf\.all\.forwarding)[[:space:]]*=[[:space:]]*0' <<< "$sys_fwd_out"; then
    fail_test "sysctl --fix disabled forwarding on forwarding host"
fi
if grep -qE '^vm\.(swappiness|vfs_cache_pressure)' <<< "$sys_fwd_out"; then
    fail_test "sysctl --fix still writes non-security vm tuning"
fi
sys_nofwd_out="$(build_sysctl_hardening_conf "")"
grep -q '^net\.ipv4\.ip_forward = 0$' <<< "$sys_nofwd_out" || fail_test "sysctl --fix missing ip_forward=0 on non-forwarding host"
grep -q '^net\.ipv6\.conf\.all\.forwarding = 0$' <<< "$sys_nofwd_out" || fail_test "sysctl --fix missing ipv6 forwarding=0 on non-forwarding host"
if grep -qE '^vm\.(swappiness|vfs_cache_pressure)' <<< "$sys_nofwd_out"; then
    fail_test "sysctl --fix still writes non-security vm tuning on non-forwarding host"
fi

fake_wg_peer1="FAKEPEERKEY1111111111111111111111111111111="
fake_wg_peer2="FAKEPEERKEY2222222222222222222222222222222="
fake_wg_psk="FAKESECRETPSKVALUE999999999999999999999999="
wg_counts="$(printf '%s\t%s\n%s\t(none)\n' "$fake_wg_peer1" "$fake_wg_psk" "$fake_wg_peer2" | parse_wg_preshared_keys)"
[[ "$wg_counts" == "$(printf '2\t1\t1')" ]] || fail_test "parse_wg_preshared_keys mismatch: $wg_counts"
case "$wg_counts" in
    *FAKEPEER*|*FAKESECRET*) fail_test "parse_wg_preshared_keys leaked key material!" ;;
esac

nft_meta_blocked=$'table inet firewall {\n  chain output {\n    type filter hook output priority 0; policy accept;\n    ip daddr 169.254.169.254 drop\n    ip6 daddr fd00:ec2::254 drop\n    ip daddr 100.100.100.200 reject\n  }\n}\n'
mf_res1="$(check_metadata_fw_rules nftables "$nft_meta_blocked")"
[[ "$mf_res1" == "ipv4_blocked=true;ipv6_blocked=true;ali_blocked=true;forward_blocked=false" ]] || fail_test "nftables metadata blocked parse mismatch: $mf_res1"

nft_meta_open=$'table inet firewall {\n  chain output {\n    type filter hook output priority 0; policy accept;\n  }\n}\n'
mf_res2="$(check_metadata_fw_rules nftables "$nft_meta_open")"
[[ "$mf_res2" == "ipv4_blocked=false;ipv6_blocked=false;ali_blocked=false;forward_blocked=false" ]] || fail_test "nftables metadata open parse mismatch: $mf_res2"

nft_meta_set=$'table inet firewall {\n  chain output {\n    type filter hook output priority 0; policy accept;\n    meta skuid != 0 ip daddr { 169.254.169.254, 169.254.42.42, 100.100.100.200 } drop\n    meta skuid != 0 ip6 daddr fd00:ec2::254 drop\n  }\n}\n'
mf_res4="$(check_metadata_fw_rules nftables "$nft_meta_set")"
[[ "$mf_res4" == "ipv4_blocked=true;ipv6_blocked=true;ali_blocked=true;forward_blocked=false" ]] || fail_test "nftables inline set metadata parse mismatch: $mf_res4"

ipt_meta_blocked=$'-P OUTPUT ACCEPT\n-A OUTPUT -d 169.254.169.254/32 -j DROP\n-A FORWARD -d 100.100.100.200/32 -j REJECT\n'
mf_res3="$(check_metadata_fw_rules iptables "$ipt_meta_blocked")"
[[ "$mf_res3" == "ipv4_blocked=true;ipv6_blocked=false;ali_blocked=true;forward_blocked=true" ]] || fail_test "iptables metadata parse mismatch: $mf_res3"

# OpenSSH version advisory ranges and LoginGraceTime parsing
ssh_adv_96="$(openssh_version_advisory "OpenSSH_9.6p1, OpenSSL 3.0.13 30 Jan 2024")"
grep -q 'CVE-2024-6387' <<< "$ssh_adv_96" || fail_test "OpenSSH 9.6p1 missing regreSSHion advisory"
grep -q 'CVE-2025-26465' <<< "$ssh_adv_96" || fail_test "OpenSSH 9.6p1 missing CVE-2025-26465 advisory"
if grep -q 'CVE-2023-48795' <<< "$ssh_adv_96"; then
    fail_test "OpenSSH 9.6p1 should not have Terrapin advisory (fixed in 9.6p1)"
fi
ssh_adv_95="$(openssh_version_advisory "OpenSSH_9.5p1, OpenSSL 3.0.13 30 Jan 2024")"
grep -q 'CVE-2023-48795' <<< "$ssh_adv_95" || fail_test "OpenSSH 9.5p1 missing Terrapin advisory"
ssh_adv_99="$(openssh_version_advisory "OpenSSH_9.9p2, OpenSSL 3.0.16 11 Feb 2025")"
[[ -z "$ssh_adv_99" ]] || fail_test "OpenSSH 9.9p2 should have no version advisories: $ssh_adv_99"
[[ "$(sshd_time_to_seconds 2m)" == "120" ]] || fail_test "sshd_time_to_seconds 2m mismatch"
[[ "$(sshd_time_to_seconds 20)" == "20" ]] || fail_test "sshd_time_to_seconds 20 mismatch"
[[ "$(sshd_time_to_seconds 0)" == "0" ]] || fail_test "sshd_time_to_seconds 0 mismatch"

# SUID GTFOBins name matching
is_gtfobin_suid_name "bash" "bash sh python3" || fail_test "is_gtfobin_suid_name missed bash"
if is_gtfobin_suid_name "sudo" "bash sh python3"; then
    fail_test "is_gtfobin_suid_name false positive for sudo"
fi

# Service config helpers (FTP anonymous, SNMP default community, rsync no auth)
svc_tmp="$(mktemp -d)"
printf 'anonymous_enable=YES\n' > "$svc_tmp/vsftpd.conf"
ftp_conf_anonymous_enabled "$svc_tmp/vsftpd.conf" || fail_test "ftp_conf_anonymous_enabled missed anonymous_enable=YES"
printf 'anonymous_enable=NO\n' > "$svc_tmp/vsftpd_no.conf"
if ftp_conf_anonymous_enabled "$svc_tmp/vsftpd_no.conf"; then
    fail_test "ftp_conf_anonymous_enabled false positive"
fi
printf 'rocommunity public 127.0.0.1\n' > "$svc_tmp/snmpd.conf"
snmp_conf_default_community "$svc_tmp/snmpd.conf" || fail_test "snmp_conf_default_community missed public"
printf 'rocommunity s3cr3t 127.0.0.1\n' > "$svc_tmp/snmpd_ok.conf"
if snmp_conf_default_community "$svc_tmp/snmpd_ok.conf"; then
    fail_test "snmp_conf_default_community false positive"
fi
printf '[data]\npath = /srv/data\n' > "$svc_tmp/rsyncd.conf"
rsync_conf_no_auth "$svc_tmp/rsyncd.conf" || fail_test "rsync_conf_no_auth missed unauthenticated module"
printf '[data]\npath = /srv/data\nauth users = backup\nsecrets file = /etc/rsyncd.secrets\n' > "$svc_tmp/rsyncd_auth.conf"
if rsync_conf_no_auth "$svc_tmp/rsyncd_auth.conf"; then
    fail_test "rsync_conf_no_auth false positive"
fi
rm -rf "$svc_tmp"

# New sysctl hardening keys present in generated config
grep -q '^kernel\.perf_event_paranoid = 2$' <<< "$sys_fwd_out" || fail_test "sysctl --fix missing perf_event_paranoid"
grep -q '^vm\.mmap_min_addr = 65536$' <<< "$sys_fwd_out" || fail_test "sysctl --fix missing mmap_min_addr"
pass_test "P0/P1/P2 shell helper unit tests (ML-DSA sshd, forwarding sysctl, WG PSK redaction, metadata fw rules, SSH/service helpers)"

# 11c-extra. s_client PQ/classical/TLS1.2 parsing, CycloneDX CBOM + drift, and crypto/host_security fixture tests
python3 - "$SKILL_DIR/py" <<'PY'
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile

py_dir = sys.argv[1]

# s_client PQ output
s_pq = """CONNECTED(00000003)
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768
Peer signature type: ECDSA
    Max Early Data: 16384
Post-Handshake New Session Ticket arrived:
    TLS session ticket lifetime hint: 172800 (seconds)
OCSP Response Status: successful (0x0)
"""
p_pq = subprocess.run([sys.executable, os.path.join(py_dir, "net_probes.py"), "--test-parse-sclient"],
                      input=s_pq, text=True, capture_output=True, check=True)
d_pq = json.loads(p_pq.stdout)
assert d_pq["connected"] is True, d_pq
assert d_pq["protocol"] == "TLSv1.3", d_pq
assert d_pq["pq_negotiated"] is True, d_pq
assert d_pq["group"] == "X25519MLKEM768", d_pq
assert d_pq["early_data_max"] == 16384, d_pq
assert d_pq["ticket_lifetime_sec"] == 172800, d_pq
assert d_pq["ocsp_stapling"] == "present", d_pq

# s_client classical TLS 1.3 output
s_cl = """CONNECTED(00000003)
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server Temp Key: X25519, 253 bits
OCSP response: no response sent
"""
p_cl = subprocess.run([sys.executable, os.path.join(py_dir, "net_probes.py"), "--test-parse-sclient"],
                      input=s_cl, text=True, capture_output=True, check=True)
d_cl = json.loads(p_cl.stdout)
assert d_cl["connected"] is True and d_cl["pq_negotiated"] is False and d_cl["ocsp_stapling"] == "absent", d_cl

# s_client TLS 1.2 output
s_12 = """CONNECTED(00000003)
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES256-GCM-SHA384
"""
p_12 = subprocess.run([sys.executable, os.path.join(py_dir, "net_probes.py"), "--test-parse-sclient"],
                      input=s_12, text=True, capture_output=True, check=True)
d_12 = json.loads(p_12.stdout)
assert d_12["connected"] is True and d_12["protocol"] == "TLSv1.2" and d_12["pq_negotiated"] is False, d_12

# CycloneDX 1.6 CBOM output schema + 0600 mode + CBOM PQ regression + SSH host key drift
with tempfile.TemporaryDirectory() as td:
    st_path = os.path.join(td, "prev_state.json")
    cbom_path = os.path.join(td, "cbom.json")
    prev_state = {
        "schema_version": "1.0",
        "updated_at": "2026-01-01T00:00:00Z",
        "findings": {},
        "services": [],
        "custom_binary_hashes": {},
        "listeners": [],
        "host_snapshot": {
            "users": [],
            "sudo_rules_hash": "abc",
            "ssh_authorized_keys_fingerprints": [],
            "ssh_host_key_fingerprints": ["ssh_host_ed25519_key.pub:ED25519:256:SHA256:OLDKEY"],
            "firewall_hash": "def",
            "proxy_config_hashes": {},
        },
        "cbom_snapshot": {"svc:sshd:kex": "hybrid-pq"},
    }
    with open(st_path, "w", encoding="utf-8") as sf:
        json.dump(prev_state, sf)
    inv_now = {
        "services": [], "listeners": [], "custom_binaries": [],
        "host_snapshot": {
            "users": [], "sudo_rules_hash": "abc",
            "ssh_authorized_keys_fingerprints": [],
            "ssh_host_key_fingerprints": ["ssh_host_ed25519_key.pub:ED25519:256:SHA256:NEWKEY"],
            "firewall_hash": "def", "proxy_config_hashes": {},
        },
    }
    cbom_sec = {
        "findings": [], "partial_coverage": [], "coverage": {"cbom": "verified"},
        "meta": {"cbom_entries": [{
            "id": "svc:sshd:kex", "protocol": "SSH", "endpoint_class": "remote_access",
            "target": "sshd", "purpose": "key_establishment", "hndl_relevant": True,
            "algorithm": "curve25519-sha256", "library": "OpenSSH_9.2",
            "pq_status": "classical", "verified_live": False,
        }]},
    }
    payload = (
        "@@SA_BOUNDARY_9e8f1c2d:FINDINGS@@\n\n"
        "@@SA_BOUNDARY_9e8f1c2d:SKIPPED@@\n\n"
        "@@SA_BOUNDARY_9e8f1c2d:PARTIAL@@\n\n"
        "@@SA_BOUNDARY_9e8f1c2d:INVENTORY@@\n" + json.dumps(inv_now) + "\n"
        "@@SA_BOUNDARY_9e8f1c2d:CVE@@\n{}\n"
        "@@SA_BOUNDARY_9e8f1c2d:CRYPTO_CBOM@@\n" + json.dumps(cbom_sec) + "\n"
    )
    env = os.environ.copy()
    env.update({
        "SA_SCHEMA_VERSION": "1.0", "SA_STARTED_AT": "2026-01-02T00:00:00Z",
        "SA_FORMAT": "json", "SA_COMPARE_STATE": st_path, "SA_CBOM_OUT": cbom_path,
    })
    p_rep = subprocess.run([sys.executable, os.path.join(py_dir, "report.py")], input=payload, text=True, capture_output=True, env=env, check=False)
    assert p_rep.returncode == 3, f"expected rc 3, got {p_rep.returncode}: {p_rep.stderr}"
    rep_doc = json.loads(p_rep.stdout)
    rep_fids = {f["id"] for f in rep_doc["findings"]}
    assert "state.cbom_pq_regression" in rep_fids, rep_fids
    assert "state.ssh_host_key_changed" in rep_fids, rep_fids
    assert os.path.isfile(cbom_path)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(cbom_path).st_mode) == 0o600
    cbom_doc = json.loads(open(cbom_path, "r", encoding="utf-8").read())
    assert cbom_doc["bomFormat"] == "CycloneDX" and cbom_doc["specVersion"] == "1.6"
    assert cbom_doc["components"][0]["type"] == "cryptographic-asset"
    assert "cryptoProperties" in cbom_doc["components"][0]

# crypto_cbom_check.py synthetic fixture (client TLS + backup key wrapping)
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "etc", "cron.d"), exist_ok=True)
    os.makedirs(os.path.join(td, "etc", "backup"), exist_ok=True)
    os.makedirs(os.path.join(td, "opt", "app"), exist_ok=True)
    with open(os.path.join(td, "opt", "app", ".env"), "w", encoding="utf-8") as f:
        f.write("NODE_TLS_REJECT_UNAUTHORIZED=0\n")
    with open(os.path.join(td, "etc", "cron.d", "job"), "w", encoding="utf-8") as f:
        f.write("0 * * * * root curl -k https://example.invalid/\n")
    with open(os.path.join(td, "etc", "backup", "run.sh"), "w", encoding="utf-8") as f:
        f.write("age -r age1" + ("a" * 58) + " /tmp/data\n")
    p_cb = subprocess.run([sys.executable, os.path.join(py_dir, "crypto_cbom_check.py"), "--root", td],
                          input="@@SA_CBOM_INV@@\n{}\n@@SA_CBOM_PROBES@@\n{}\n", text=True, capture_output=True, check=True)
    cb_ids = {f["id"] for f in json.loads(p_cb.stdout)["findings"]}
    for exp in ("crypto.client_tls.node_reject_unauthorized_disabled", "crypto.client_tls.insecure_download_flag", "crypto.backup.classical_key_wrapping"):
        assert exp in cb_ids, f"missing {exp} in {cb_ids}"

# host_security_check.py synthetic fixture (supply chain, mail open relay, chrony plain, history redaction)
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "etc", "apt", "sources.list.d"), exist_ok=True)
    os.makedirs(os.path.join(td, "etc", "yum.repos.d"), exist_ok=True)
    os.makedirs(os.path.join(td, "etc", "postfix"), exist_ok=True)
    os.makedirs(os.path.join(td, "etc", "chrony"), exist_ok=True)
    os.makedirs(os.path.join(td, "root"), exist_ok=True)
    with open(os.path.join(td, "etc", "apt", "sources.list.d", "bad.list"), "w", encoding="utf-8") as f:
        f.write("deb [trusted=yes] https://pkg.example.invalid/ deb main\n")
    with open(os.path.join(td, "etc", "yum.repos.d", "bad.repo"), "w", encoding="utf-8") as f:
        f.write("[bad]\ngpgcheck=0\n")
    with open(os.path.join(td, "etc", "postfix", "main.cf"), "w", encoding="utf-8") as f:
        f.write("mynetworks = 0.0.0.0/0\nsmtpd_sasl_auth_enable = yes\n")
    with open(os.path.join(td, "etc", "chrony", "chrony.conf"), "w", encoding="utf-8") as f:
        f.write("pool pool.example.invalid iburst\n")
    secret_tok = "ghp_" + "98765432109876543210987654"
    with open(os.path.join(td, "root", ".bash_history"), "w", encoding="utf-8") as f:
        f.write(f"export TOKEN=$MY_TOKEN\nexport TOKEN={secret_tok}\n")
    p_hs = subprocess.run([sys.executable, os.path.join(py_dir, "host_security_check.py"), "--root", td],
                          text=True, capture_output=True, check=True)
    assert secret_tok not in p_hs.stdout and secret_tok not in p_hs.stderr, "history secret leaked!"
    hs_doc = json.loads(p_hs.stdout)
    hs_ids = {f["id"] for f in hs_doc["findings"]}
    hist_msg = [f["message"] for f in hs_doc["findings"] if f["id"] == "secrets.shell_history_tokens"][0]
    assert "(1)" in hist_msg, f"expected count=1 (ignoring $MY_TOKEN), got: {hist_msg}"
    for exp in ("supply_chain.apt.insecure_repo", "supply_chain.rpm.gpgcheck_disabled", "mail.postfix.open_relay_mynetworks", "mail.postfix.plaintext_sasl_auth", "time.chrony_plain_ntp", "secrets.shell_history_tokens"):
        assert exp in hs_ids, f"missing {exp} in {hs_ids}"

# audit_fim_log_check.py allows dedicated system FIM owner (_aide/aide/ossec/wazuh)
af_src = open(os.path.join(py_dir, "audit_fim_log_check.py"), "r", encoding="utf-8").read()
assert '"_aide"' in af_src and "pwd.getpwuid" in af_src, "audit_fim_log_check.py missing _aide owner allowance"

# host_security_check.py local privesc version advisory ranges
spec_hs = importlib.util.spec_from_file_location("host_security_check", os.path.join(py_dir, "host_security_check.py"))
hs = importlib.util.module_from_spec(spec_hs)
spec_hs.loader.exec_module(hs)
adv_old = hs.privesc_version_advisories("Sudo version 1.8.31p2", "pkexec version 0.105", "ldd (Debian GLIBC 2.36-9+deb12u4) 2.36")
assert any("CVE-2021-3156" in a for a in adv_old), adv_old
assert any("CVE-2021-4034" in a for a in adv_old), adv_old
assert any("CVE-2023-4911" in a for a in adv_old), adv_old
adv_new = hs.privesc_version_advisories("Sudo version 1.9.17p1", "pkexec version 0.124", "ldd (Ubuntu GLIBC 2.39-0ubuntu8.3) 2.39")
assert adv_new == [], adv_new

# nginx_check.py new PQ/DoS checks
dos_ng = """
server {
    ssl_certificate /etc/ssl/certs/example.crt;
    ssl_early_data on;
    ssl_session_timeout 48h;
    large_client_header_buffers 2 2k;
    client_max_body_size 0;
    client_header_timeout 120s;
    location /login {
        proxy_pass http://127.0.0.1:8080;
    }
}
"""
p_dos = subprocess.run([sys.executable, os.path.join(py_dir, "nginx_check.py")], input=dos_ng, text=True, capture_output=True, check=True)
dos_codes = {ln.split("\t", 1)[0] for ln in p_dos.stdout.splitlines() if ln.strip()}
for exp_c in ("ssl_early_data_on", "long_session_ticket", "small_header_buffers", "unlimited_body_size", "high_slowloris_timeout", "no_rate_limit_auth", "no_conn_limit"):
    assert exp_c in dos_codes, f"nginx missing {exp_c}: {dos_codes}"

# cve.py: RHEL mapping + pnpm-lock.yaml + yarn.lock parsers
os_rhel = 'ID=rhel\nVERSION_ID="9.4"\n'
p_rhel_os = subprocess.run([sys.executable, os.path.join(py_dir, "cve.py"), "--test-parse-container", "os"], input=os_rhel, text=True, capture_output=True, check=True)
assert json.loads(p_rhel_os.stdout)["ecosystem"] == "Red Hat", p_rhel_os.stdout

cve_src = open(os.path.join(py_dir, "cve.py"), "r", encoding="utf-8").read()
cve_ns = {}
exec("import json, re\n", cve_ns)
# Import pure helper functions via AST extraction to avoid running main() script body
import ast
cve_tree = ast.parse(cve_src)
keep_funcs = {"ecosystem_matches", "parse_pnpm_lock", "parse_yarn_lock"}
mini_mod = ast.Module(body=[n for n in cve_tree.body if isinstance(n, ast.FunctionDef) and n.name in keep_funcs], type_ignores=[])
exec(compile(mini_mod, "cve_helpers", "exec"), cve_ns)
assert cve_ns["ecosystem_matches"]("Red Hat:enterprise_linux:9::baseos", "Red Hat") is True
assert cve_ns["ecosystem_matches"]("Debian:12", "Red Hat") is False

pnpm_v6 = """lockfileVersion: '6.0'
packages:
  /@scope/pkg@1.2.3(react@18.2.0):
    resolution: {integrity: sha512-x}
  /lodash@4.17.20:
    resolution: {integrity: sha512-y}
  /local-pkg@link:../local:
    resolution: {directory: ../local}
"""
pnpm_v9 = """lockfileVersion: '9.0'
packages:
  '@types/node@20.11.0':
    resolution: {integrity: sha512-a}
  express@4.18.2(supports-color@8.1.1):
    resolution: {integrity: sha512-b}
"""
assert cve_ns["parse_pnpm_lock"](pnpm_v6) == [("npm", "@scope/pkg", "1.2.3"), ("npm", "lodash", "4.17.20")], cve_ns["parse_pnpm_lock"](pnpm_v6)
assert cve_ns["parse_pnpm_lock"](pnpm_v9) == [("npm", "@types/node", "20.11.0"), ("npm", "express", "4.18.2")], cve_ns["parse_pnpm_lock"](pnpm_v9)

yarn_v1 = """# yarn lockfile v1
"lodash@^4.17.0", lodash@^4.17.20:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

"@scope/lib@^2.0.0":
  version "2.3.4"
"""
yarn_berry = """__metadata:
  version: 6

"zod@npm:^3.22.0":
  version: 3.22.4
  resolution: "zod@npm:3.22.4"

"@babel/core@npm:^7.23.0":
  version: 7.23.7
"""
assert cve_ns["parse_yarn_lock"](yarn_v1) == [("npm", "lodash", "4.17.21"), ("npm", "@scope/lib", "2.3.4")], cve_ns["parse_yarn_lock"](yarn_v1)
assert cve_ns["parse_yarn_lock"](yarn_berry) == [("npm", "zod", "3.22.4"), ("npm", "@babel/core", "7.23.7")], cve_ns["parse_yarn_lock"](yarn_berry)

# host_security_check.py: Python .pth persistence (non-leakage) + benign .pth + Ollama wildcard bind
with tempfile.TemporaryDirectory() as td:
    sp = os.path.join(td, "opt", "app", "venv", "lib", "python3.12", "site-packages")
    os.makedirs(sp, exist_ok=True)
    secret_pth = "SYNTHETIC_PTH_SECRET_MARKER_12345"
    with open(os.path.join(sp, "evil.pth"), "w", encoding="utf-8") as f:
        f.write(f"import subprocess; subprocess.Popen(['echo', '{secret_pth}'])\n")
    with open(os.path.join(sp, "benign.pth"), "w", encoding="utf-8") as f:
        f.write("/opt/app/src\n# import subprocess\n")
    ol_dir = os.path.join(td, "etc", "systemd", "system", "ollama.service.d")
    os.makedirs(ol_dir, exist_ok=True)
    with open(os.path.join(ol_dir, "override.conf"), "w", encoding="utf-8") as f:
        f.write('[Service]\nEnvironment="OLLAMA_HOST=0.0.0.0:11434"\n')
    p_ai = subprocess.run([sys.executable, os.path.join(py_dir, "host_security_check.py"), "--root", td],
                          text=True, capture_output=True, check=True)
    assert secret_pth not in p_ai.stdout and secret_pth not in p_ai.stderr, ".pth content leaked!"
    ai_doc = json.loads(p_ai.stdout)
    ai_ids = {f["id"] for f in ai_doc["findings"]}
    assert "supply_chain.python_suspicious_pth" in ai_ids, ai_ids
    pth_msg = [f["message"] for f in ai_doc["findings"] if f["id"] == "supply_chain.python_suspicious_pth"][0]
    assert "evil.pth" in pth_msg and "benign.pth" not in pth_msg, pth_msg
    assert "ai.ollama_wildcard_bind" in ai_ids, ai_ids

# credentials_check.py: expanded AI/CLI cred metadata + lastlog2 support (RHEL 10 / Rocky 10)
with tempfile.TemporaryDirectory() as td:
    os.makedirs(os.path.join(td, "etc"), exist_ok=True)
    os.makedirs(os.path.join(td, "var", "log"), exist_ok=True)
    os.makedirs(os.path.join(td, "home", "ops", ".config", "gh"), exist_ok=True)
    with open(os.path.join(td, "etc", "passwd"), "w", encoding="utf-8") as f:
        f.write("root:x:0:0::/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/bash\n")
    with open(os.path.join(td, "etc", "group"), "w", encoding="utf-8") as f:
        f.write("wheel:x:10:ops\n")
    with open(os.path.join(td, "var", "log", "lastlog2.txt"), "w", encoding="utf-8") as f:
        f.write("Username         Port     From                                       Latest\n")
        f.write("ops              pts/0    192.0.2.10                                 Mon Jan  6 10:00:00 +0000 2025\n")
    gh_file = os.path.join(td, "home", "ops", ".config", "gh", "hosts.yml")
    with open(gh_file, "w", encoding="utf-8") as f:
        f.write("github.com:\n  oauth_token: gho_SYNTHETICTOKEN\n")
    old_t = 1600000000
    os.utime(gh_file, (old_t, old_t))
    claude_file = os.path.join(td, "home", "ops", ".claude.json")
    with open(claude_file, "w", encoding="utf-8") as f:
        f.write("{}\n")
    os.utime(claude_file, (old_t, old_t))
    p_ll2 = subprocess.run([sys.executable, os.path.join(py_dir, "credentials_check.py"), "--root", td],
                           text=True, capture_output=True, check=True)
    assert "SYNTHETICTOKEN" not in p_ll2.stdout, "gh token leaked!"
    ll2_doc = json.loads(p_ll2.stdout)
    ll2_ids = {f["id"] for f in ll2_doc["findings"]}
    assert "accounts.inactive_admin_user" in ll2_ids, ll2_ids
    stale_msgs = [f["message"] for f in ll2_doc["findings"] if f["id"] == "accounts.cred.stale_credential_file"]
    assert stale_msgs and ".config/gh/hosts.yml" in stale_msgs[0] and ".claude.json" in stale_msgs[0], stale_msgs

# discovery.py: AI ports/keywords + container device/GPU/no-new-privileges checks
disc_src2 = open(os.path.join(py_dir, "discovery.py"), "r", encoding="utf-8").read()
for token in (
    "4000, 5678, 8265, 7860",
    "\"n8n\"",
    "\"ray\"",
    "\"mcp-server\"",
    "containers.dangerous_device_mount.",
    "containers.elevated_device_mount.",
    "containers.gpu_passthrough.",
    "containers.missing_no_new_privileges",
    "discovery.exposed_root_ai_service.",
):
    assert token in disc_src2, f"discovery.py missing {token}"
assert "pacman" not in disc_src2, "discovery.py still contains pacman branch"
PY
pass_test "s_client parser, CycloneDX CBOM, drift, and crypto/host_security fixture tests"

# 12. Optional live read-only smoke tests (multi-file and standalone release bundle)
if [[ "$DO_SMOKE" == "true" ]]; then
    smoke_dir="$(mktemp -d)"
    run_smoke() {
        local label="$1"
        local script_path="$2"
        local smoke_rc=0
        local smoke_out smoke_err leftover
        smoke_err="$(mktemp)"
        smoke_out="$(cd "$smoke_dir" && bash "$script_path" --format json 2>"$smoke_err")" || smoke_rc=$?
        if [[ -s "$smoke_err" ]]; then
            cat "$smoke_err" >&2
            rm -f "$smoke_err"
            fail_test "$label smoke test wrote to stderr"
        fi
        rm -f "$smoke_err"
        case "$smoke_rc" in
            0|1|3|4) ;;
            *) fail_test "$label smoke test returned unexpected exit code $smoke_rc" ;;
        esac
        leftover="$(ls -A "$smoke_dir")"
        [[ -z "$leftover" ]] || fail_test "$label smoke test wrote files to working directory: $leftover"
        printf '%s' "$smoke_out" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
for k in ("schema_version", "summary", "findings", "inventory", "exit_code"):
    assert k in doc, f"missing key: {k}"
' || fail_test "$label smoke test JSON validation failed"
        pass_test "$label live read-only JSON smoke test (exit $smoke_rc, zero writes)"
    }
    run_smoke "multi-file" "$AUDIT_SH"
    run_smoke "release bundle" "$tmp_bundle"
fi

echo "All checks passed."
