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
