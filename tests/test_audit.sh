#!/bin/bash
set -euo pipefail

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
    "tests/test_audit.sh",
    ".gitignore",
    ".gitattributes",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
]
files.extend(str(p) for p in sorted(pathlib.Path("skills/server-audit/scripts").rglob("*.sh")))
files.extend(str(p) for p in sorted(pathlib.Path("skills/server-audit/scripts").rglob("*.py")))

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

# 10. nginx_check.py and env_check.py unit tests
python3 - "$SKILL_DIR/py/nginx_check.py" "$SKILL_DIR/py/env_check.py" <<'PY'
import os
import subprocess
import sys
import tempfile

nginx_py, env_py = sys.argv[1], sys.argv[2]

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

with tempfile.TemporaryDirectory() as td:
    env_file = os.path.join(td, ".env")
    with open(env_file, "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "APP_DEBUG=true\n"
            "export NODE_ENV=\"development\"\n"
            "# DEBUG=true\n"
            "DB_PASSWORD=supersecretvalue999\n"
        )
    proc = subprocess.run(
        [sys.executable, env_py, env_file],
        text=True,
        capture_output=True,
        check=True,
    )
    assert "supersecretvalue999" not in proc.stdout, "secret value leaked!"
    assert "DB_PASSWORD" not in proc.stdout, "secret key leaked!"
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 1, f"expected 1 output line, got {lines}"
    path_out, flags_out = lines[0].split("\t", 1)
    assert path_out == env_file
    assert flags_out == "APP_DEBUG=true,NODE_ENV=development", f"unexpected flags: {flags_out}"
PY
pass_test "nginx_check.py and env_check.py unit tests"

# 11. Optional live read-only smoke tests (multi-file and standalone release bundle)
if [[ "$DO_SMOKE" == "true" ]]; then
    smoke_dir="$(mktemp -d)"
    run_smoke() {
        local label="$1"
        local script_path="$2"
        local smoke_rc=0
        local smoke_out leftover
        smoke_out="$(cd "$smoke_dir" && bash "$script_path" --format json)" || smoke_rc=$?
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
