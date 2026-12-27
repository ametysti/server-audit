#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SRC_DIR="$REPO_ROOT/skills/server-audit/scripts"
OUT_PATH="$REPO_ROOT/dist/audit.sh"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --out requires a file path." >&2
                exit 2
            fi
            OUT_PATH="$2"
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: bash scripts/build.sh [--out <path>]

Builds a standalone single-file audit.sh bundle for GitHub Releases from
skills/server-audit/scripts/.

Options:
  --out <path>  Output path (default: dist/audit.sh).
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

MODULES=(
    "core.sh"
    "helpers_py.sh"
    "checks/databases.sh"
    "checks/os_resources.sh"
    "checks/accounts_cron.sh"
    "checks/kernel_mac.sh"
    "checks/vpn_firewall.sh"
    "checks/ssh.sh"
    "checks/network_proxy.sh"
    "checks/apps.sh"
    "checks/containers_logging.sh"
    "report.sh"
)

PY_MODULES=(
    "nginx_check.py"
    "tailscale_parse.py"
    "discovery.py"
    "cve.py"
    "credentials_check.py"
    "audit_fim_log_check.py"
    "backup_rollback_check.py"
    "net_probes.py"
    "crypto_cbom_check.py"
    "host_security_check.py"
    "upstream_check.py"
    "report.py"
)

tmp_out="$(mktemp)"
trap 'rm -f "$tmp_out"' EXIT

{
    printf '#!/bin/bash\n'
    printf '# Standalone release bundle built from skills/server-audit/scripts/ by scripts/build.sh\n'
    printf 'set -euo pipefail\n'

    for mod in "${MODULES[@]}"; do
        mod_path="${SRC_DIR}/${mod}"
        if [[ ! -f "$mod_path" ]]; then
            echo "ERROR: missing module: $mod_path" >&2
            exit 1
        fi
        printf '\n'
        cat "$mod_path"
    done

    printf '\n_EMBEDDED_PY_SRC=""\n'
    printf 'load_embedded_py() {\n'
    printf '    case "$1" in\n'
    for pymod in "${PY_MODULES[@]}"; do
        py_path="${SRC_DIR}/py/${pymod}"
        if [[ ! -f "$py_path" ]]; then
            echo "ERROR: missing Python module: $py_path" >&2
            exit 1
        fi
        printf '        %s)\n' "$pymod"
        printf "            read -r -d '' _EMBEDDED_PY_SRC <<'PY' || true\n"
        cat "$py_path"
        printf 'PY\n'
        printf '            ;;\n'
    done
    printf '        *)\n'
    printf '            echo "ERROR: unknown embedded Python module: $1" >&2\n'
    printf '            return 2\n'
    printf '            ;;\n'
    printf '    esac\n'
    printf '}\n\n'

    cat <<'EOF'
run_py_module() {
    local mod="$1"
    shift
    load_embedded_py "$mod"
    python3 -B -c "$_EMBEDDED_PY_SRC" "$@"
}

run_py_module_timeout() {
    local secs="$1"
    local mod="$2"
    shift 2
    load_embedded_py "$mod"
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 3 "$secs" python3 -B -c "$_EMBEDDED_PY_SRC" "$@"
    else
        python3 -B -c "$_EMBEDDED_PY_SRC" "$@"
    fi
}

parse_cli_args "$@"
run_audit_main
EOF
} > "$tmp_out"

bash -n "$tmp_out"

mkdir -p "$(dirname "$OUT_PATH")"
tmp_dest="$(mktemp "${OUT_PATH}.XXXXXX")"
trap 'rm -f "$tmp_out" "$tmp_dest"' EXIT
cp "$tmp_out" "$tmp_dest"
chmod 0755 "$tmp_dest"
mv -f "$tmp_dest" "$OUT_PATH"
echo "[OK] built standalone bundle: $OUT_PATH"
