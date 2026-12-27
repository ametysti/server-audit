AUDIT_SCHEMA_VERSION="1.0"
AUDIT_STARTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo unknown)"

DO_FIX="false"
CHECK_UPSTREAM="false"
CHECK_CVES="false"
CHECK_KEV_EPSS="false"
ONLY_DB="false"
SKIP_DB="false"
PROBE_ORIGIN=""
PROBE_HTTP_URLS=()
PROBE_DNS_DOMAINS=()
BACKUP_EVIDENCE_FILE=""
VERIFY_BACKUP_ARCHIVE=""
OUTPUT_FORMAT="text"
JSON_OUT=""
MARKDOWN_OUT=""
CBOM_OUT=""
STATE_FILE=""
COMPARE_STATE=""
EXCEPTIONS_FILE=""
CHANGES_ONLY="false"
REMINDER_DAYS="30"
CVE_MAX_PACKAGES="600"
PREFER_FIREWALL=""
PROBE_TLS_LOCAL="false"
PROBE_METADATA="false"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
INFO_COUNT=0
PARTIAL_AUDIT="false"
CURRENT_CATEGORY="general"

FINDING_RECORDS=""
SKIPPED_RECORDS=""
PARTIAL_RECORDS=""
INVENTORY_JSON="{}"
CVE_RESULT_JSON="{}"
CRED_RESULT_JSON="{}"
AUDIT_FIM_RESULT_JSON="{}"
BACKUP_ROLLBACK_RESULT_JSON="{}"
UPSTREAM_RESULT_JSON="{}"
NET_PROBE_RESULT_JSON="{}"
PROVIDER_BOUNDARY_JSON="{}"
CRYPTO_CBOM_RESULT_JSON="{}"
HOST_SEC_RESULT_JSON="{}"
MODULES_META_JSON="{}"
SA_SSH_META=""
SA_WG_SUMMARY=""
SA_PROXY_META=""

usage() {
    cat <<'EOF'
Usage: ./audit.sh [options]

Read-only by default with zero outbound network calls and zero filesystem writes.

Options:
  --fix                         Apply safe, idempotent fixes (never overwrites
                                custom haproxy.cfg, nginx configs, Caddyfile,
                                apache configs, database configs, or firewall
                                rules; never upgrades HAProxy across branches;
                                rolls back sshd changes if sshd -t fails).
  --check-upstream              Query official upstream sites over HTTPS to
                                compare installed HAProxy, Vinyl Cache,
                                node_exporter, and Vaultwarden versions.
  --check-cves                  Query OSV (https://api.osv.dev) with exact
                                installed distro package versions and report
                                unpatched CVEs with service context.
  --check-kev-epss              Opt-in CISA KEV and FIRST EPSS enrichment for
                                --check-cves findings.
  --cve-max-packages <N>        Maximum host packages queried against OSV
                                (default: 600; 0 means unlimited).
  --format <text|json|markdown> Output format written to stdout (default: text).
  --json-out <path>             Write structured JSON report (mode 0600).
  --markdown-out <path>         Write Markdown report (mode 0600).
  --cbom-out <path>             Write CycloneDX 1.6 CBOM JSON (mode 0600).
  --state-file <path>           Load previous state (if present), compute diff,
                                and save updated state (mode 0600).
  --compare-state <path>        Read-only diff against an existing state file
                                (writes nothing).
  --exceptions <path>           JSON file with approved finding exceptions.
  --changes-only                Suppress unchanged previously seen findings in
                                text output and exit-code calculation.
  --reminder-days <N>           Re-alert interval in days for unchanged findings
                                when state is enabled (default: 30).
  --only-db                     Run only exposed DB socket checks and database /
                                data-store audits.
  --skip-db                     Skip database and data-store audits.
  --prefer-firewall <name>      Preferred host firewall manager (nftables,
                                iptables, ufw, or firewalld). Defaults to
                                favoring nftables as guidance.
  --probe-origin <ip-or-host>   Actively test HTTP (80) and HTTPS (443) directly
                                against an origin IP/host. Run from an external
                                non-CDN machine to detect origin bypasses.
  --probe-http <url>            Opt-in scoped HTTP/TLS probe for headers, cert
                                match, and cookie attributes (repeatable).
  --probe-dns <domain>          Opt-in scoped DNS probe for CAA, DNSSEC,
                                dangling CNAME, mail records, and private IP
                                exposure (repeatable).
  --probe-tls-local             Opt-in live openssl s_client TLS/PQ handshake
                                check against local TLS listeners.
  --probe-metadata              Opt-in active HTTP check for link-local cloud
                                metadata reachability (never prints body).
  --backup-evidence <path>      Optional JSON file attesting remote backup age,
                                restore-test results, immutability, and
                                recovery readiness metadata.
  --verify-backup-archive <p>   Opt-in isolated restore verification of a local
                                backup archive in a temporary 0700 directory
                                (never prints contents or modifies production).
  -h, --help                    Show this help text.

Exit codes:
  0  Clean (no unaccepted FAIL/WARN findings and no partial-audit gaps)
  1  FAIL finding(s) present (critical/high issues)
  2  Usage or audit runtime error
  3  Warnings only (no FAIL findings and no partial-audit gaps)
  4  Partial audit (no FAIL findings, but coverage was incomplete)
EOF
}

HAS_PYTHON3="false"
IS_ROOT="false"

parse_cli_args() {
    while [[ $# -gt 0 ]]; do
    case "$1" in
        --fix) DO_FIX="true" ;;
        --check-upstream) CHECK_UPSTREAM="true" ;;
        --check-cves) CHECK_CVES="true" ;;
        --check-kev-epss) CHECK_KEV_EPSS="true" ;;
        --changes-only) CHANGES_ONLY="true" ;;
        --only-db) ONLY_DB="true" ;;
        --skip-db) SKIP_DB="true" ;;
        --format)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --format requires text, json, or markdown." >&2
                exit 2
            fi
            OUTPUT_FORMAT="$2"
            shift
            ;;
        --json-out)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --json-out requires a file path." >&2
                exit 2
            fi
            JSON_OUT="$2"
            shift
            ;;
        --markdown-out)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --markdown-out requires a file path." >&2
                exit 2
            fi
            MARKDOWN_OUT="$2"
            shift
            ;;
        --cbom-out)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --cbom-out requires a file path." >&2
                exit 2
            fi
            CBOM_OUT="$2"
            shift
            ;;
        --probe-tls-local) PROBE_TLS_LOCAL="true" ;;
        --probe-metadata) PROBE_METADATA="true" ;;
        --state-file)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --state-file requires a file path." >&2
                exit 2
            fi
            STATE_FILE="$2"
            shift
            ;;
        --compare-state)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --compare-state requires a file path." >&2
                exit 2
            fi
            COMPARE_STATE="$2"
            shift
            ;;
        --exceptions)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --exceptions requires a file path." >&2
                exit 2
            fi
            EXCEPTIONS_FILE="$2"
            shift
            ;;
        --reminder-days)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --reminder-days requires a non-negative integer." >&2
                exit 2
            fi
            REMINDER_DAYS="$2"
            shift
            ;;
        --cve-max-packages)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --cve-max-packages requires a non-negative integer." >&2
                exit 2
            fi
            CVE_MAX_PACKAGES="$2"
            shift
            ;;
        --probe-origin)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --probe-origin requires an IP or hostname." >&2
                exit 2
            fi
            PROBE_ORIGIN="$2"
            shift
            ;;
        --probe-http)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --probe-http requires an http:// or https:// URL." >&2
                exit 2
            fi
            PROBE_HTTP_URLS+=("$2")
            shift
            ;;
        --probe-dns)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --probe-dns requires a domain name." >&2
                exit 2
            fi
            PROBE_DNS_DOMAINS+=("$2")
            shift
            ;;
        --backup-evidence)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --backup-evidence requires a file path." >&2
                exit 2
            fi
            BACKUP_EVIDENCE_FILE="$2"
            shift
            ;;
        --verify-backup-archive)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --verify-backup-archive requires a file path." >&2
                exit 2
            fi
            VERIFY_BACKUP_ARCHIVE="$2"
            shift
            ;;
        --prefer-firewall)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "ERROR: --prefer-firewall requires nftables, iptables, ufw, or firewalld." >&2
                exit 2
            fi
            PREFER_FIREWALL="$2"
            shift
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

case "$OUTPUT_FORMAT" in
    text|json|markdown) ;;
    *)
        echo "ERROR: Invalid --format '$OUTPUT_FORMAT' (expected text, json, or markdown)." >&2
        exit 2
        ;;
esac

if [[ ! "$REMINDER_DAYS" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --reminder-days must be a non-negative integer." >&2
    exit 2
fi

if [[ ! "$CVE_MAX_PACKAGES" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --cve-max-packages must be a non-negative integer." >&2
    exit 2
fi

if [[ -n "$PREFER_FIREWALL" ]]; then
    case "$PREFER_FIREWALL" in
        nftables|iptables|ufw|firewalld) ;;
        *)
            echo "ERROR: Invalid --prefer-firewall '$PREFER_FIREWALL' (expected nftables, iptables, ufw, or firewalld)." >&2
            exit 2
            ;;
    esac
fi

if [[ "$ONLY_DB" == "true" && "$SKIP_DB" == "true" ]]; then
    echo "ERROR: --only-db and --skip-db cannot be used together." >&2
    exit 2
fi

if [[ -n "$STATE_FILE" && -n "$COMPARE_STATE" ]]; then
    echo "ERROR: --state-file and --compare-state cannot be used together." >&2
    exit 2
fi

if [[ -n "$COMPARE_STATE" && ! -r "$COMPARE_STATE" ]]; then
    echo "ERROR: --compare-state file does not exist or is unreadable: $COMPARE_STATE" >&2
    exit 2
fi

if [[ -n "$EXCEPTIONS_FILE" && ! -r "$EXCEPTIONS_FILE" ]]; then
    echo "ERROR: --exceptions file does not exist or is unreadable: $EXCEPTIONS_FILE" >&2
    exit 2
fi

if [[ "${#PROBE_HTTP_URLS[@]}" -gt 0 ]]; then
    for _pu in "${PROBE_HTTP_URLS[@]}"; do
        case "$_pu" in
            http://*|https://*) ;;
            *)
                echo "ERROR: --probe-http URL must start with http:// or https://: $_pu" >&2
                exit 2
                ;;
        esac
    done
fi

if [[ "${#PROBE_DNS_DOMAINS[@]}" -gt 0 ]]; then
    for _pd in "${PROBE_DNS_DOMAINS[@]}"; do
        if [[ -z "$_pd" || "$_pd" =~ [[:space:]] || ! "$_pd" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "ERROR: --probe-dns domain is invalid: $_pd" >&2
            exit 2
        fi
    done
fi

if [[ -n "$BACKUP_EVIDENCE_FILE" && ! -r "$BACKUP_EVIDENCE_FILE" ]]; then
    echo "ERROR: --backup-evidence file does not exist or is unreadable: $BACKUP_EVIDENCE_FILE" >&2
    exit 2
fi

if [[ -n "$VERIFY_BACKUP_ARCHIVE" && ( ! -f "$VERIFY_BACKUP_ARCHIVE" || ! -r "$VERIFY_BACKUP_ARCHIVE" ) ]]; then
    echo "ERROR: --verify-backup-archive file does not exist, is not a regular file, or is unreadable: $VERIFY_BACKUP_ARCHIVE" >&2
    exit 2
fi

    has_python3() {
        command -v python3 >/dev/null 2>&1 || return 1
        python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' >/dev/null 2>&1
    }

    HAS_PYTHON3="false"
    if has_python3; then
        HAS_PYTHON3="true"
    fi

    if [[ "$HAS_PYTHON3" != "true" ]]; then
        if [[ "$OUTPUT_FORMAT" != "text" || -n "$JSON_OUT" || -n "$MARKDOWN_OUT" || -n "$CBOM_OUT" || -n "$STATE_FILE" || -n "$COMPARE_STATE" || -n "$EXCEPTIONS_FILE" || "$CHANGES_ONLY" == "true" || "$CHECK_CVES" == "true" || "${#PROBE_HTTP_URLS[@]}" -gt 0 || "${#PROBE_DNS_DOMAINS[@]}" -gt 0 || "$PROBE_TLS_LOCAL" == "true" || "$PROBE_METADATA" == "true" || -n "$BACKUP_EVIDENCE_FILE" || -n "$VERIFY_BACKUP_ARCHIVE" ]]; then
            echo "ERROR: python3 (3.7+) is required for --format json/markdown, --json-out, --markdown-out, --cbom-out, --state-file, --compare-state, --exceptions, --changes-only, --check-cves, --probe-http, --probe-dns, --probe-tls-local, --probe-metadata, --backup-evidence, and --verify-backup-archive." >&2
            exit 2
        fi
    fi

    IS_ROOT="false"
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        IS_ROOT="true"
    fi

    if [[ "$DO_FIX" == "true" && "$IS_ROOT" != "true" ]]; then
        echo "ERROR: --fix requires root privileges." >&2
        exit 2
    fi
}

run_py_module() {
    local mod="$1"
    shift
    python3 -B "$SCRIPT_DIR/py/${mod}" "$@"
}

run_py_module_timeout() {
    local secs="$1"
    local mod="$2"
    shift 2
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 3 "$secs" python3 -B "$SCRIPT_DIR/py/${mod}" "$@"
    else
        python3 -B "$SCRIPT_DIR/py/${mod}" "$@"
    fi
}

perm_has_any() {
    local path="$1" mask="$2" mode
    mode="$(stat -c '%a' "$path" 2>/dev/null || true)"
    [[ "$mode" =~ ^[0-7]+$ ]] || return 1
    [[ "$((8#${mode} & 8#${mask}))" -ne 0 ]]
}

sanitize_tsv() {
    local val="${1:-}"
    val="${val//$'\t'/ }"
    val="${val//$'\r'/ }"
    val="${val//$'\n'/ }"
    printf '%s' "$val"
}

set_category() {
    CURRENT_CATEGORY="${1:-general}"
}

record_skipped() {
    local chk reason
    chk="$(sanitize_tsv "${1:-unknown}")"
    reason="$(sanitize_tsv "${2:-unknown}")"
    SKIPPED_RECORDS+="${chk}"$'\t'"${reason}"$'\n'
}

record_partial() {
    local area reason detail
    PARTIAL_AUDIT="true"
    area="$(sanitize_tsv "${1:-unknown}")"
    reason="$(sanitize_tsv "${2:-unknown}")"
    detail="$(sanitize_tsv "${3:-}")"
    PARTIAL_RECORDS+="${area}"$'\t'"${reason}"$'\t'"${detail}"$'\n'
}

emit_finding() {
    local level="$1" msg="$2" fid="${3:-}" target="${4:-}" rec="${5:-}" fixability="${6:-unknown}" approval="${7:-false}" evidence="${8:-}" risk="${9:-}"
    case "$level" in
        PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
        FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
        INFO) INFO_COUNT=$((INFO_COUNT + 1)) ;;
    esac
    if [[ "$HAS_PYTHON3" == "true" ]]; then
        local s_id s_cat s_tgt s_msg s_ev s_risk s_rec s_fix s_app
        s_id="$(sanitize_tsv "$fid")"
        s_cat="$(sanitize_tsv "$CURRENT_CATEGORY")"
        s_tgt="$(sanitize_tsv "$target")"
        s_msg="$(sanitize_tsv "$msg")"
        s_ev="$(sanitize_tsv "$evidence")"
        s_risk="$(sanitize_tsv "$risk")"
        s_rec="$(sanitize_tsv "$rec")"
        s_fix="$(sanitize_tsv "$fixability")"
        s_app="$(sanitize_tsv "$approval")"
        FINDING_RECORDS+="${level}"$'\t'"${s_id}"$'\t'"${s_cat}"$'\t'"${s_tgt}"$'\t'"${s_msg}"$'\t'"${s_ev}"$'\t'"${s_risk}"$'\t'"${s_rec}"$'\t'"${s_fix}"$'\t'"${s_app}"$'\n'
    else
        echo "[${level}] ${msg}"
    fi
}

pass() { emit_finding "PASS" "$@"; }
warn() { emit_finding "WARN" "$@"; }
fail() { emit_finding "FAIL" "$@"; }
info() { emit_finding "INFO" "$@"; }

run_probe_origin() {
    set_category "origin_probe"
    local target="$1"
    if ! command -v curl >/dev/null 2>&1; then
        fail "curl is required for --probe-origin" "origin_probe.missing_curl" "$target" "Install curl to run direct-origin bypass probes" "manual" "true"
        record_skipped "origin_probe" "curl not installed"
        record_partial "origin_probe" "missing_tool" "curl is required for --probe-origin"
        return 0
    fi
    if command -v ip >/dev/null 2>&1; then
        local local_ips
        local_ips="$(ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true)"
        if grep -qxF "$target" <<< "$local_ips"; then
            warn "Target $target matches a local host IP; run --probe-origin from an external non-CDN machine for an accurate test" "origin_probe.local_target" "$target"
        fi
    fi

    local url_host="$target"
    if [[ "$target" == *:* && "$target" != \[*\] ]]; then
        url_host="[$target]"
    fi

    local scheme port rc code
    for pair in "http:80" "https:443"; do
        scheme="${pair%%:*}"
        port="${pair#*:}"
        rc=0
        if [[ "$scheme" == "https" ]]; then
            code="$(curl -sSk --max-time 5 -o /dev/null -w '%{http_code}' "https://${url_host}:${port}/" 2>/dev/null)" || rc=$?
        else
            code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://${url_host}:${port}/" 2>/dev/null)" || rc=$?
        fi
        if [[ "$rc" -ne 0 || -z "$code" || "$code" == "000" ]]; then
            pass "Direct origin ${scheme} (port ${port}) blocked/unreachable from this non-CDN host" "origin_probe.${scheme}_blocked" "${target}:${port}"
        elif [[ "$code" == "403" || "$code" == "421" || "$code" == "444" ]]; then
            pass "Direct origin ${scheme} (port ${port}) explicitly rejected (HTTP ${code})" "origin_probe.${scheme}_rejected" "${target}:${port}"
        else
            fail "Direct-to-origin bypass on ${scheme} (port ${port}): received HTTP ${code} from non-CDN host" "origin_probe.${scheme}_bypass" "${target}:${port}" "Restrict host firewall ports 80/443 strictly to CDN source IP ranges" "manual" "true"
        fi
    done
}

# Helpers
has_go_pq() {
    # Go 1.24+ enables X25519MLKEM768 hybrid PQ TLS by default
    local gv="$1"
    local major minor
    if [[ "$gv" =~ ^go([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        if [[ "$major" -gt 1 ]] || [[ "$major" -eq 1 && "$minor" -ge 24 ]]; then
            return 0
        fi
    fi
    return 1
}

is_openssl_35_plus() {
    local ov="$1"
    local major minor
    if [[ "$ov" =~ ([0-9]+)\.([0-9]+)\. ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        if [[ "$major" -gt 3 ]] || [[ "$major" -eq 3 && "$minor" -ge 5 ]]; then
            return 0
        fi
    fi
    return 1
}

is_tailscale_pq_capable() {
    # Tailscale 1.106+ enables native ML-KEM-768 + X25519 hybrid-pq handshakes by default
    local tv="$1"
    local major minor
    if [[ "$tv" =~ ^v?([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        if [[ "$major" -gt 1 ]] || [[ "$major" -eq 1 && "$minor" -ge 106 ]]; then
            return 0
        fi
    fi
    return 1
}

svc_is_active() {
    local svc="$1"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet "$svc" 2>/dev/null && return 0
        return 1
    elif command -v rc-service >/dev/null 2>&1; then
        local rc_out
        rc_out="$(rc-service "$svc" status 2>/dev/null || true)"
        grep -qiE '\b(started|running)\b' <<< "$rc_out" && return 0
        return 1
    fi
    return 1
}

svc_is_enabled() {
    local svc="$1"
    if command -v systemctl >/dev/null 2>&1; then
        local en_state
        en_state="$(systemctl is-enabled "$svc" 2>/dev/null || true)"
        case "$en_state" in
            enabled|enabled-runtime|alias|static) return 0 ;;
        esac
        return 1
    elif command -v rc-update >/dev/null 2>&1; then
        local rcu_out
        rcu_out="$(rc-update show 2>/dev/null || true)"
        grep -qE "^[[:space:]]*${svc}[[:space:]]*\|" <<< "$rcu_out" && return 0
        return 1
    fi
    return 1
}

check_exposed_port() {
    local out="$1" port="$2" label="$3" sev="$4"
    if grep -qE "(0\.0\.0\.0|\[::\]|\*):${port}[[:space:]]" <<< "$out"; then
        if [[ "$sev" == "fail" ]]; then
            fail "$label is listening on a wildcard address (port $port)"
        elif [[ "$sev" == "warn" ]]; then
            warn "$label is listening on a wildcard address (port $port)"
        else
            info "$label is listening on a wildcard address (port $port; guarded by firewall)"
        fi
    fi
}

run_db_socket_checks() {
    local ss_out="$1"
    check_exposed_port "$ss_out" 3306 "MySQL/MariaDB" "warn"
    check_exposed_port "$ss_out" 5432 "PostgreSQL" "warn"
    check_exposed_port "$ss_out" 6379 "Redis/Valkey/Dragonfly" "warn"
    check_exposed_port "$ss_out" 27017 "MongoDB" "warn"
    check_exposed_port "$ss_out" 8123 "ClickHouse HTTP" "warn"
    check_exposed_port "$ss_out" 9000 "ClickHouse native" "warn"
    check_exposed_port "$ss_out" 9200 "Elasticsearch/OpenSearch" "warn"
    check_exposed_port "$ss_out" 5672 "RabbitMQ AMQP" "warn"
    check_exposed_port "$ss_out" 15672 "RabbitMQ management" "warn"
    check_exposed_port "$ss_out" 2379 "etcd" "warn"
    check_exposed_port "$ss_out" 4222 "NATS" "warn"
    if grep -qE '^udp[[:space:]].*(0\.0\.0\.0|\[::\]|\*):11211[[:space:]]' <<< "$ss_out"; then
        fail "Memcached UDP is listening on a wildcard address (port 11211, amplification risk)"
    else
        check_exposed_port "$ss_out" 11211 "Memcached TCP" "warn"
    fi
}

add_unique_file() {
    local -n _arr="$1"
    local _candidate="$2"
    [[ -f "$_candidate" ]] || return 0
    local _x
    for _x in "${_arr[@]}"; do
        [[ "$_x" == "$_candidate" ]] && return 0
    done
    _arr+=("$_candidate")
}

detect_host_os_and_openssl() {
    OS_PRETTY="unknown"
    KERNEL_VER="$(uname -r 2>/dev/null || echo unknown)"
    ARCH_VAL="$(uname -m 2>/dev/null || echo unknown)"
    OS_ID="unknown"
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_PRETTY="${PRETTY_NAME:-unknown}"
    fi

    # Probe OpenSSL PQ capability early (used by --only-db and full modes)
    OPENSSL_VER=""
    HAS_OSSL_PQ="false"
    if command -v openssl >/dev/null 2>&1; then
        OPENSSL_VER="$(openssl version 2>/dev/null | head -n 1 || true)"
        OSSL_KEMS="$(openssl list -kem-algorithms 2>/dev/null || true)"
        if grep -qi 'X25519MLKEM768' <<< "$OSSL_KEMS"; then
            HAS_OSSL_PQ="true"
        fi
    fi
}
