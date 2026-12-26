#!/bin/bash
set -euo pipefail

AUDIT_SCHEMA_VERSION="1.0"
AUDIT_STARTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo unknown)"

DO_FIX="false"
CHECK_UPSTREAM="false"
CHECK_CVES="false"
CHECK_KEV_EPSS="false"
ONLY_DB="false"
SKIP_DB="false"
PROBE_ORIGIN=""
OUTPUT_FORMAT="text"
JSON_OUT=""
MARKDOWN_OUT=""
STATE_FILE=""
COMPARE_STATE=""
EXCEPTIONS_FILE=""
CHANGES_ONLY="false"
REMINDER_DAYS="30"
CVE_MAX_PACKAGES="600"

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
                                compare installed HAProxy, Vinyl Cache, and
                                node_exporter versions.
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
  --probe-origin <ip-or-host>   Actively test HTTP (80) and HTTPS (443) directly
                                against an origin IP/host. Run from an external
                                non-CDN machine to detect origin bypasses.
  -h, --help                    Show this help text.

Exit codes:
  0  Clean (no unaccepted FAIL/WARN findings and no partial-audit gaps)
  1  FAIL finding(s) present (critical/high issues)
  2  Usage or audit runtime error
  3  Warnings only (no FAIL findings and no partial-audit gaps)
  4  Partial audit (no FAIL findings, but coverage was incomplete)
EOF
}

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

has_python3() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)' >/dev/null 2>&1
}

HAS_PYTHON3="false"
if has_python3; then
    HAS_PYTHON3="true"
fi

if [[ "$HAS_PYTHON3" != "true" ]]; then
    if [[ "$OUTPUT_FORMAT" != "text" || -n "$JSON_OUT" || -n "$MARKDOWN_OUT" || -n "$STATE_FILE" || -n "$COMPARE_STATE" || -n "$EXCEPTIONS_FILE" || "$CHANGES_ONLY" == "true" || "$CHECK_CVES" == "true" ]]; then
        echo "ERROR: python3 (3.7+) is required for --format json/markdown, --json-out, --markdown-out, --state-file, --compare-state, --exceptions, --changes-only, and --check-cves." >&2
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

discover_containers_and_services_fallback() {
    set_category "discovery"
    record_skipped "structured_discovery" "python3 (3.7+) not installed"
    record_partial "discovery" "missing_tool" "python3 not installed; using minimal bash discovery fallback"
    local cname cimage cports cpriv

    # Docker containers (never read Config.Env)
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
        local dk_ps
        dk_ps="$(docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null || true)"
        if [[ -n "$dk_ps" ]]; then
            while IFS=$'\t' read -r cname cimage cports; do
                [[ -z "$cname" ]] && continue
                info "Container (docker/root): ${cname} | image=${cimage} | ports=${cports:-none}"
                cpriv="$(docker inspect -f '{{.HostConfig.Privileged}}' "$cname" 2>/dev/null || echo false)"
                if [[ "$cpriv" == "true" ]]; then
                    warn "Container (docker) ${cname} runs privileged"
                fi
                if grep -qE '(0\.0\.0\.0|\[::\]|:::):(3306|5432|6379|27017|8123|9000|9200|11211|2379|5672|15672)->' <<< "${cports:-}"; then
                    warn "Container (docker) ${cname} publishes DB/broker port on wildcard address (bind to 127.0.0.1)"
                fi
            done <<< "$dk_ps"
        fi
    fi

    # Podman containers (root and rootless users; never read Config.Env)
    if command -v podman >/dev/null 2>&1; then
        local pm_ps
        pm_ps="$(podman ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null || true)"
        if [[ -n "$pm_ps" ]]; then
            while IFS=$'\t' read -r cname cimage cports; do
                [[ -z "$cname" ]] && continue
                info "Container (podman/root): ${cname} | image=${cimage} | ports=${cports:-none}"
                cpriv="$(podman inspect -f '{{.HostConfig.Privileged}}' "$cname" 2>/dev/null || echo false)"
                if [[ "$cpriv" == "true" ]]; then
                    warn "Container (podman/root) ${cname} runs privileged"
                fi
                if grep -qE '(0\.0\.0\.0|\[::\]|:::):(3306|5432|6379|27017|8123|9000|9200|11211|2379|5672|15672)->' <<< "${cports:-}"; then
                    warn "Container (podman/root) ${cname} publishes DB/broker port on wildcard address (bind to 127.0.0.1)"
                fi
            done <<< "$pm_ps"
        fi

        if [[ "$IS_ROOT" == "true" ]] && command -v runuser >/dev/null 2>&1; then
            local udir uid uname
            for udir in /run/user/*; do
                [[ -d "$udir" ]] || continue
                uid="${udir##*/}"
                [[ "$uid" =~ ^[0-9]+$ && "$uid" -gt 0 ]] || continue
                uname="$(id -nu "$uid" 2>/dev/null || true)"
                [[ -n "$uname" ]] || continue
                pm_ps="$(cd / && runuser -u "$uname" -- env HOME="$(eval echo "~${uname}")" XDG_RUNTIME_DIR="$udir" DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" podman ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null || true)"
                if [[ -n "$pm_ps" ]]; then
                    while IFS=$'\t' read -r cname cimage cports; do
                        [[ -z "$cname" ]] && continue
                        info "Container (podman/${uname}): ${cname} | image=${cimage} | ports=${cports:-none}"
                        cpriv="$(cd / && runuser -u "$uname" -- env HOME="$(eval echo "~${uname}")" XDG_RUNTIME_DIR="$udir" DBUS_SESSION_BUS_ADDRESS="unix:path=${udir}/bus" podman inspect -f '{{.HostConfig.Privileged}}' "$cname" 2>/dev/null || echo false)"
                        if [[ "$cpriv" == "true" ]]; then
                            warn "Container (podman/${uname}) ${cname} runs privileged"
                        fi
                        if grep -qE '(0\.0\.0\.0|\[::\]|:::):(3306|5432|6379|27017|8123|9000|9200|11211|2379|5672|15672)->' <<< "${cports:-}"; then
                            warn "Container (podman/${uname}) ${cname} publishes DB/broker port on wildcard address (bind to 127.0.0.1)"
                        fi
                    done <<< "$pm_ps"
                fi
            done
        fi
    fi

    if [[ -d /usr/local/bin ]]; then
        local custom_bins bpath bhash
        custom_bins="$(find /usr/local/bin -maxdepth 1 -type f -executable 2>/dev/null | sort || true)"
        while IFS= read -r bpath; do
            [[ -z "$bpath" ]] && continue
            if command -v sha256sum >/dev/null 2>&1; then
                bhash="$(sha256sum "$bpath" 2>/dev/null | awk '{print $1}' || echo unknown)"
                info "Custom binary: ${bpath} sha256=${bhash}"
            else
                info "Custom binary: ${bpath}"
            fi
        done <<< "$custom_bins"
    fi

    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners="$(ss -tulnp 2>/dev/null | sed '1d' | awk '{print $1, $5, $7}' | sed 's/users:(("\([^"]*\)".*/\1/' | awk '{print $1":"$2"("($3?$3:"?")")"}' | sort -u | paste -sd' ' - || true)"
        if [[ -n "$listeners" ]]; then
            info "TCP/UDP listeners: $listeners"
        fi
    fi
}

discover_service_inventory() {
    set_category "discovery"
    if [[ "$HAS_PYTHON3" != "true" ]]; then
        discover_containers_and_services_fallback
        INVENTORY_JSON="{}"
        return 0
    fi

    local py_disc
    read -r -d '' py_disc <<'PY' || true
import datetime
import glob
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys

IS_ROOT = os.environ.get("SA_IS_ROOT", "false") == "true"
SSH_TAILSCALE_ONLY = os.environ.get("SA_SSH_TAILSCALE_ONLY", "false") == "true"
FW_DEFAULT_DROP = os.environ.get("SA_FW_DEFAULT_DROP", "false") == "true"
FW_CDN_RESTRICTED = os.environ.get("SA_FW_CDN_RESTRICTED", "false") == "true"
HAS_TAILSCALE = os.environ.get("SA_HAS_TAILSCALE", "false") == "true"
HAS_VPN = os.environ.get("SA_HAS_VPN", "false") == "true"
DB_BROKER_PORTS = {3306, 5432, 6379, 27017, 8123, 9000, 9200, 11211, 2379, 5672, 15672, 4222}
AI_AGENT_PORTS = {11434, 6333, 6334, 19530, 8188, 8888}
RUNTIME_SOCKET_SUFFIXES = ("/docker.sock", "/podman.sock", "/containerd.sock")
SENSITIVE_HOST_MOUNTS = {"/", "/etc", "/root", "/proc", "/sys", "/var/lib/docker", "/var/lib/containers", "/boot", "/usr"}
CRITICAL_CAPS = {"ALL", "SYS_MODULE"}
WARN_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH", "SYS_RAWIO"}

SECRET_KEY_RE = re.compile(r"(secret|token|passw|passwd|pwd|api[_-]?key|private[_-]?key|auth|cred|dsn|connection[_-]?string|cookie|session)", re.I)
FLAG_SECRET_RE = re.compile(r"(--?(?:password|passwd|pass|token|secret|api[-_]?key|auth[-_]?token|private[-_]?key|access[-_]?key|dsn|requirepass|admin[-_]?pass)[= ])(\S+)", re.I)
URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)

OCI_LABEL_PREFIXES = (
    "org.opencontainers.image.",
    "org.label-schema.",
    "com.docker.compose.",
    "io.containers.autoupdate",
    "PODMAN_SYSTEMD_UNIT",
)

def run_cmd(cmd, timeout=10, env=None, cwd=None):
    try:
        r = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
            check=False,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 127, "", "unavailable_or_timeout"

def sanitize_text(s):
    if not s:
        return ""
    s = PEM_RE.sub("[REDACTED_PRIVATE_KEY]", str(s))
    s = URL_CRED_RE.sub(r"\1[REDACTED]@", s)
    s = FLAG_SECRET_RE.sub(r"\1[REDACTED]", s)
    return s.strip()

def sanitize_exec(cmd_str):
    if not cmd_str:
        return "unknown"
    s = sanitize_text(cmd_str)
    toks = s.split()
    out = []
    skip_next = False
    for tok in toks[:16]:
        if skip_next:
            out.append("[REDACTED]")
            skip_next = False
            continue
        if re.match(r"^--?(?:password|passwd|pass|token|secret|api[-_]?key|auth[-_]?token|private[-_]?key|access[-_]?key|dsn|requirepass)$", tok, re.I):
            out.append(tok)
            skip_next = True
            continue
        if "=" in tok and SECRET_KEY_RE.search(tok.split("=", 1)[0]):
            k = tok.split("=", 1)[0]
            out.append(k + "=[REDACTED]")
            continue
        out.append(tok)
    if len(toks) > 16:
        out.append("...")
    return " ".join(out)

def sha256_file(path, max_bytes=200 * 1024 * 1024):
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return "unknown"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unknown"

def safe_read_text(path, limit=262144):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""

def classify_bind(bind_addr):
    b = (bind_addr or "").strip()
    if b.startswith("[") and b.endswith("]"):
        b = b[1:-1]
    if "%" in b:
        b = b.split("%", 1)[0]
    if b in ("", "*", "0.0.0.0", "::", ":::"):
        return "wildcard"
    try:
        ip = ipaddress.ip_address(b)
        if ip.is_loopback:
            return "localhost_only"
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return "vpn_private_overlay_only"
        if ip.version == 6 and ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
            return "vpn_private_overlay_only"
        if ip.is_private or ip.is_link_local:
            return "private_interface"
        return "public_ip"
    except ValueError:
        return "unknown"

def infer_category(name, image="", exe="", labels=None, unit_desc=""):
    text = " ".join([name or "", image or "", exe or "", unit_desc or ""]).lower()
    if labels:
        text += " " + " ".join(str(v) for v in labels.values()).lower()
    rules = [
        ("identity_secret_service", ("keycloak", "authentik", "authelia", "ldap", "slapd", "freeipa", "vault", "bitwarden", "password", "passbolt", "oauth", "oidc", "sso", "step-ca", "identity", "secret")),
        ("database_datastore", ("postgres", "mysql", "mariadb", "redis", "valkey", "dragonfly", "mongo", "clickhouse", "elasticsearch", "opensearch", "memcached", "sqlite", "etcd", "rabbitmq", "nats", "kafka", "influx", "timescale", "cockroach", "cassandra")),
        ("reverse_proxy_web_cache", ("haproxy", "nginx", "caddy", "traefik", "apache", "httpd", "envoy", "vinyl", "varnish", "squid", "lighttpd", "angie", "openresty")),
        ("vpn_private_overlay", ("tailscale", "wireguard", "wg-quick", "headscale", "openvpn", "nebula", "zerotier", "netbird")),
        ("remote_access", ("sshd", "openssh", "xrdp", "vnc", "guacamole", "mosh", "dropbear", "cockpit")),
        ("container_runtime", ("dockerd", "containerd", "podman", "cri-o", "crio", "runc", "kubelet")),
        ("monitoring_logging", ("prometheus", "node_exporter", "grafana", "loki", "promtail", "alloy", "telegraf", "collectd", "zabbix", "fluent", "rsyslog", "syslog", "journald", "auditd", "vector", "datadog", "netdata", "otel", "exporter", "uptime", "alertmanager")),
        ("backup_agent", ("restic", "borg", "rclone", "kopia", "duplicity", "bacula", "barman", "wal-g", "velero", "backup")),
        ("ai_ml_service", ("ollama", "vllm", "litellm", "open-webui", "openwebui", "comfyui", "jupyter", "qdrant", "milvus", "chromadb", "weaviate", "llama-server", "llamacpp", "text-generation", "mcp")),
    ]
    for cat, words in rules:
        for w in words:
            if len(w) <= 4:
                pat = rf"(?:^|[^a-z0-9]){re.escape(w)}(?:[^a-z0-9]|$)"
            else:
                pat = rf"(?:^|[^a-z0-9]){re.escape(w)}"
            if re.search(pat, text):
                return cat, f"keyword_match:{w}"
    return "unknown", ""

def slugify(s):
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", (s or "").strip().lower()).strip("-")
    return s[:80] or "unknown"

def uid_to_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (ValueError, KeyError):
        return str(uid)

def gid_to_name(gid):
    try:
        return grp.getgrgid(int(gid)).gr_name
    except (ValueError, KeyError):
        return str(gid)

def parse_port_spec(addr_port):
    s = (addr_port or "").strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", s)
        if m:
            host, p = m.group(1), m.group(2)
            return "ipv6", host, int(p) if p.isdigit() else None
    elif ":" in s:
        host, p = s.rsplit(":", 1)
        fam = "ipv6" if ":" in host else "ipv4"
        return fam, host, int(p) if p.isdigit() else None
    return "unknown", s, None

def read_proc_meta(pid):
    meta = {"exe": "unknown", "user": "unknown", "cap_eff": "unknown", "no_new_privs": "unknown", "unit": "", "container_id": ""}
    if not pid or pid <= 0:
        return meta
    pdir = f"/proc/{pid}"
    if not os.path.isdir(pdir):
        return meta
    try:
        meta["exe"] = os.readlink(os.path.join(pdir, "exe")).replace(" (deleted)", "")
    except OSError:
        pass
    st = safe_read_text(os.path.join(pdir, "status"), 8192)
    for line in st.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                meta["user"] = uid_to_name(parts[1])
        elif line.startswith("CapEff:"):
            meta["cap_eff"] = line.split(":", 1)[1].strip()
        elif line.startswith("NoNewPrivs:"):
            v = line.split(":", 1)[1].strip()
            meta["no_new_privs"] = "true" if v == "1" else ("false" if v == "0" else v)
    cg = safe_read_text(os.path.join(pdir, "cgroup"), 4096)
    unit_matches = re.findall(r"/([A-Za-z0-9@._:-]+\.service)(?=/|$|\s)", cg)
    if unit_matches:
        meta["unit"] = unit_matches[-1]
    m_ct = re.search(r"(?:docker-|libpod-payload-|libpod-|cri-containerd-|/docker/)([0-9a-f]{12,64})", cg)
    if m_ct:
        meta["container_id"] = m_ct.group(1)
    return meta

partial_coverage = []
findings = []

def add_partial(area, reason, detail=""):
    partial_coverage.append({"area": area, "reason": reason, "detail": sanitize_text(detail)})

def add_finding(level, fid, category, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=False):
    findings.append({
        "level": level,
        "id": fid,
        "category": category,
        "target": target,
        "message": sanitize_text(message),
        "evidence": sanitize_text(evidence),
        "risk": sanitize_text(risk),
        "recommendation": sanitize_text(recommendation),
        "fixability": fixability,
        "approval_required": bool(approval_required),
    })

# 1. Listeners (TCP & UDP, IPv4 & IPv6)
listeners = []
proc_cache = {}
if shutil.which("ss"):
    rc, ss_out, _ = run_cmd(["ss", "-tulnp"], timeout=10)
    if rc != 0 or not ss_out.strip():
        rc, ss_out, _ = run_cmd(["ss", "-tunlp"], timeout=10)
    for line in ss_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        local_col = parts[4]
        fam, bind, port = parse_port_spec(local_col)
        if port is None:
            continue
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""
        pids = []
        pnames = []
        for m in re.finditer(r'\("([^"]+)",pid=(\d+)', proc_col):
            pnames.append(m.group(1))
            pids.append(int(m.group(2)))
        pid = pids[0] if pids else 0
        pname = pnames[0] if pnames else "unknown"
        if pid and pid not in proc_cache:
            proc_cache[pid] = read_proc_meta(pid)
        pm = proc_cache.get(pid, {})
        listeners.append({
            "proto": "udp" if proto.startswith("udp") else "tcp",
            "family": fam,
            "bind": bind,
            "port": port,
            "bind_class": classify_bind(bind),
            "pid": pid,
            "process_name": pname,
            "exe": pm.get("exe", "unknown"),
            "user": pm.get("user", "unknown"),
            "unit": pm.get("unit", ""),
            "container_id": pm.get("container_id", ""),
        })
else:
    add_partial("discovery", "missing_tool", "ss not installed; listeners omitted from inventory")

# 2. Systemd system and user units
SYSTEMD_PROPS = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths,ExecStart,User,Group,WorkingDirectory,EnvironmentFiles,Restart,MainPID,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp,PrivateDevices,DynamicUser,MemoryMax,CPUQuotaPerSecUSec,StandardOutput,StandardError"

def parse_env_files(raw):
    if not raw:
        return []
    out = []
    for m in re.finditer(r"(\S+)\s+\(ignore_errors=", raw):
        out.append(m.group(1).lstrip("-"))
    if not out:
        for tok in raw.split():
            if tok.startswith("/") or tok.startswith("-/"):
                out.append(tok.lstrip("-"))
    return sorted(set(out))

def collect_systemd_units(scope="system", run_prefix=None, env=None, cwd=None):
    base = list(run_prefix or []) + ["systemctl"]
    if scope != "system":
        base.append("--user")
    rc, out, _ = run_cmd(base + ["list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"], timeout=10, env=env, cwd=cwd)
    if rc != 0:
        return []
    candidate_names = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        uid_name, load_st, active_st, _sub_st = parts[0], parts[1], parts[2], parts[3]
        if load_st == "not-found":
            continue
        if active_st in ("active", "activating", "reloading", "deactivating", "failed"):
            candidate_names.append(uid_name)
    # Also include enabled custom/quadlet unit files
    rc2, uf_out, _ = run_cmd(base + ["list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend", "--plain"], timeout=10, env=env, cwd=cwd)
    if rc2 == 0:
        for line in uf_out.splitlines():
            parts = line.split()
            if parts and "@" not in parts[0] and parts[0].endswith(".service"):
                if parts[0] not in candidate_names:
                    candidate_names.append(parts[0])
    candidate_names = sorted(set(candidate_names))[:180]
    if not candidate_names:
        return []
    units = []
    for i in range(0, len(candidate_names), 50):
        chunk = candidate_names[i:i + 50]
        rc3, show_out, _ = run_cmd(base + ["show", f"--property={SYSTEMD_PROPS}"] + chunk, timeout=15, env=env, cwd=cwd)
        if rc3 != 0 or not show_out.strip():
            continue
        for block in show_out.strip().split("\n\n"):
            props = {}
            for line in block.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()
            uid_name = props.get("Id", "")
            if not uid_name:
                continue
            exec_raw = props.get("ExecStart", "")
            exec_path = "unknown"
            m_ep = re.search(r"path=([^;\s}]+)", exec_raw)
            if m_ep:
                exec_path = m_ep.group(1)
            m_av = re.search(r"argv\[\]=([^;}]+)", exec_raw)
            exec_san = sanitize_exec(m_av.group(1) if m_av else exec_raw)
            main_pid = 0
            try:
                main_pid = int(props.get("MainPID", "0") or 0)
            except ValueError:
                main_pid = 0
            dropins = [x for x in props.get("DropInPaths", "").split() if x]
            frag = props.get("FragmentPath", "") or props.get("SourcePath", "")
            units.append({
                "id": uid_name,
                "scope": scope,
                "description": props.get("Description", ""),
                "active_state": props.get("ActiveState", "unknown"),
                "sub_state": props.get("SubState", "unknown"),
                "unit_file_state": props.get("UnitFileState", "unknown"),
                "fragment_path": frag or "unknown",
                "source_path": props.get("SourcePath", "") or "",
                "drop_in_paths": dropins,
                "exec_path": exec_path,
                "exec_start": exec_san,
                "user": props.get("User", "") or ("root" if scope == "system" else scope.replace("user:", "")),
                "group": props.get("Group", "") or "unknown",
                "working_directory": props.get("WorkingDirectory", "") or "",
                "environment_files": parse_env_files(props.get("EnvironmentFiles", "")),
                "restart": props.get("Restart", "unknown") or "unknown",
                "main_pid": main_pid,
                "capability_bounding_set": props.get("CapabilityBoundingSet", "") or "unknown",
                "ambient_capabilities": props.get("AmbientCapabilities", "") or "",
                "no_new_privileges": props.get("NoNewPrivileges", "") or "unknown",
                "protect_system": props.get("ProtectSystem", "") or "unknown",
                "protect_home": props.get("ProtectHome", "") or "unknown",
                "private_tmp": props.get("PrivateTmp", "") or "unknown",
                "private_devices": props.get("PrivateDevices", "") or "unknown",
                "dynamic_user": props.get("DynamicUser", "") or "unknown",
                "memory_max": props.get("MemoryMax", "") or "unknown",
                "cpu_quota": props.get("CPUQuotaPerSecUSec", "") or "unknown",
                "stdout": props.get("StandardOutput", "") or "journal",
                "stderr": props.get("StandardError", "") or "journal",
            })
    return units

systemd_units = []
if shutil.which("systemctl"):
    systemd_units.extend(collect_systemd_units("system"))
    if IS_ROOT and shutil.which("runuser"):
        for udir in sorted(glob.glob("/run/user/*")):
            bn = os.path.basename(udir)
            if not bn.isdigit() or int(bn) <= 0:
                continue
            uname = uid_to_name(int(bn))
            uenv = dict(os.environ)
            uenv["XDG_RUNTIME_DIR"] = udir
            uenv["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={udir}/bus"
            try:
                uenv["HOME"] = pwd.getpwnam(uname).pw_dir
            except KeyError:
                pass
            systemd_units.extend(collect_systemd_units(f"user:{uname}", ["runuser", "-u", uname, "--"], uenv, cwd="/"))
    elif not IS_ROOT and os.environ.get("XDG_RUNTIME_DIR"):
        me = uid_to_name(os.getuid())
        systemd_units.extend(collect_systemd_units(f"user:{me}"))

unit_by_key = {}
for u in systemd_units:
    unit_by_key[f"{u['scope']}:{u['id']}"] = u
    if u["scope"] == "system" or u["id"] not in unit_by_key:
        unit_by_key[u["id"]] = u

# 3. Docker & Podman containers (running and stopped; NEVER read Config.Env)
def safe_labels(raw_labels):
    if not isinstance(raw_labels, dict):
        return {}
    out = {}
    for k, v in raw_labels.items():
        ks = str(k)
        if SECRET_KEY_RE.search(ks):
            continue
        if any(ks.startswith(p) for p in OCI_LABEL_PREFIXES):
            out[ks] = sanitize_text(str(v))[:240]
    return out

def collect_containers(runtime, owner_label, run_prefix=None, env=None, cwd=None):
    base = list(run_prefix or []) + [runtime]
    rc, ids_out, _ = run_cmd(base + ["ps", "-a", "--no-trunc", "--format", "{{.ID}}"], timeout=10, env=env, cwd=cwd)
    if rc != 0:
        return []
    cids = [x.strip() for x in ids_out.splitlines() if x.strip()]
    if not cids:
        return []
    rc2, insp_out, _ = run_cmd(base + ["inspect"] + cids[:120], timeout=20, env=env, cwd=cwd)
    if rc2 != 0 or not insp_out.strip():
        add_partial("containers", "inspect_failed", f"{runtime} ({owner_label}) inspect failed")
        return []
    try:
        items = json.loads(insp_out)
    except ValueError:
        add_partial("containers", "inspect_parse_error", f"{runtime} ({owner_label}) invalid inspect JSON")
        return []
    img_ids = sorted(set(str(it.get("Image", "")) for it in items if it.get("Image")))
    img_map = {}
    if img_ids:
        rc3, iout, _ = run_cmd(base + ["image", "inspect"] + img_ids[:120], timeout=20, env=env, cwd=cwd)
        if rc3 == 0 and iout.strip():
            try:
                for im in json.loads(iout):
                    if isinstance(im, dict) and im.get("Id"):
                        img_map[im["Id"]] = im
            except ValueError:
                pass
    results = []
    for it in items:
        if not isinstance(it, dict):
            continue
        cfg = it.get("Config") or {}
        hc = it.get("HostConfig") or {}
        net = it.get("NetworkSettings") or {}
        st = it.get("State") or {}
        im = img_map.get(it.get("Image", ""), {})
        im_cfg = im.get("Config") or {}

        raw_name = str(it.get("Name", "")).lstrip("/") or str(it.get("Id", ""))[:12]
        image_ref = str(cfg.get("Image") or it.get("ImageName") or "unknown")
        repo_digests = im.get("RepoDigests") or []
        digest = "unknown"
        if repo_digests:
            d_cand = str(repo_digests[0])
            if "@sha256:" in d_cand:
                digest = "sha256:" + d_cand.split("@sha256:", 1)[1]
            else:
                digest = d_cand
        elif "@sha256:" in image_ref:
            digest = "sha256:" + image_ref.split("@sha256:", 1)[1]

        merged_labels = {}
        merged_labels.update(safe_labels(im_cfg.get("Labels") or {}))
        merged_labels.update(safe_labels(cfg.get("Labels") or {}))

        # Strictly avoid Config.Env; only take executable/arg names sanitized
        ep = cfg.get("Entrypoint") or []
        cm = cfg.get("Cmd") or []
        ep_s = sanitize_exec(" ".join(str(x) for x in (ep if isinstance(ep, list) else [ep]))) if ep else ""
        cm_s = sanitize_exec(" ".join(str(x) for x in (cm if isinstance(cm, list) else [cm]))) if cm else ""

        mounts = []
        for m in (it.get("Mounts") or []):
            if not isinstance(m, dict):
                continue
            mounts.append({
                "type": str(m.get("Type", "unknown")),
                "source": str(m.get("Source", "")),
                "destination": str(m.get("Destination", "")),
                "rw": bool(m.get("RW", False)),
                "mode": str(m.get("Mode", "")),
            })

        ports = []
        port_map = net.get("Ports") or {}
        if isinstance(port_map, dict):
            for cport, bindings in port_map.items():
                if not bindings:
                    continue
                for b in bindings:
                    if not isinstance(b, dict):
                        continue
                    hip = str(b.get("HostIp", "") or "0.0.0.0")
                    hport = str(b.get("HostPort", ""))
                    if hport:
                        ports.append({
                            "container_port": str(cport),
                            "host_ip": hip,
                            "host_port": int(hport) if hport.isdigit() else hport,
                            "bind_class": classify_bind(hip),
                        })

        hc_obj = st.get("Health") or {}
        hc_cfg = cfg.get("Healthcheck") or {}
        hc_status = str(hc_obj.get("Status", "none")) if hc_cfg else "not_configured"
        restart_obj = hc.get("RestartPolicy") or {}
        log_obj = hc.get("LogConfig") or {}

        owning_unit = merged_labels.get("PODMAN_SYSTEMD_UNIT", "")
        if not owning_unit and isinstance(cfg.get("Labels"), dict):
            owning_unit = str(cfg["Labels"].get("PODMAN_SYSTEMD_UNIT", "") or "")
        deploy_path = ""
        comp_files = merged_labels.get("com.docker.compose.project.config_files", "")
        matched_unit = None
        if owning_unit:
            matched_unit = unit_by_key.get(f"user:{owner_label}:{owning_unit}") or unit_by_key.get(owning_unit)
        if comp_files:
            deploy_path = comp_files
        elif matched_unit:
            deploy_path = matched_unit.get("source_path") or matched_unit.get("fragment_path", "")

        state_str = str(st.get("Status", "unknown"))
        if st.get("Running") is True and state_str == "unknown":
            state_str = "running"

        results.append({
            "id": str(it.get("Id", ""))[:64],
            "name": raw_name,
            "runtime": runtime,
            "runtime_owner": owner_label,
            "state": state_str,
            "running": bool(st.get("Running", False)),
            "image": image_ref,
            "image_digest": digest,
            "image_created": str(im.get("Created") or it.get("Created") or "unknown"),
            "oci_labels": merged_labels,
            "entrypoint": ep_s or "unknown",
            "cmd": cm_s or "unknown",
            "user": str(cfg.get("User") or "root (default)"),
            "privileged": bool(hc.get("Privileged", False)),
            "cap_add": list(hc.get("CapAdd") or []),
            "cap_drop": list(hc.get("CapDrop") or []),
            "security_opt": list(hc.get("SecurityOpt") or []),
            "mounts": mounts,
            "network_mode": str(hc.get("NetworkMode") or "unknown"),
            "pid_mode": str(hc.get("PidMode") or ""),
            "ipc_mode": str(hc.get("IpcMode") or ""),
            "ports": ports,
            "healthcheck": {"configured": bool(hc_cfg), "status": hc_status},
            "restart_policy": str(restart_obj.get("Name") or "no"),
            "resource_limits": {
                "memory_bytes": int(hc.get("Memory") or 0),
                "nano_cpus": int(hc.get("NanoCpus") or 0),
                "pids_limit": int(hc.get("PidsLimit") or 0) if hc.get("PidsLimit") is not None else 0,
            },
            "log_driver": str(log_obj.get("Type") or "unknown"),
            "owning_unit": owning_unit or "",
            "deployment_definition": deploy_path or "",
        })
    return results

containers = []
if shutil.which("docker"):
    rc_d, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "docker"], timeout=5)
    if rc_d == 0 or os.path.exists("/var/run/docker.sock"):
        containers.extend(collect_containers("docker", "root"))
if shutil.which("podman"):
    containers.extend(collect_containers("podman", "root"))
    if IS_ROOT and shutil.which("runuser"):
        for udir in sorted(glob.glob("/run/user/*")):
            bn = os.path.basename(udir)
            if not bn.isdigit() or int(bn) <= 0:
                continue
            uname = uid_to_name(int(bn))
            uenv = dict(os.environ)
            uenv["XDG_RUNTIME_DIR"] = udir
            uenv["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={udir}/bus"
            try:
                uenv["HOME"] = pwd.getpwnam(uname).pw_dir
            except KeyError:
                pass
            containers.extend(collect_containers("podman", uname, ["runuser", "-u", uname, "--"], uenv, cwd="/"))
    elif not IS_ROOT:
        other_users = [os.path.basename(p) for p in glob.glob("/run/user/*") if os.path.basename(p).isdigit() and int(os.path.basename(p)) != os.getuid() and int(os.path.basename(p)) > 0]
        if other_users:
            add_partial("containers", "requires_root", "rootless podman containers for other users require root")

# 4. Deployment definitions (Quadlet, Compose, Kubernetes static manifests; no secret values)
deploy_defs = []
quadlet_globs = [
    "/etc/containers/systemd/*.container",
    "/etc/containers/systemd/*.pod",
    "/etc/containers/systemd/*.kube",
    "/etc/containers/systemd/*.volume",
    "/etc/containers/systemd/*.network",
    "/etc/containers/systemd/*.image",
    "/etc/containers/systemd/*.build",
    "/root/.config/containers/systemd/*.container",
    "/root/.config/containers/systemd/*.pod",
    "/root/.config/containers/systemd/*.kube",
    "/root/.config/containers/systemd/*.volume",
    "/root/.config/containers/systemd/*.network",
    "/home/*/.config/containers/systemd/*.container",
    "/home/*/.config/containers/systemd/*.pod",
    "/home/*/.config/containers/systemd/*.kube",
    "/home/*/.config/containers/systemd/*.volume",
    "/home/*/.config/containers/systemd/*.network",
]
for pat in quadlet_globs:
    for p in sorted(glob.glob(pat)):
        if not os.path.isfile(p) or not os.access(p, os.R_OK):
            continue
        txt = safe_read_text(p, 65536)
        images = re.findall(r"^\s*Image\s*=\s*(\S+)", txt, re.M)
        deploy_defs.append({"type": "quadlet", "path": p, "images": sorted(set(images))[:10], "services": []})

def shallow_find(root, names, max_depth=2, max_files=50):
    found = []
    if not os.path.isdir(root):
        return found
    root = os.path.normpath(root)
    base_depth = root.count(os.sep)
    for cur, dirs, files in os.walk(root):
        depth = cur.count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", "venv", ".venv", "__pycache__", "proc", "sys", "dev")]
        for fn in sorted(files):
            if fn in names or any(fn.endswith(sfx) for sfx in (".spdx.json", ".cdx.json")) or ("sbom" in fn.lower() and fn.endswith(".json")):
                found.append(os.path.join(cur, fn))
                if len(found) >= max_files:
                    return found
    return found

COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
QUADLET_EXTS = (".container", ".pod", ".kube", ".volume", ".network", ".image", ".build")
compose_paths = set()
for c in containers:
    for p in (c.get("deployment_definition") or "").split(","):
        p = p.strip()
        if p and os.path.isfile(p) and not p.endswith(QUADLET_EXTS):
            compose_paths.add(p)
for root in ("/srv", "/opt"):
    for p in shallow_find(root, COMPOSE_NAMES, max_depth=2, max_files=30):
        compose_paths.add(p)
for p in sorted(compose_paths):
    if not os.access(p, os.R_OK):
        continue
    txt = safe_read_text(p, 65536)
    images = re.findall(r"^\s*image\s*:\s*['\"]?([^\s'\"]+)", txt, re.M)
    deploy_defs.append({"type": "compose", "path": p, "images": sorted(set(images))[:20], "services": []})

for p in sorted(glob.glob("/etc/kubernetes/manifests/*.y*ml")):
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        continue
    txt = safe_read_text(p, 65536)
    images = re.findall(r"^\s*image\s*:\s*['\"]?([^\s'\"]+)", txt, re.M)
    deploy_defs.append({"type": "k8s_static_manifest", "path": p, "images": sorted(set(images))[:20], "services": []})

# 5. Reverse-proxy route correlation (read-only upstream targets)
proxy_routes = []  # {"proxy", "backend_host", "backend_port", "config_path"}
proxy_config_hashes = {}

def record_proxy_hash(path):
    if os.path.isfile(path) and os.access(path, os.R_OK):
        proxy_config_hashes[path] = sha256_file(path, 10 * 1024 * 1024)

def add_route(proxy, host, port_str, path):
    if port_str and port_str.isdigit():
        proxy_routes.append({"proxy": proxy, "backend_host": host, "backend_port": int(port_str), "config_path": path})

if os.path.isfile("/etc/haproxy/haproxy.cfg"):
    record_proxy_hash("/etc/haproxy/haproxy.cfg")
    txt = safe_read_text("/etc/haproxy/haproxy.cfg", 262144)
    for m in re.finditer(r"^\s*server\s+\S+\s+(\[[^\]]+\]|[^:\s]+):(\d+)", txt, re.M):
        add_route("haproxy", m.group(1).strip("[]"), m.group(2), "/etc/haproxy/haproxy.cfg")

nginx_files = []
for pat in ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"):
    nginx_files.extend(glob.glob(pat))
for p in sorted(set(nginx_files)):
    if not os.path.isfile(p):
        continue
    record_proxy_hash(p)
    txt = safe_read_text(p, 131072)
    for m in re.finditer(r"proxy_pass\s+https?://(\[[^\]]+\]|[^:/;\s]+):(\d+)", txt):
        add_route("nginx", m.group(1).strip("[]"), m.group(2), p)
    for m in re.finditer(r"^\s*server\s+(\[[^\]]+\]|[^:/;\s]+):(\d+)", txt, re.M):
        add_route("nginx", m.group(1).strip("[]"), m.group(2), p)

if os.path.isfile("/etc/caddy/Caddyfile"):
    record_proxy_hash("/etc/caddy/Caddyfile")
    txt = safe_read_text("/etc/caddy/Caddyfile", 131072)
    for m in re.finditer(r"reverse_proxy\s+(?:https?://)?(\[[^\]]+\]|[^:\s]+):(\d+)", txt):
        add_route("caddy", m.group(1).strip("[]"), m.group(2), "/etc/caddy/Caddyfile")

for p in sorted(glob.glob("/etc/traefik/**/*.*", recursive=True))[:40]:
    if os.path.isfile(p) and p.endswith((".yml", ".yaml", ".toml")):
        record_proxy_hash(p)
        txt = safe_read_text(p, 131072)
        for m in re.finditer(r"url\s*[:=]\s*['\"]?https?://(\[[^\]]+\]|[^:/'\"\s]+):(\d+)", txt):
            add_route("traefik", m.group(1).strip("[]"), m.group(2), p)

for pat in ("/etc/apache2/sites-enabled/*", "/etc/httpd/conf.d/*.conf"):
    for p in sorted(glob.glob(pat)):
        if not os.path.isfile(p):
            continue
        record_proxy_hash(p)
        txt = safe_read_text(p, 131072)
        for m in re.finditer(r"ProxyPass\s+\S+\s+https?://(\[[^\]]+\]|[^:/\s]+):(\d+)", txt, re.I):
            add_route("apache", m.group(1).strip("[]"), m.group(2), p)

def routes_for_ports(port_set):
    out = []
    seen = set()
    for r in proxy_routes:
        if r["backend_port"] in port_set:
            key = (r["proxy"], r["backend_host"], r["backend_port"])
            if key not in seen:
                seen.add(key)
                out.append(r)
    return out

# 6. Package ownership lookup
exec_candidates = set()
unit_frag_candidates = set()
for l in listeners:
    if l["exe"] and l["exe"] != "unknown" and os.path.isfile(l["exe"]):
        exec_candidates.add(l["exe"])
for u in systemd_units:
    ep = u.get("exec_path", "")
    if ep and ep != "unknown" and os.path.isfile(ep):
        exec_candidates.add(ep)
    fp = u.get("fragment_path", "")
    if fp and fp.startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/")) and os.path.isfile(fp):
        unit_frag_candidates.add(fp)

pkg_owner_map = {}  # path -> {"package": name, "version": ver, "manager": mgr}

def resolve_packages(paths):
    plist = sorted(set(p for p in paths if os.path.isfile(p)))[:120]
    if not plist:
        return
    if shutil.which("dpkg") and shutil.which("dpkg-query"):
        rc, out, _ = run_cmd(["dpkg", "-S"] + plist, timeout=15)
        pkg_names = {}
        for line in out.splitlines():
            if ": " in line:
                left, right = line.split(": ", 1)
                pname = left.split(":", 1)[0].strip()
                pkg_names[right.strip()] = pname
        if pkg_names:
            uniq = sorted(set(pkg_names.values()))
            rc2, vout, _ = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"] + uniq, timeout=10)
            vers = {}
            for line in vout.splitlines():
                if "\t" in line:
                    p, v = line.split("\t", 1)
                    vers[p.strip()] = v.strip()
            for fpath, pname in pkg_names.items():
                pkg_owner_map[fpath] = {"package": pname, "version": vers.get(pname, "unknown"), "manager": "dpkg"}
    elif shutil.which("rpm"):
        rc, out, _ = run_cmd(["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"] + plist, timeout=15)
        # rpm prints per-file lines only on matching entries; query individually only if mismatch
        lines = out.splitlines()
        if len(lines) == len(plist):
            for fpath, line in zip(plist, lines):
                if "\t" in line and "not owned" not in line:
                    p, v = line.split("\t", 1)
                    pkg_owner_map[fpath] = {"package": p.strip(), "version": v.strip(), "manager": "rpm"}
        else:
            for fpath in plist[:40]:
                rc1, o1, _ = run_cmd(["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", fpath], timeout=5)
                if rc1 == 0 and "\t" in o1:
                    p, v = o1.strip().split("\t", 1)
                    pkg_owner_map[fpath] = {"package": p, "version": v, "manager": "rpm"}
    elif shutil.which("apk"):
        rc, out, _ = run_cmd(["apk", "info", "--who-owns"] + plist, timeout=15)
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s+is owned by\s+(\S+)-([0-9][^-]*-r[0-9]+)$", line.strip())
            if m:
                pkg_owner_map[m.group(1)] = {"package": m.group(2), "version": m.group(3), "manager": "apk"}
    elif shutil.which("pacman"):
        for fpath in plist[:40]:
            rc, out, _ = run_cmd(["pacman", "-Qo", fpath], timeout=5)
            m = re.search(r"is owned by\s+(\S+)\s+(\S+)", out)
            if rc == 0 and m:
                pkg_owner_map[fpath] = {"package": m.group(1), "version": m.group(2), "manager": "pacman"}

resolve_packages(exec_candidates | unit_frag_candidates)

# 7. Cron jobs & systemd timers
schedules = []
if shutil.which("systemctl"):
    rc, tout, _ = run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"], timeout=10)
    if rc == 0:
        for line in tout.splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.search(r"(\S+\.timer)\s+(\S+\.service)?$", line)
            if m:
                schedules.append({"type": "systemd_timer", "name": m.group(1), "target": m.group(2) or "", "schedule": sanitize_text(line[:80])})

def parse_cron_file(path, is_spool=False):
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        return
    txt = safe_read_text(path, 65536)
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Z_][A-Z0-9_]*=", s):
            continue
        schedules.append({"type": "cron_user" if is_spool else "cron_system", "name": path, "target": sanitize_exec(s), "schedule": sanitize_text(" ".join(s.split()[:5]))})

parse_cron_file("/etc/crontab")
for p in sorted(glob.glob("/etc/cron.d/*")):
    parse_cron_file(p)
if IS_ROOT:
    for p in sorted(glob.glob("/var/spool/cron/crontabs/*")):
        parse_cron_file(p, True)
for d in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            fp = os.path.join(d, fn)
            if os.path.isfile(fp):
                schedules.append({"type": "cron_periodic", "name": fp, "target": fp, "schedule": os.path.basename(d).replace("cron.", "")})

# 8. Custom binaries (with owner, perms, size, mtime, sha256, safe Go buildinfo)
def go_build_meta(path):
    if shutil.which("go"):
        rc, out, _ = run_cmd(["go", "version", "-m", path], timeout=5)
        if rc == 0 and out.strip():
            gv = "unknown"
            mod_ver = "unknown"
            for line in out.splitlines():
                if ": go" in line and gv == "unknown":
                    gv = line.split(":", 1)[1].strip()
                elif line.startswith("\tmod\t"):
                    parts = line.split("\t")
                    if len(parts) >= 4:
                        mod_ver = f"{parts[2]}@{parts[3]}"
            return {"toolchain": gv, "module": mod_ver}
    # Pure-Python safe scan for Go buildinfo magic ("\xff Go buildinf:")
    try:
        with open(path, "rb") as f:
            data = f.read(4 * 1024 * 1024)
        idx = data.find(b"\xff Go buildinf:")
        if idx != -1:
            chunk = data[idx + 14:idx + 256]
            m = re.search(rb"(go1\.[0-9]+\.[0-9]+)", chunk)
            if m:
                return {"toolchain": m.group(1).decode("ascii", "ignore"), "module": "unknown"}
    except OSError:
        pass
    return {}

custom_bin_paths = set()
for d in ("/usr/local/bin", "/usr/local/sbin"):
    if os.path.isdir(d):
        try:
            for fn in sorted(os.listdir(d)):
                fp = os.path.join(d, fn)
                if os.path.isfile(fp) and os.access(fp, os.X_OK):
                    custom_bin_paths.add(fp)
        except OSError:
            pass
for ep in exec_candidates:
    if ep not in pkg_owner_map and not ep.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/lib/", "/bin/", "/sbin/")):
        custom_bin_paths.add(ep)

def binary_info(path):
    pkg = pkg_owner_map.get(path)
    info_obj = {
        "path": path,
        "owner": "unknown",
        "group": "unknown",
        "permissions": "unknown",
        "size_bytes": 0,
        "mtime": "unknown",
        "sha256": "unknown",
        "package_name": pkg["package"] if pkg else "unknown",
        "package_version": pkg["version"] if pkg else "unknown",
        "package_manager": pkg["manager"] if pkg else "unknown",
        "build_metadata": {},
        "invoked_by": [],
    }
    try:
        st = os.stat(path)
        info_obj["owner"] = uid_to_name(st.st_uid)
        info_obj["group"] = gid_to_name(st.st_gid)
        info_obj["permissions"] = oct(stat.S_IMODE(st.st_mode))
        info_obj["size_bytes"] = int(st.st_size)
        info_obj["mtime"] = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OSError:
        return info_obj
    info_obj["sha256"] = sha256_file(path)
    if path in custom_bin_paths:
        info_obj["build_metadata"] = go_build_meta(path)
    bn = os.path.basename(path)
    invokers = []
    for u in systemd_units:
        if u.get("exec_path") == path:
            invokers.append(f"systemd:{u['id']}")
    for sc in schedules:
        if path in sc.get("target", "") or (bn and re.search(rf"(^|[\s/]){re.escape(bn)}(\s|$)", sc.get("target", ""))):
            invokers.append(f"{sc['type']}:{sc['name']}")
    info_obj["invoked_by"] = sorted(set(invokers))
    return info_obj

custom_binaries = [binary_info(p) for p in sorted(custom_bin_paths)[:80]]
custom_bin_map = {b["path"]: b for b in custom_binaries}

# 9. Language-ecosystem metadata, lockfiles, and SBOMs
LANG_FILES = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "poetry.lock": "python",
    "uv.lock": "python",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "composer.json": "php",
    "composer.lock": "php",
    "Gemfile.lock": "ruby",
}
scan_roots = set()
for u in systemd_units:
    wd = u.get("working_directory", "")
    if wd and os.path.isdir(wd) and wd not in ("/", "/root", "/tmp", "/var"):
        scan_roots.add(wd)
for c in containers:
    for m in c.get("mounts", []):
        src = m.get("source", "")
        if m.get("type") == "bind" and src and os.path.isdir(src) and src not in ("/", "/etc", "/var", "/run", "/proc", "/sys", "/dev"):
            scan_roots.add(src)
artifacts = []
seen_art = set()
for root in sorted(scan_roots)[:40]:
    for p in shallow_find(root, set(LANG_FILES.keys()), max_depth=2, max_files=25):
        if p in seen_art:
            continue
        seen_art.add(p)
        fn = os.path.basename(p)
        eco = LANG_FILES.get(fn, "sbom" if fn.endswith(".json") else "unknown")
        art = {"path": p, "ecosystem": eco, "name": "unknown", "version": "unknown"}
        if fn == "package.json" and os.access(p, os.R_OK):
            try:
                pj = json.loads(safe_read_text(p, 65536))
                if isinstance(pj, dict):
                    art["name"] = str(pj.get("name") or "unknown")
                    art["version"] = str(pj.get("version") or "unknown")
            except ValueError:
                pass
        elif fn == "pyproject.toml" and os.access(p, os.R_OK):
            txt = safe_read_text(p, 65536)
            mn = re.search(r'^\s*name\s*=\s*["\']([^"\']+)["\']', txt, re.M)
            mv = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', txt, re.M)
            if mn:
                art["name"] = mn.group(1)
            if mv:
                art["version"] = mv.group(1)
        elif fn == "go.mod" and os.access(p, os.R_OK):
            txt = safe_read_text(p, 32768)
            mn = re.search(r"^module\s+(\S+)", txt, re.M)
            if mn:
                art["name"] = mn.group(1)
        artifacts.append(art)

# 10. Assemble structured service records
services = []
used_units = set()
used_listeners = set()
used_custom_bins = set()

def determine_exposure(bind_classes, has_proxy_route, is_container_only=False):
    if has_proxy_route:
        return "public"
    if "wildcard" in bind_classes or "public_ip" in bind_classes:
        return "public"
    if "vpn_private_overlay_only" in bind_classes:
        return "vpn_private_overlay_only"
    if "private_interface" in bind_classes:
        return "vpn_private_overlay_only"
    if "localhost_only" in bind_classes:
        return "localhost_only"
    if is_container_only:
        return "container_network_only"
    if bind_classes:
        return "unknown"
    return "local_only"

def infer_update_mechanism(inst_src, ct=None, pkg=None):
    if inst_src == "container" and ct:
        labels = ct.get("oci_labels") or {}
        au = labels.get("io.containers.autoupdate", "")
        if au:
            return f"podman_auto_update:{au}", "automatic"
        return "container_image_pull", "manual"
    if inst_src == "distribution_package":
        return (pkg.get("manager", "distro_pkg") if pkg else "distro_pkg"), "manual_or_unattended"
    if inst_src == "custom_build":
        return "manual_binary_replace", "manual"
    return "unknown", "unknown"

# 10a. Container services
for c in containers:
    u = None
    if c["owning_unit"]:
        u = unit_by_key.get(f"user:{c['runtime_owner']}:{c['owning_unit']}") or unit_by_key.get(c["owning_unit"])
    if u:
        used_units.add(f"{u['scope']}:{u['id']}")
    matched_ls = []
    cid_prefix = c["id"][:12]
    for idx, l in enumerate(listeners):
        if cid_prefix and l["container_id"].startswith(cid_prefix):
            matched_ls.append(l)
            used_listeners.add(idx)
    port_set = {p["host_port"] for p in c["ports"] if isinstance(p["host_port"], int)}
    port_set.update(l["port"] for l in matched_ls)
    proutes = routes_for_ports(port_set)
    bclasses = {p["bind_class"] for p in c["ports"]}
    bclasses.update(l["bind_class"] for l in matched_ls)
    if not bclasses and c["network_mode"] not in ("host", "none", "unknown"):
        exposure = determine_exposure(bclasses, bool(proutes), is_container_only=True)
    else:
        exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)

    labels = c["oci_labels"]
    oci_ver = labels.get("org.opencontainers.image.version") or labels.get("org.label-schema.version") or ""
    oci_rev = labels.get("org.opencontainers.image.revision") or labels.get("org.label-schema.vcs-ref") or ""
    tag_ver = c["image"].rsplit(":", 1)[1] if (":" in c["image"].split("/")[-1] and "@sha256:" not in c["image"]) else ""
    if oci_ver:
        ver, vsrc = oci_ver, "oci_label:org.opencontainers.image.version"
    elif tag_ver and tag_ver not in ("latest", "stable", "main", "edge"):
        ver, vsrc = tag_ver, "container_image_tag"
    else:
        ver, vsrc = "unknown", "unknown"

    cat, cat_ev = infer_category(c["name"], c["image"], c["entrypoint"], labels, u["description"] if u else "")
    evidence = [f"container:{c['runtime']}:{c['runtime_owner']}:{c['name']}", f"image:{c['image']}"]
    if c["image_digest"] != "unknown":
        evidence.append(f"digest:{c['image_digest'][:24]}")
    if oci_ver:
        evidence.append(f"oci_version:{oci_ver}")
    if oci_rev:
        evidence.append(f"oci_revision:{oci_rev[:16]}")
    if c["owning_unit"]:
        evidence.append(f"systemd_unit:{c['owning_unit']}")
    if cat_ev:
        evidence.append(cat_ev)

    if oci_ver or labels.get("org.opencontainers.image.title") or labels.get("org.opencontainers.image.source"):
        conf = "high"
    elif cat != "unknown" and c["image"] != "unknown":
        conf = "medium"
    elif c["image"] != "unknown":
        conf = "low"
    else:
        conf = "unknown"

    if cat == "unknown" and (conf == "high" or (c["image"] != "unknown" and (c["owning_unit"] or c["deployment_definition"]))):
        cat = "application_service"
        evidence.append("classification:corroborated_container_app")
        if conf == "low":
            conf = "medium"

    um, um_mode = infer_update_mechanism("container", ct=c)
    cfg_locs = [c["deployment_definition"]] if c["deployment_definition"] else []
    data_locs = []
    for m in c["mounts"]:
        if m.get("source"):
            if m.get("rw"):
                data_locs.append(m["source"])
            else:
                cfg_locs.append(m["source"])

    sid = f"container:{c['runtime']}:{c['runtime_owner']}:{slugify(c['name'])}"
    services.append({
        "id": sid,
        "display_name": labels.get("org.opencontainers.image.title") or c["name"],
        "category": cat,
        "identity_evidence": evidence,
        "identity_confidence": conf,
        "installation_source": "container",
        "version": ver,
        "version_source": vsrc,
        "state": c["state"],
        "container": {
            "runtime": c["runtime"],
            "runtime_owner": c["runtime_owner"],
            "container_id": c["id"][:16],
            "name": c["name"],
            "image": c["image"],
            "image_digest": c["image_digest"],
            "image_created": c["image_created"],
            "oci_version": oci_ver or "unknown",
            "oci_revision": oci_rev or "unknown",
            "oci_labels": labels,
            "entrypoint": c["entrypoint"],
            "cmd": c["cmd"],
            "network_mode": c["network_mode"],
            "mounts": c["mounts"],
            "healthcheck": c["healthcheck"],
            "restart_policy": c["restart_policy"],
            "resource_limits": c["resource_limits"],
            "deployment_definition": c["deployment_definition"] or "unknown",
        },
        "binary": None,
        "unit": u["id"] if u else "none",
        "privilege": {
            "user": c["user"],
            "privileged": c["privileged"],
            "cap_add": c["cap_add"],
            "cap_drop": c["cap_drop"],
            "security_opt": c["security_opt"],
            "no_new_privileges": u["no_new_privileges"] if u else "unknown",
            "pid_mode": c["pid_mode"],
            "ipc_mode": c["ipc_mode"],
            "sandboxing": "systemd_managed" if u else "container_default",
        },
        "network": {
            "published_ports": c["ports"],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in matched_ls],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {
            "config": sorted(set(cfg_locs)),
            "data": sorted(set(data_locs)),
            "environment_files": u["environment_files"] if u else [],
        },
        "update_mechanism": {"mechanism": um, "mode": um_mode},
        "log_location": f"container_log_driver:{c['log_driver']}",
        "backup": {"relevance": "high" if data_locs else "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })

    if c["privileged"]:
        add_finding("WARN", f"containers.privileged.{slugify(c['name'])}", "containers", sid,
                    f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} runs privileged",
                    evidence="HostConfig.Privileged=true", risk="Host compromise on container escape",
                    recommendation="Remove privileged mode and grant minimal required capabilities", fixability="manual", approval_required=True)
    if c["running"]:
        sock_mounts = []
        sens_rw_mounts = []
        for m in c["mounts"]:
            raw_src = (m.get("source") or "").strip()
            if not raw_src:
                continue
            norm_src = os.path.normpath(raw_src)
            if norm_src.endswith(RUNTIME_SOCKET_SUFFIXES):
                sock_mounts.append(norm_src)
            if m.get("type") == "bind" and m.get("rw") is True and norm_src in SENSITIVE_HOST_MOUNTS:
                sens_rw_mounts.append(norm_src)
        if sock_mounts:
            add_finding("FAIL", f"containers.runtime_socket_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} mounts host container runtime socket",
                        evidence="mounts=" + ",".join(sorted(set(sock_mounts))),
                        risk="Container can control host container runtime and escalate to host root",
                        recommendation="Remove container runtime socket mount or isolate via a read-only proxy",
                        fixability="manual", approval_required=True)
        if sens_rw_mounts:
            sens_uniq = sorted(set(sens_rw_mounts))
            sens_lvl = "FAIL" if "/" in sens_uniq else "WARN"
            add_finding(sens_lvl, f"containers.sensitive_host_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} mounts sensitive host path(s) read-write",
                        evidence="mounts=" + ",".join(sens_uniq),
                        risk="Container write access to host system paths enables escape or persistence",
                        recommendation="Mount only minimal application subdirectories or use read-only mounts",
                        fixability="manual", approval_required=True)
        norm_caps = sorted({re.sub(r"^CAP_", "", str(cap).upper()) for cap in c["cap_add"] if cap})
        crit_hit = [cap for cap in norm_caps if cap in CRITICAL_CAPS]
        warn_hit = [cap for cap in norm_caps if cap in WARN_CAPS]
        if crit_hit:
            add_finding("FAIL", f"containers.dangerous_cap_add.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} grants critical capability {','.join(crit_hit)}",
                        evidence="cap_add=" + ",".join(norm_caps),
                        risk="Container can load kernel modules or bypass isolation",
                        recommendation="Drop unnecessary capabilities and run with cap_drop=ALL where possible",
                        fixability="manual", approval_required=True)
        elif warn_hit:
            add_finding("WARN", f"containers.dangerous_cap_add.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} grants elevated capability {','.join(warn_hit)}",
                        evidence="cap_add=" + ",".join(norm_caps),
                        risk="Elevated Linux capabilities increase container escape surface",
                        recommendation="Remove elevated capabilities unless strictly required by the workload",
                        fixability="manual", approval_required=True)
        unconfined = [str(opt) for opt in c["security_opt"] if re.search(r"(seccomp|apparmor)[=:]unconfined", str(opt), re.I)]
        if unconfined:
            add_finding("WARN", f"containers.unconfined_security_opt.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} disables confinement via security_opt",
                        evidence="security_opt=" + ",".join(unconfined),
                        risk="Disabled seccomp or AppArmor profile weakens container syscall boundary",
                        recommendation="Use default or custom restrictive seccomp/AppArmor profiles",
                        fixability="manual", approval_required=True)
        shared_ns = []
        if c["pid_mode"] == "host":
            shared_ns.append("pid=host")
        if c["ipc_mode"] == "host":
            shared_ns.append("ipc=host")
        if shared_ns:
            add_finding("WARN", f"containers.host_namespace.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} shares host namespace ({','.join(shared_ns)})",
                        evidence=",".join(shared_ns),
                        risk="Sharing host PID/IPC namespaces weakens isolation and exposes host processes or IPC",
                        recommendation="Remove host PID/IPC namespace sharing unless required",
                        fixability="manual", approval_required=True)
    for p in c["ports"]:
        if p["bind_class"] == "wildcard" and p["host_port"] in DB_BROKER_PORTS:
            add_finding("WARN", f"containers.wildcard_db_port.{slugify(c['name'])}.{p['host_port']}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} publishes DB/broker port {p['host_port']} on wildcard address ({p['host_ip']})",
                        evidence=f"port={p['host_ip']}:{p['host_port']}->{p['container_port']}",
                        recommendation="Bind published database/broker port to 127.0.0.1 or restrict via DOCKER-USER/nftables",
                        fixability="manual", approval_required=True)
        elif p["bind_class"] == "wildcard" and p["host_port"] in AI_AGENT_PORTS:
            add_finding("WARN", f"containers.wildcard_ai_port.{slugify(c['name'])}.{p['host_port']}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} publishes AI/agent/vector port {p['host_port']} on wildcard address ({p['host_ip']})",
                        evidence=f"port={p['host_ip']}:{p['host_port']}->{p['container_port']}",
                        recommendation="Bind AI/LLM/vector service port to 127.0.0.1 or VPN and require authentication",
                        fixability="manual", approval_required=True)
    if cat == "ai_ml_service" and c["running"] and exposure == "public":
        add_finding("WARN", f"discovery.exposed_ai_service.{slugify(c['name'])}", "discovery", sid,
                    f"Publicly exposed AI/ML container service: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]),
                    recommendation="Bind to loopback or VPN overlay and enforce authentication and rate limiting",
                    fixability="manual", approval_required=True)
    if cat == "unknown" and c["running"] and exposure == "public":
        add_finding("WARN", f"discovery.unknown_public_service.{slugify(c['name'])}", "discovery", sid,
                    f"Publicly exposed container service has unknown classification: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]), recommendation="Confirm identity, upstream advisory source, auth, and exposure manually",
                    fixability="manual", approval_required=False)
    elif cat == "unknown" and c["running"]:
        add_finding("INFO", f"discovery.unknown_service.{slugify(c['name'])}", "discovery", sid,
                    f"Running container service has unknown classification: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]), recommendation="Review identity and upstream update source",
                    fixability="manual", approval_required=False)

# 10b. Non-container systemd services
for u in systemd_units:
    if f"{u['scope']}:{u['id']}" in used_units:
        continue
    if u["active_state"] not in ("active", "activating", "reloading", "failed") and u["unit_file_state"] != "enabled":
        continue
    matched_ls = []
    for idx, l in enumerate(listeners):
        if idx in used_listeners:
            continue
        if l["unit"] == u["id"] or (u["main_pid"] and l["pid"] == u["main_pid"]):
            matched_ls.append(l)
            used_listeners.add(idx)
    port_set = {l["port"] for l in matched_ls}
    proutes = routes_for_ports(port_set)
    bclasses = {l["bind_class"] for l in matched_ls}
    exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)

    ep = u["exec_path"]
    pkg = pkg_owner_map.get(ep) if ep != "unknown" else None
    if not pkg and u["fragment_path"] in pkg_owner_map:
        pkg = pkg_owner_map[u["fragment_path"]]
    bobj = custom_bin_map.get(ep) if ep in custom_bin_map else (binary_info(ep) if (ep != "unknown" and os.path.isfile(ep)) else None)
    if ep in custom_bin_map:
        used_custom_bins.add(ep)
    if pkg:
        inst_src, ver, vsrc = "distribution_package", pkg["version"], f"pkg:{pkg['manager']}:{pkg['package']}"
    elif ep in custom_bin_map:
        inst_src = "custom_build"
        bm = bobj.get("build_metadata") or {} if bobj else {}
        ver = bm.get("module") if bm.get("module") not in (None, "", "unknown") else "unknown"
        vsrc = "go_buildinfo" if ver != "unknown" else "unknown"
    else:
        inst_src, ver, vsrc = "unknown", "unknown", "unknown"

    cat, cat_ev = infer_category(u["id"], "", ep, None, u["description"])
    evidence = [f"systemd:{u['scope']}:{u['id']}"]
    if pkg:
        evidence.append(f"pkg:{pkg['manager']}:{pkg['package']}={pkg['version']}")
    elif ep != "unknown":
        evidence.append(f"exe:{ep}")
    if matched_ls:
        evidence.append("listeners:" + ",".join(f"{l['proto']}:{l['bind']}:{l['port']}" for l in matched_ls[:5]))
    if cat_ev:
        evidence.append(cat_ev)
    if SSH_TAILSCALE_ONLY and cat == "remote_access" and port_set == {22} and not proutes:
        exposure = "vpn_private_overlay_only"
        evidence.append("firewall:ssh_tailscale_only")

    if pkg and cat != "unknown":
        conf = "high"
    elif pkg or (cat != "unknown" and ep != "unknown"):
        conf = "medium"
    elif ep != "unknown":
        conf = "low"
    else:
        conf = "unknown"

    um, um_mode = infer_update_mechanism(inst_src, pkg=pkg)
    is_interesting = bool(matched_ls) or u["active_state"] == "failed" or ep in custom_bin_map or cat in (
        "identity_secret_service", "database_datastore", "reverse_proxy_web_cache", "remote_access",
        "vpn_private_overlay", "container_runtime", "monitoring_logging", "backup_agent", "ai_ml_service", "unknown",
    )
    if not is_interesting:
        continue

    sid = f"systemd:{u['scope']}:{slugify(u['id'])}"
    is_distro_sys = bool(pkg) and not u["id"].startswith(("custom-", "custom_", "app-", "app_")) and (not matched_ls or u["id"].startswith("systemd-") or pkg.get("package") == "systemd")
    if cat != "unknown":
        final_cat = cat
    elif is_distro_sys:
        final_cat = "system_service"
    elif pkg or (bobj and bobj.get("build_metadata")):
        final_cat = "application_service"
        evidence.append("classification:corroborated_app_service")
    else:
        final_cat = "unknown"
    services.append({
        "id": sid,
        "display_name": u["id"],
        "category": final_cat,
        "identity_evidence": evidence,
        "identity_confidence": conf,
        "installation_source": inst_src,
        "version": ver,
        "version_source": vsrc,
        "state": u["active_state"],
        "container": None,
        "binary": bobj,
        "unit": {
            "id": u["id"],
            "scope": u["scope"],
            "fragment_path": u["fragment_path"],
            "drop_in_paths": u["drop_in_paths"],
            "exec_start": u["exec_start"],
            "working_directory": u["working_directory"],
            "restart": u["restart"],
            "sub_state": u["sub_state"],
            "unit_file_state": u["unit_file_state"],
        },
        "privilege": {
            "user": u["user"],
            "group": u["group"],
            "dynamic_user": u["dynamic_user"],
            "privileged": u["user"] == "root",
            "capability_bounding_set": u["capability_bounding_set"],
            "no_new_privileges": u["no_new_privileges"],
            "protect_system": u["protect_system"],
            "protect_home": u["protect_home"],
            "private_tmp": u["private_tmp"],
            "private_devices": u["private_devices"],
        },
        "network": {
            "published_ports": [],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in matched_ls],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {
            "config": [u["fragment_path"]] + u["drop_in_paths"] if u["fragment_path"] != "unknown" else u["drop_in_paths"],
            "data": [u["working_directory"]] if u["working_directory"] else [],
            "environment_files": u["environment_files"],
        },
        "update_mechanism": {"mechanism": um, "mode": um_mode},
        "log_location": f"systemd:{u['stdout']}/{u['stderr']}",
        "backup": {"relevance": "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })
    if cat == "unknown" and matched_ls and exposure == "public":
        add_finding("WARN", f"discovery.unknown_public_service.{slugify(u['id'])}", "discovery", sid,
                    f"Publicly exposed systemd service has unknown classification: {u['id']}",
                    evidence="; ".join(evidence[:5]), recommendation="Confirm identity, version, update source, and exposure",
                    fixability="manual", approval_required=False)
    if final_cat == "ai_ml_service" and matched_ls and exposure == "public":
        add_finding("WARN", f"discovery.exposed_ai_service.{slugify(u['id'])}", "discovery", sid,
                    f"Publicly exposed AI/ML systemd service: {u['id']}",
                    evidence="; ".join(evidence[:5]),
                    recommendation="Bind to loopback or VPN overlay and enforce authentication and rate limiting",
                    fixability="manual", approval_required=True)
    for ef_path in u.get("environment_files") or []:
        try:
            ef_st = os.stat(ef_path)
            if stat.S_ISREG(ef_st.st_mode) and (stat.S_IMODE(ef_st.st_mode) & 0o004):
                if ef_path.startswith(("/etc/default/", "/etc/sysconfig/")):
                    # Avoid false positives on stock distro flag files unless secret-like key names are present.
                    has_secret_key = False
                    if os.access(ef_path, os.R_OK):
                        for raw_line in safe_read_text(ef_path, 32768).splitlines():
                            s_line = raw_line.strip()
                            if not s_line or s_line.startswith("#") or "=" not in s_line:
                                continue
                            k_name = s_line.split("=", 1)[0].strip()
                            if SECRET_KEY_RE.search(k_name):
                                has_secret_key = True
                                break
                    if not has_secret_key:
                        continue
                add_finding("WARN", f"systemd.world_readable_env_file.{slugify(u['id'])}", "accounts", sid,
                            f"Systemd EnvironmentFile is world-readable ({oct(stat.S_IMODE(ef_st.st_mode))}): {ef_path}",
                            evidence=f"unit={u['id']}, path={ef_path}",
                            risk="Local users can read service secrets or environment variables",
                            recommendation=f"Run chmod o-rwx {ef_path} (e.g. 0640 or 0600)",
                            fixability="manual", approval_required=True)
        except OSError:
            pass

# 10c. Standalone listeners not linked to a container or systemd unit
standalone_groups = {}
for idx, l in enumerate(listeners):
    if idx in used_listeners:
        continue
    key = (l["process_name"], l["exe"], l["user"])
    standalone_groups.setdefault(key, []).append(l)
for (pname, exe, user), llist in sorted(standalone_groups.items()):
    port_set = {l["port"] for l in llist}
    proutes = routes_for_ports(port_set)
    bclasses = {l["bind_class"] for l in llist}
    exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)
    pkg = pkg_owner_map.get(exe) if exe != "unknown" else None
    cat, cat_ev = infer_category(pname, "", exe)
    evidence = [f"listener_process:{pname}", f"user:{user}"]
    if exe != "unknown":
        evidence.append(f"exe:{exe}")
    if pkg:
        evidence.append(f"pkg:{pkg['manager']}:{pkg['package']}={pkg['version']}")
    if cat_ev:
        evidence.append(cat_ev)
    if SSH_TAILSCALE_ONLY and cat == "remote_access" and port_set == {22} and not proutes:
        exposure = "vpn_private_overlay_only"
        evidence.append("firewall:ssh_tailscale_only")
    sid = f"process:{slugify(pname)}:{min(port_set)}"
    services.append({
        "id": sid,
        "display_name": pname,
        "category": cat,
        "identity_evidence": evidence,
        "identity_confidence": "medium" if pkg else ("low" if exe != "unknown" else "unknown"),
        "installation_source": "distribution_package" if pkg else ("custom_build" if exe in custom_bin_map else "unknown"),
        "version": pkg["version"] if pkg else "unknown",
        "version_source": f"pkg:{pkg['manager']}:{pkg['package']}" if pkg else "unknown",
        "state": "listening",
        "container": None,
        "binary": custom_bin_map.get(exe) if exe in custom_bin_map else (binary_info(exe) if (exe != "unknown" and os.path.isfile(exe)) else None),
        "unit": "none",
        "privilege": {"user": user, "privileged": user == "root", "sandboxing": "unknown"},
        "network": {
            "published_ports": [],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in llist],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {"config": [], "data": [], "environment_files": []},
        "update_mechanism": {"mechanism": "unknown", "mode": "unknown"},
        "log_location": "unknown",
        "backup": {"relevance": "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })
    if cat == "unknown" and exposure == "public":
        if not IS_ROOT and pname == "unknown" and exe == "unknown":
            add_partial("network", "requires_root", f"listener process ownership unavailable as non-root for port(s) {sorted(port_set)}")
        else:
            add_finding("WARN", f"discovery.unknown_public_listener.{slugify(pname)}.{min(port_set)}", "discovery", sid,
                        f"Publicly exposed listener has unknown service identity: {pname} on port(s) {sorted(port_set)}",
                        evidence="; ".join(evidence[:5]), recommendation="Identify owning process, package, and intended exposure",
                        fixability="manual", approval_required=False)

# 11. Host snapshot for state change detection (zero secrets)
users_snap = []
if os.path.isfile("/etc/passwd") and os.access("/etc/passwd", os.R_OK):
    for line in safe_read_text("/etc/passwd", 131072).splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            users_snap.append({"name": parts[0], "uid": parts[2], "gid": parts[3], "shell": parts[6]})

sudo_hash = "unknown"
if IS_ROOT:
    sudo_lines = []
    for sp in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        if not os.path.isfile(sp) or sp.endswith("/README") or ".dpkg-" in sp:
            continue
        for line in safe_read_text(sp, 65536).splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                sudo_lines.append(f"{sp}:{s}")
    sudo_hash = hashlib.sha256("\n".join(sudo_lines).encode("utf-8")).hexdigest()

ssh_fps = []
if IS_ROOT and shutil.which("ssh-keygen"):
    for ak in sorted(["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys")):
        if not os.path.isfile(ak):
            continue
        owner = ak.split("/")[2] if ak.startswith("/home/") else "root"
        rc_k, out_k, _ = run_cmd(["ssh-keygen", "-lf", ak], timeout=5)
        if rc_k == 0:
            for line in out_k.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    kt = re.search(r"\(([^)]+)\)$", line)
                    ssh_fps.append(f"{owner}:{kt.group(1) if kt else 'unknown'}:{parts[0]}:{parts[1]}")

fw_hash = "unknown"
if IS_ROOT:
    if shutil.which("nft"):
        rc_f, o_f, _ = run_cmd(["nft", "list", "ruleset"], timeout=8)
        if rc_f == 0 and o_f:
            fw_hash = hashlib.sha256(o_f.encode("utf-8")).hexdigest()
    elif shutil.which("ufw"):
        rc_f, o_f, _ = run_cmd(["ufw", "status", "verbose"], timeout=8)
        if rc_f == 0 and o_f:
            fw_hash = hashlib.sha256(o_f.encode("utf-8")).hexdigest()

payload = {
    "services": services,
    "listeners": listeners,
    "custom_binaries": custom_binaries,
    "deployment_definitions": deploy_defs,
    "language_artifacts_and_sboms": artifacts,
    "schedules": schedules,
    "proxy_routes": proxy_routes,
    "host_snapshot": {
        "users": users_snap,
        "sudo_rules_hash": sudo_hash,
        "ssh_authorized_keys_fingerprints": sorted(set(ssh_fps)),
        "firewall_hash": fw_hash,
        "proxy_config_hashes": proxy_config_hashes,
    },
    "findings": findings,
    "partial_coverage": partial_coverage,
}
print(json.dumps(payload))
PY

    local disc_rc=0
    local disc_out=""
    disc_out="$(SA_IS_ROOT="$IS_ROOT" \
        SA_SSH_TAILSCALE_ONLY="${SSH_TAILSCALE_ONLY:-false}" \
        SA_FW_DEFAULT_DROP="${FW_DEFAULT_DROP:-false}" \
        SA_FW_CDN_RESTRICTED="${FW_CDN_RESTRICTED:-false}" \
        SA_HAS_TAILSCALE="${HAS_TAILSCALE:-false}" \
        SA_HAS_VPN="${HAS_VPN:-false}" \
        python3 -c "$py_disc")" || disc_rc=$?
    if [[ "$disc_rc" -ne 0 || -z "$disc_out" ]]; then
        INVENTORY_JSON="{}"
        warn "Structured service discovery failed (exit code $disc_rc)" "discovery.engine_failed" "inventory"
        record_partial "discovery" "engine_error" "discover_service_inventory exited with code $disc_rc"
        return 0
    fi
    INVENTORY_JSON="$disc_out"
}

run_cve_audit() {
    local py_cve
    read -r -d '' py_cve <<'PY' || true
import datetime
import json
import math
import os
import re
import signal
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

CHECK_KEV_EPSS = os.environ.get("AUDIT_CHECK_KEV_EPSS", "false") == "true"
try:
    MAX_PACKAGES = int(os.environ.get("AUDIT_CVE_MAX_PACKAGES", "600"))
except ValueError:
    MAX_PACKAGES = 600

inv_raw = ""
try:
    inv_raw = sys.stdin.read()
except Exception:
    inv_raw = ""
try:
    inventory = json.loads(inv_raw) if inv_raw.strip() else {}
except ValueError:
    inventory = {}

services = inventory.get("services") or []
artifacts = inventory.get("language_artifacts_and_sboms") or []
has_containers = any(s.get("installation_source") == "container" for s in services)
has_custom_bins = bool(inventory.get("custom_binaries") or [])

findings = []
partial_coverage = []

def add_partial(area, reason, detail=""):
    partial_coverage.append({"area": area, "reason": reason, "detail": str(detail)})

def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="unknown", approval_required=False, extra=None):
    rec = {
        "level": level,
        "id": fid,
        "category": "cve",
        "target": target,
        "message": message,
        "evidence": evidence,
        "risk": risk,
        "recommendation": recommendation,
        "fixability": fixability,
        "approval_required": bool(approval_required),
    }
    if extra:
        rec["cve"] = extra
    findings.append(rec)

def base_summary(ecosystem="unknown"):
    return {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ecosystem": ecosystem,
        "packages_total": 0,
        "packages_queried": 0,
        "packages_omitted_by_cap": 0,
        "detail_fetch_attempted": 0,
        "detail_fetch_failed": 0,
        "timed_out": False,
        "fixable": 0,
        "unfixed": 0,
        "ignored_count": 0,
        "unscored_count": 0,
        "kev_matches": 0,
        "epss_high_count": 0,
        "by_urgency": {
            "not yet assigned": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unimportant": 0,
            "end-of-life": 0,
            "ignored": 0,
            "unknown": 0,
        },
        "lockfiles_scanned": 0,
        "lockfile_packages_queried": 0,
        "lockfile_packages_omitted_by_cap": 0,
        "lockfile_fixable": 0,
        "lockfile_unfixed": 0,
        "coverage_note": "OSV checks host distribution packages only. It does not scan container image OS packages, language dependencies, or custom binaries.",
    }

def safe_read_lockfile(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""

def parse_package_lock(text):
    out = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    pkgs_obj = data.get("packages")
    if isinstance(pkgs_obj, dict) and pkgs_obj:
        for k, meta in pkgs_obj.items():
            if not k or not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver or "node_modules/" not in k:
                continue
            name = k.rsplit("node_modules/", 1)[1].strip()
            if name:
                out.append(("npm", name, ver))
        return out
    deps = data.get("dependencies")
    def walk_deps(obj):
        if not isinstance(obj, dict):
            return
        for name, meta in obj.items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if name and ver and not ver.startswith(("file:", "git+", "http://", "https://")):
                out.append(("npm", str(name), ver))
            if isinstance(meta.get("dependencies"), dict):
                walk_deps(meta["dependencies"])
    walk_deps(deps)
    return out

def parse_requirements_txt(text):
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        line = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?==([A-Za-z0-9._+!-]+)$", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2)))
    return out

def parse_go_mod(text):
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_block:
            if line == ")":
                in_block = False
                continue
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^v[0-9]", parts[1]):
                out.append(("Go", parts[0], parts[1]))
            continue
        if re.match(r"^require\s*\($", line):
            in_block = True
            continue
        if line.startswith("require "):
            parts = line.split()
            if len(parts) >= 3 and re.match(r"^v[0-9]", parts[2]):
                out.append(("Go", parts[1], parts[2]))
    return out

def parse_toml_package_blocks(text, ecosystem):
    out = []
    in_pkg = False
    name = ""
    ver = ""
    for raw in text.splitlines():
        s = raw.strip()
        if s == "[[package]]":
            if in_pkg and name and ver:
                out.append((ecosystem, name, ver))
            in_pkg = True
            name = ""
            ver = ""
            continue
        if s.startswith("[") and s != "[[package]]":
            if in_pkg and name and ver:
                out.append((ecosystem, name, ver))
            in_pkg = False
            name = ""
            ver = ""
            continue
        if in_pkg:
            m_n = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', s)
            if m_n and not name:
                name = m_n.group(1)
            m_v = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', s)
            if m_v and not ver:
                ver = m_v.group(1)
    if in_pkg and name and ver:
        out.append((ecosystem, name, ver))
    return out

def parse_composer_lock(text):
    out = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    for key in ("packages", "packages-dev"):
        for pkg in (data.get(key) or []):
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            ver = str(pkg.get("version") or "").strip()
            if name and ver:
                out.append(("Packagist", name, ver))
    return out

def parse_gemfile_lock(text):
    out = []
    in_gem = False
    in_specs = False
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if not raw.startswith(" "):
            in_gem = raw.strip() == "GEM"
            in_specs = False
            continue
        if in_gem and raw.strip() == "specs:":
            in_specs = True
            continue
        if in_gem and in_specs:
            m = re.match(r"^ {4}([A-Za-z0-9._-]+)\s+\(([^)=<>~!,\s]+)\)", raw)
            if m:
                out.append(("RubyGems", m.group(1), m.group(2)))
    return out

LOCKFILE_PARSERS = {
    "package-lock.json": parse_package_lock,
    "requirements.txt": parse_requirements_txt,
    "go.mod": parse_go_mod,
    "Cargo.lock": lambda t: parse_toml_package_blocks(t, "crates.io"),
    "poetry.lock": lambda t: parse_toml_package_blocks(t, "PyPI"),
    "uv.lock": lambda t: parse_toml_package_blocks(t, "PyPI"),
    "composer.lock": parse_composer_lock,
    "Gemfile.lock": parse_gemfile_lock,
}

def collect_lockfile_packages(artifact_list):
    pkg_sources = {}  # (ecosystem, name, ver) -> set(paths)
    scanned = 0
    seen_paths = set()
    for art in artifact_list or []:
        if not isinstance(art, dict):
            continue
        path = str(art.get("path") or "").strip()
        if not path or path in seen_paths or not os.path.isfile(path) or not os.access(path, os.R_OK):
            continue
        fn = os.path.basename(path)
        parser = LOCKFILE_PARSERS.get(fn)
        if not parser:
            continue
        seen_paths.add(path)
        txt = safe_read_lockfile(path)
        if not txt:
            continue
        try:
            parsed = parser(txt)
        except Exception:
            continue
        scanned += 1
        for eco, name, ver in parsed:
            if eco and name and ver:
                pkg_sources.setdefault((eco, name, ver), set()).add(path)
    return scanned, pkg_sources

def finish(summary):
    if has_containers or has_custom_bins:
        add_finding(
            "INFO",
            "cve.host_only_coverage_note",
            "host_packages",
            summary["coverage_note"],
            recommendation="Scan container images and custom binaries separately for full application coverage",
            fixability="manual",
            approval_required=False,
        )
    print(json.dumps({"findings": findings, "cve_summary": summary, "partial_coverage": partial_coverage}))
    sys.exit(0)

def _on_alarm(_signum, _frame):
    raise TimeoutError("OSV request/DNS timed out")

if hasattr(signal, "SIGALRM"):
    signal.signal(signal.SIGALRM, _on_alarm)

def set_alarm(sec):
    if hasattr(signal, "SIGALRM"):
        signal.alarm(sec)

os_rel = {}
if os.path.exists("/etc/os-release"):
    with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os_rel[k] = v.strip('"').strip("'")

os_id = os_rel.get("ID", "").lower()
ver_id = os_rel.get("VERSION_ID", "")
ecosystem = None
pkgs = []

def run_cmd(cmd):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)

if os_id == "debian" and ver_id:
    ecosystem = f"Debian:{ver_id.split('.')[0]}"
    r = run_cmd(["dpkg-query", "-W", "-f=${Source}\t${Package}\t${Version}\n"])
    seen = set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        src, pkg, ver = parts
        name = src.split(" ", 1)[0].strip() if src.strip() else pkg.strip()
        if not name or not ver or (name, ver) in seen:
            continue
        seen.add((name, ver))
        pkgs.append((name, ver))
elif os_id == "ubuntu" and ver_id:
    lts = ":LTS" if ver_id in ("20.04", "22.04", "24.04", "26.04") else ""
    ecosystem = f"Ubuntu:{ver_id}{lts}"
    r = run_cmd(["dpkg-query", "-W", "-f=${Source}\t${Package}\t${Version}\n"])
    seen = set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        src, pkg, ver = parts
        name = src.split(" ", 1)[0].strip() if src.strip() else pkg.strip()
        if not name or not ver or (name, ver) in seen:
            continue
        seen.add((name, ver))
        pkgs.append((name, ver))
elif os_id == "alpine" and ver_id:
    mm = ".".join(ver_id.split(".")[:2])
    ecosystem = f"Alpine:v{mm}"
    r = run_cmd(["apk", "info", "-v"])
    for line in r.stdout.splitlines():
        m = re.match(r"^(.+)-([0-9][^-]*-r[0-9]+)$", line.strip())
        if m:
            pkgs.append((m.group(1), m.group(2)))
elif os_id in ("rocky", "almalinux") and ver_id:
    maj = ver_id.split(".")[0]
    ecosystem = ("Rocky Linux:" if os_id == "rocky" else "AlmaLinux:") + maj
    r = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0] and parts[1]:
            pkgs.append((parts[0], parts[1]))
lockfiles_scanned, lockfile_pkg_sources = collect_lockfile_packages(artifacts)
lockfile_items_all = sorted(lockfile_pkg_sources.keys())
if MAX_PACKAGES > 0:
    lockfile_selected = lockfile_items_all[:MAX_PACKAGES]
else:
    lockfile_selected = lockfile_items_all

if ecosystem is None:
    summary = base_summary(f"unsupported:{os_id}:{ver_id}")
    add_partial("cve", "unsupported_ecosystem", f"OSV ecosystem mapping not configured for OS '{os_id} {ver_id}'")
    add_finding("INFO", "cve.unsupported_ecosystem", os_id or "host", f"OSV ecosystem mapping not configured for OS '{os_id} {ver_id}'")
    if not lockfile_selected:
        finish(summary)
    selected = []
else:
    summary = base_summary(ecosystem)
    summary["packages_total"] = len(pkgs)
    if not pkgs:
        add_partial("cve", "no_packages_collected", f"No installed packages collected for OSV ({ecosystem})")
        add_finding("WARN", "cve.no_packages", ecosystem, f"No installed packages collected for OSV ({ecosystem})")
        selected = []
        if not lockfile_selected:
            finish(summary)
    else:
        priority_re = re.compile(r"^(openssl|openssh|haproxy|nginx|caddy|apache2|httpd|sudo|systemd|glibc|linux|curl|libcurl|ca-certificates|nftables|podman|docker|containerd|runc|postgresql|mariadb|mysql|redis|valkey|mongodb|clickhouse|python3|gnupg|gpg|bind9|sqlite|zlib|libxml2|libssl|libcrypto|jq|tar|gzip|xz|pam|shadow|login|util-linux|dbus|cron|unattended-upgrades|git|wget|procps|iproute2)")
        prio = [p for p in pkgs if priority_re.search(p[0])]
        rest = [p for p in pkgs if not priority_re.search(p[0])]
        ordered = prio + rest
        if MAX_PACKAGES > 0:
            selected = ordered[:MAX_PACKAGES]
        else:
            selected = ordered
        summary["packages_queried"] = len(selected)
        summary["packages_omitted_by_cap"] = max(0, len(ordered) - len(selected))
        if summary["packages_omitted_by_cap"] > 0:
            add_partial(
                "cve",
                "package_cap_omitted",
                f"{summary['packages_omitted_by_cap']} of {len(ordered)} packages omitted due to cap {MAX_PACKAGES}; pass --cve-max-packages 0 to scan all",
            )

summary["lockfiles_scanned"] = lockfiles_scanned
summary["lockfile_packages_queried"] = len(lockfile_selected)
summary["lockfile_packages_omitted_by_cap"] = max(0, len(lockfile_items_all) - len(lockfile_selected))
if summary["lockfile_packages_omitted_by_cap"] > 0:
    add_partial(
        "cve",
        "lockfile_package_cap_omitted",
        f"{summary['lockfile_packages_omitted_by_cap']} of {len(lockfile_items_all)} lockfile packages omitted due to cap {MAX_PACKAGES}; pass --cve-max-packages 0 to scan all",
    )
if lockfiles_scanned > 0:
    summary["coverage_note"] = f"OSV checked host distribution packages and {lockfiles_scanned} discovered application lockfile(s). Container image OS packages and custom binaries still require separate scanning."

vuln_map = {}           # vuln_id -> set of "pkg@ver" (host OS)
lockfile_vuln_map = {}  # vuln_id -> set of (eco, name, ver)
try:
    for i in range(0, len(selected), 200):
        chunk = selected[i:i + 200]
        body = json.dumps({
            "queries": [
                {"package": {"name": name, "ecosystem": ecosystem}, "version": ver}
                for name, ver in chunk
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "server-audit"},
            method="POST",
        )
        set_alarm(20)
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for (name, ver), entry in zip(chunk, res.get("results", [])):
            for v in entry.get("vulns", []) or []:
                vid = v.get("id")
                if vid:
                    vuln_map.setdefault(vid, set()).add(f"{name}@{ver}")

    for i in range(0, len(lockfile_selected), 200):
        chunk = lockfile_selected[i:i + 200]
        body = json.dumps({
            "queries": [
                {"package": {"name": name, "ecosystem": eco}, "version": ver}
                for eco, name, ver in chunk
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "server-audit"},
            method="POST",
        )
        set_alarm(20)
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for (eco, name, ver), entry in zip(chunk, res.get("results", [])):
            for v in entry.get("vulns", []) or []:
                vid = v.get("id")
                if vid:
                    lockfile_vuln_map.setdefault(vid, set()).add((eco, name, ver))
except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
    set_alarm(0)
    summary["timed_out"] = isinstance(e, TimeoutError) or "timed out" in str(e).lower()
    add_partial("cve", "osv_query_failed", str(e))
    add_finding("WARN", "cve.osv_unreachable", "api.osv.dev", f"Could not reach https://api.osv.dev/v1/querybatch ({e}); check outbound connectivity")
    finish(summary)

if not vuln_map and not lockfile_vuln_map:
    if ecosystem is not None and selected:
        add_finding("PASS", "cve.no_findings", ecosystem, f"OSV CVE audit found 0 known unpatched vulnerabilities across {len(selected)} host packages ({ecosystem})" + (f" and {len(lockfile_selected)} lockfile packages" if lockfile_selected else ""))
    elif lockfile_selected:
        add_finding("PASS", "cve.lockfile.no_findings", "lockfiles", f"OSV CVE audit found 0 known vulnerabilities across {len(lockfile_selected)} lockfile packages ({lockfiles_scanned} lockfile(s))")
    finish(summary)

def cvss3_score(vec):
    try:
        parts = dict(p.split(":", 1) for p in vec.split("/")[1:])
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        scope_changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[parts["C"]]) * (1 - cia[parts["I"]]) * (1 - cia[parts["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        expl = 8.22 * av * ac * pr * ui
        raw = min(1.08 * (impact + expl), 10) if scope_changed else min(impact + expl, 10)
        return math.ceil(raw * 10 - 1e-9) / 10
    except Exception:
        return None

def fetch_detail(vid):
    try:
        req = urllib.request.Request(f"https://api.osv.dev/v1/vulns/{vid}", headers={"User-Agent": "server-audit"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return vid, json.loads(resp.read().decode("utf-8"))
    except Exception:
        return vid, None

vuln_ids = sorted(set(vuln_map.keys()) | set(lockfile_vuln_map.keys()))
summary["detail_fetch_attempted"] = len(vuln_ids)
with ThreadPoolExecutor(max_workers=24) as pool:
    details = dict(pool.map(fetch_detail, vuln_ids))

failed_details = [vid for vid, vd in details.items() if not vd]
summary["detail_fetch_failed"] = len(failed_details)
if failed_details:
    add_partial("cve", "detail_fetch_failed", f"{len(failed_details)} of {len(vuln_ids)} OSV detail fetch(es) failed")

# Optional CISA KEV + FIRST EPSS enrichment
kev_map = {}   # cve_id -> dueDate
epss_map = {}  # cve_id -> {"epss": float, "percentile": float}

def extract_cve_id(vid, vd):
    for cand in list((vd.get("upstream") or []) if vd else []) + [vid]:
        if re.match(r"^CVE-\d{4}-\d+$", str(cand)):
            return str(cand)
    return str((vd.get("upstream") or [vid])[0]) if vd else vid

all_cves = sorted({extract_cve_id(vid, vd) for vid, vd in details.items() if re.match(r"^CVE-\d{4}-\d+$", extract_cve_id(vid, vd))})

if CHECK_KEV_EPSS and all_cves:
    try:
        kreq = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "server-audit"},
        )
        set_alarm(20)
        with urllib.request.urlopen(kreq, timeout=15) as resp:
            kdata = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for kv in kdata.get("vulnerabilities", []) or []:
            cid = kv.get("cveID")
            if cid:
                kev_map[str(cid)] = str(kv.get("dueDate", "unknown"))
    except Exception as e:
        set_alarm(0)
        add_partial("cve", "kev_fetch_failed", f"CISA KEV fetch failed: {e}")

    try:
        for i in range(0, len(all_cves), 100):
            chunk = all_cves[i:i + 100]
            q = urllib.parse.urlencode({"cve": ",".join(chunk)})
            ereq = urllib.request.Request(
                f"https://api.first.org/data/v1/epss?{q}",
                headers={"User-Agent": "server-audit"},
            )
            set_alarm(20)
            with urllib.request.urlopen(ereq, timeout=15) as resp:
                edata = json.loads(resp.read().decode("utf-8"))
            set_alarm(0)
            for row in edata.get("data", []) or []:
                cid = row.get("cve")
                if cid:
                    try:
                        epss_map[str(cid)] = {
                            "epss": float(row.get("epss", 0.0)),
                            "percentile": float(row.get("percentile", 0.0)),
                        }
                    except (TypeError, ValueError):
                        pass
    except Exception as e:
        set_alarm(0)
        add_partial("cve", "epss_fetch_failed", f"FIRST EPSS fetch failed: {e}")

EXPOSURE_RANK = {
    "public": 5,
    "vpn_private_overlay_only": 4,
    "container_network_only": 3,
    "localhost_only": 2,
    "local_only": 1,
    "unknown": 0,
}

TLS_LIB_RE = re.compile(r"^(openssl|libssl|libcrypto|gnutls|libgnutls|libnss|nss|libtls)($|[-0-9])")
HOST_CORE_NAMES = ("glibc", "libc6", "linux", "systemd", "sudo", "pam", "shadow")

def match_services(pkg_names):
    matched = []
    seen = set()
    low_pkgs = {p.lower() for p in pkg_names}
    is_tls_lib = any(TLS_LIB_RE.match(p) for p in low_pkgs)
    is_host_core = any(any(h == p or p.startswith(h + "-") for h in HOST_CORE_NAMES) for p in low_pkgs)
    for s in services:
        if s.get("installation_source") == "container":
            continue
        b = s.get("binary") or {}
        bpkg = str(b.get("package_name") or "").lower()
        bpath = os.path.basename(str(b.get("path") or "")).lower()
        dname = str(s.get("display_name") or "").lower()
        hit = False
        if bpkg and bpkg != "unknown" and (bpkg in low_pkgs or any(bpkg.startswith(p + "-") for p in low_pkgs if len(p) >= 4)):
            hit = True
        elif bpath and bpath in low_pkgs:
            hit = True
        elif any(p in dname for p in low_pkgs if len(p) >= 4):
            hit = True
        elif is_tls_lib and s.get("category") in ("reverse_proxy_web_cache", "database_datastore", "remote_access", "identity_secret_service"):
            hit = True
        elif is_host_core and s.get("id") not in seen and s.get("category") in ("remote_access", "system_service"):
            hit = True
        if hit and s.get("id") not in seen:
            seen.add(s.get("id"))
            matched.append({
                "id": s.get("id"),
                "category": s.get("category"),
                "exposure": (s.get("network") or {}).get("exposure", "unknown"),
                "privileged": bool((s.get("privilege") or {}).get("privileged", False)),
            })
    max_exp = "none"
    if matched:
        best = max(matched, key=lambda x: EXPOSURE_RANK.get(x["exposure"], 0))
        max_exp = best["exposure"]
    elif is_host_core:
        max_exp = "local_only"
    if max_exp == "public":
        hint = "potentially_reachable_public"
    elif max_exp in ("vpn_private_overlay_only", "container_network_only"):
        hint = "internal_network_service"
    elif max_exp == "localhost_only":
        hint = "localhost_only_service"
    else:
        hint = "unknown_reachability"
    return matched, max_exp, hint

IGNORED_URGENCY = {"unimportant", "end-of-life", "ignored"}

def norm_urgency(raw):
    u = str(raw or "").strip().lower()
    if u in ("not yet assigned", "high", "medium", "low", "unimportant", "end-of-life", "ignored"):
        return u
    return "unknown" if not u else u

def band(score):
    if score is None or score < 0:
        return "UNSCORED"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"

actionable = []
unfixed = []
ignored_entries = 0

for vid, vd in details.items():
    if not vd or vid not in vuln_map:
        continue
    score = None
    for s in vd.get("severity", []) or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(s.get("score", "")))
            if score is not None:
                break
    if score is None:
        summary["unscored_count"] += 1
    fixed = None
    urgency = ""
    pkg_names = {p.split("@", 1)[0] for p in vuln_map[vid]}
    for a in vd.get("affected", []) or []:
        pkg = a.get("package", {})
        if pkg.get("ecosystem") != ecosystem or pkg.get("name") not in pkg_names:
            continue
        urgency = str((a.get("ecosystem_specific") or {}).get("urgency", "")).lower()
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed = ev["fixed"]
    u_key = norm_urgency(urgency)
    summary["by_urgency"][u_key] = summary["by_urgency"].get(u_key, 0) + 1

    cve_id = extract_cve_id(vid, vd)
    in_kev = cve_id in kev_map
    kev_due = kev_map.get(cve_id, "")
    epss_info = epss_map.get(cve_id)
    epss_score = epss_info["epss"] if epss_info else None
    epss_pct = epss_info["percentile"] if epss_info else None
    if in_kev:
        summary["kev_matches"] += 1
    if epss_score is not None and epss_score >= 0.5:
        summary["epss_high_count"] += 1

    matched, max_exp, hint = match_services(pkg_names)
    item = {
        "osv_id": vid,
        "cve_id": cve_id,
        "score": score,
        "band": band(score),
        "packages": sorted(vuln_map[vid]),
        "package_names": sorted(pkg_names),
        "fixed": fixed or "",
        "urgency": u_key,
        "in_kev": in_kev,
        "kev_due_date": kev_due,
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "matched_services": matched[:10],
        "max_exposure": max_exp,
        "reachable_hint": hint,
    }
    if fixed:
        actionable.append(item)
    elif u_key in IGNORED_URGENCY and not in_kev:
        ignored_entries += 1
    else:
        unfixed.append(item)

actionable.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
unfixed.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)

summary["fixable"] = len(actionable)
summary["unfixed"] = len(unfixed)
summary["ignored_count"] = ignored_entries

def fmt_ctx(item):
    parts = [f"urgency={item['urgency']}", f"exposure={item['max_exposure']}"]
    if item["in_kev"]:
        parts.append(f"KEV=yes(due:{item['kev_due_date']})")
    if item["epss_score"] is not None:
        parts.append(f"EPSS={item['epss_score']:.2f}")
    return ", ".join(parts)

for item in actionable[:40]:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    pkgs_s = ", ".join(item["packages"])
    tgt = ",".join(item["package_names"])
    ctx = fmt_ctx(item)
    msg = f"{item['cve_id']} [{b} {sc}] fix available ({item['fixed']}) for {pkgs_s} ({ctx})"
    if b in ("CRITICAL", "HIGH") or (item["in_kev"] and item["max_exposure"] == "public"):
        lvl = "FAIL"
    elif b == "MEDIUM" or item["in_kev"]:
        lvl = "WARN"
    else:
        lvl = "INFO"
    add_finding(
        lvl,
        f"cve.fixable.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
        tgt,
        msg,
        evidence=ctx,
        risk=f"Fixable distro package vulnerability ({item['reachable_hint']})",
        recommendation=f"Upgrade {tgt} to fixed version {item['fixed']} or newer",
        fixability="fix_available",
        approval_required=True,
        extra=item,
    )
if len(actionable) > 40:
    add_finding("INFO", "cve.fixable_truncated", ecosystem, f"{len(actionable) - 40} more fixable CVE(s) omitted from detailed findings list")

for item in unfixed:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    pkgs_s = ", ".join(item["packages"])
    tgt = ",".join(item["package_names"])
    ctx = fmt_ctx(item)
    if (item["score"] is not None and item["score"] >= 9.0) or (item["in_kev"] and item["max_exposure"] in ("public", "vpn_private_overlay_only", "container_network_only")):
        add_finding(
            "WARN",
            f"cve.unfixed.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] has no distro fix yet for {pkgs_s} ({ctx})",
            evidence=ctx,
            risk=f"Unfixed high-impact vulnerability ({item['reachable_hint']})",
            recommendation="Verify whether affected code path is reachable, apply compensating controls, and monitor distro security tracker",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )
    elif item["in_kev"]:
        add_finding(
            "INFO",
            f"cve.unfixed_kev.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] is in CISA KEV with no distro fix yet for {pkgs_s} ({ctx})",
            evidence=ctx,
            recommendation="Monitor distro tracker and restrict service exposure",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )

if not actionable and not any((u["score"] is not None and u["score"] >= 9.0) or u["in_kev"] for u in unfixed):
    if ecosystem is not None and selected:
        add_finding(
            "PASS",
            "cve.no_urgent_findings",
            ecosystem,
            f"OSV found no fixable CVEs, no unfixed CRITICAL CVEs, and no KEV matches across {len(selected)} host packages ({ecosystem})",
        )

lf_actionable = []
lf_unfixed = []
for vid, vd in details.items():
    if not vd or vid not in lockfile_vuln_map:
        continue
    score = None
    for s in vd.get("severity", []) or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(s.get("score", "")))
            if score is not None:
                break
    entries = sorted(lockfile_vuln_map[vid])
    ecos = {e[0] for e in entries}
    pkg_names = sorted({e[1] for e in entries})
    pkg_labels = [f"{e[0]}:{e[1]}@{e[2]}" for e in entries]
    lock_paths = sorted({lp for e in entries for lp in lockfile_pkg_sources.get(e, set())})
    fixed = None
    for a in vd.get("affected", []) or []:
        pkg = a.get("package", {})
        if pkg.get("ecosystem") not in ecos or pkg.get("name") not in pkg_names:
            continue
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed = ev["fixed"]
    cve_id = extract_cve_id(vid, vd)
    in_kev = cve_id in kev_map
    kev_due = kev_map.get(cve_id, "")
    epss_info = epss_map.get(cve_id)
    epss_score = epss_info["epss"] if epss_info else None
    epss_pct = epss_info["percentile"] if epss_info else None
    if in_kev and vid not in vuln_map:
        summary["kev_matches"] += 1
    if epss_score is not None and epss_score >= 0.5 and vid not in vuln_map:
        summary["epss_high_count"] += 1
    lf_item = {
        "osv_id": vid,
        "cve_id": cve_id,
        "score": score,
        "band": band(score),
        "packages": pkg_labels,
        "package_names": pkg_names,
        "fixed": fixed or "",
        "in_kev": in_kev,
        "kev_due_date": kev_due,
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "lockfiles": lock_paths[:10],
        "max_exposure": "unknown",
    }
    if fixed:
        lf_actionable.append(lf_item)
    else:
        lf_unfixed.append(lf_item)

lf_actionable.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
lf_unfixed.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
summary["lockfile_fixable"] = len(lf_actionable)
summary["lockfile_unfixed"] = len(lf_unfixed)

def fmt_lf_ctx(item):
    parts = [f"lockfile={','.join(item['lockfiles'][:3])}"]
    if item["in_kev"]:
        parts.append(f"KEV=yes(due:{item['kev_due_date']})")
    if item["epss_score"] is not None:
        parts.append(f"EPSS={item['epss_score']:.2f}")
    return ", ".join(parts)

for item in lf_actionable[:40]:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    tgt = ",".join(item["package_names"])
    ctx = fmt_lf_ctx(item)
    lvl = "FAIL" if (b in ("CRITICAL", "HIGH") or item["in_kev"]) else ("WARN" if b == "MEDIUM" else "INFO")
    add_finding(
        lvl,
        f"cve.lockfile.fixable.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
        tgt,
        f"{item['cve_id']} [{b} {sc}] fix available ({item['fixed']}) in {', '.join(item['packages'])} ({ctx})",
        evidence=ctx,
        risk="Vulnerable application dependency in discovered lockfile",
        recommendation=f"Update {tgt} to {item['fixed']} or newer and redeploy application",
        fixability="fix_available",
        approval_required=True,
        extra=item,
    )
if len(lf_actionable) > 40:
    add_finding("INFO", "cve.lockfile.fixable_truncated", "lockfiles", f"{len(lf_actionable) - 40} more fixable lockfile CVE(s) omitted from detailed findings list")

for item in lf_unfixed:
    if (item["score"] is not None and item["score"] >= 9.0) or item["in_kev"]:
        b = item["band"]
        sc = item["score"] if item["score"] is not None else "n/a"
        tgt = ",".join(item["package_names"])
        ctx = fmt_lf_ctx(item)
        add_finding(
            "WARN",
            f"cve.lockfile.unfixed.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] has no fix yet in {', '.join(item['packages'])} ({ctx})",
            evidence=ctx,
            risk="Unfixed high-impact application dependency vulnerability",
            recommendation="Verify whether affected code path is reachable and monitor upstream advisory",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )

if lockfiles_scanned > 0 and not lf_actionable and not any((u["score"] is not None and u["score"] >= 9.0) or u["in_kev"] for u in lf_unfixed):
    add_finding("PASS", "cve.lockfile.no_urgent_findings", "lockfiles", f"OSV found no fixable CVEs, no unfixed CRITICAL CVEs, and no KEV matches across {len(lockfile_selected)} lockfile packages ({lockfiles_scanned} lockfile(s))")

finish(summary)
PY

    local cve_rc=0
    local cve_out=""
    if command -v timeout >/dev/null 2>&1; then
        cve_out="$(printf '%s' "$INVENTORY_JSON" | AUDIT_CHECK_KEV_EPSS="$CHECK_KEV_EPSS" AUDIT_CVE_MAX_PACKAGES="$CVE_MAX_PACKAGES" timeout -k 3 90 python3 -c "$py_cve")" || cve_rc=$?
    else
        cve_out="$(printf '%s' "$INVENTORY_JSON" | AUDIT_CHECK_KEV_EPSS="$CHECK_KEV_EPSS" AUDIT_CVE_MAX_PACKAGES="$CVE_MAX_PACKAGES" python3 -c "$py_cve")" || cve_rc=$?
    fi
    if [[ "$cve_rc" -eq 124 || "$cve_rc" -eq 137 ]]; then
        CVE_RESULT_JSON='{"findings":[],"cve_summary":{"timed_out":true,"coverage_note":"OSV CVE check timed out after 90s"},"partial_coverage":[{"area":"cve","reason":"timeout","detail":"OSV CVE check timed out after 90s"}]}'
        warn "OSV CVE check timed out after 90s (check outbound IPv6/DNS connectivity)" "cve.timeout" "api.osv.dev"
        record_partial "cve" "timeout" "OSV CVE check timed out after 90s"
        return 0
    fi
    if [[ "$cve_rc" -ne 0 || -z "$cve_out" ]]; then
        CVE_RESULT_JSON='{}'
        warn "OSV CVE check failed (exit code $cve_rc)" "cve.engine_failed" "api.osv.dev"
        record_partial "cve" "engine_error" "run_cve_audit exited with code $cve_rc"
        return 0
    fi
    CVE_RESULT_JSON="$cve_out"
}

run_db_audits() {
    set_category "database"
    local db_found=0
    local ps_args
    ps_args="$(ps -eo args 2>/dev/null || true)"

    # PostgreSQL (standard paths + running process -D / config_file / hba_file)
    local pg_confs=() pg_hbas=()
    if command -v postgres >/dev/null 2>&1 || command -v psql >/dev/null 2>&1 || [[ -d /etc/postgresql || -d /var/lib/pgsql ]] || grep -qE '(^|/)postgres([[:space:]]|$)' <<< "$ps_args"; then
        db_found=1
        info "Checking PostgreSQL..."
        local p pg_line pg_dir pg_cf pg_hb
        for p in /etc/postgresql/*/*/postgresql.conf /var/lib/pgsql/*/data/postgresql.conf /var/lib/pgsql/data/postgresql.conf; do
            add_unique_file pg_confs "$p"
        done
        for p in /etc/postgresql/*/*/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf; do
            add_unique_file pg_hbas "$p"
        done
        while IFS= read -r pg_line; do
            [[ -z "$pg_line" ]] && continue
            pg_dir="$(sed -nE 's/.*[[:space:]]-D[[:space:]]+([^[:space:]]+).*/\1/p' <<< "$pg_line" | head -n 1 || true)"
            if [[ -n "$pg_dir" ]]; then
                add_unique_file pg_confs "${pg_dir%/}/postgresql.conf"
                add_unique_file pg_hbas "${pg_dir%/}/pg_hba.conf"
            fi
            pg_cf="$(sed -nE 's/.*config_file=([^[:space:]]+).*/\1/p' <<< "$pg_line" | head -n 1 || true)"
            [[ -n "$pg_cf" ]] && add_unique_file pg_confs "$pg_cf"
            pg_hb="$(sed -nE 's/.*hba_file=([^[:space:]]+).*/\1/p' <<< "$pg_line" | head -n 1 || true)"
            [[ -n "$pg_hb" ]] && add_unique_file pg_hbas "$pg_hb"
        done < <(grep -E '(^|/)postgres([[:space:]]|$)' <<< "$ps_args" || true)

        local conf hba txt
        for conf in "${pg_confs[@]}"; do
            if [[ ! -r "$conf" ]]; then
                info "Cannot read $conf (run as root)"
                record_skipped "postgresql_config:${conf}" "file not readable (requires root)"
                record_partial "database" "unreadable_config" "$conf"
                continue
            fi
            txt="$(grep -vE '^[[:space:]]*(#|$)' "$conf" 2>/dev/null || true)"
            local listen_line ssl_line ssl_min pw_enc
            listen_line="$(grep -iE '^[[:space:]]*listen_addresses[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
            if [[ -n "$listen_line" ]]; then
                if grep -qiE "['\"]?(\*|0\.0\.0\.0|::)['\"]?" <<< "$listen_line"; then
                    warn "PostgreSQL $conf listens on all interfaces"
                else
                    pass "PostgreSQL $conf restricts listen_addresses"
                fi
            fi
            ssl_line="$(grep -iE '^[[:space:]]*ssl[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
            if grep -qiE '=[[:space:]]*['"'"'"]?on' <<< "$ssl_line"; then
                pass "PostgreSQL TLS enabled ($conf)"
            else
                warn "PostgreSQL TLS not enabled in $conf"
            fi
            ssl_min="$(grep -iE '^[[:space:]]*ssl_min_protocol_version[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
            if grep -qiE "TLSv1(\.1)?['\"]?[[:space:]]*$" <<< "$ssl_min"; then
                warn "PostgreSQL $conf allows legacy TLS 1.0/1.1"
            fi
            local ssl_max ssl_groups ssl_ecdh
            ssl_max="$(grep -iE '^[[:space:]]*ssl_max_protocol_version[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
            if [[ -n "$ssl_max" ]] && grep -qiE "TLSv1(\.[0-2])?['\"]?[[:space:]]*$" <<< "$ssl_max"; then
                warn "PostgreSQL $conf pins ssl_max_protocol_version <= TLSv1.2 (blocks ML-KEM PQ)"
            fi
            if grep -qiE '=[[:space:]]*['"'"'"]?on' <<< "$ssl_line" && [[ "$HAS_OSSL_PQ" == "true" ]]; then
                ssl_groups="$(grep -iE '^[[:space:]]*ssl_groups[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
                ssl_ecdh="$(grep -iE '^[[:space:]]*ssl_ecdh_curve[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
                if [[ -n "$ssl_groups" ]]; then
                    if grep -qi 'X25519MLKEM768' <<< "$ssl_groups"; then
                        pass "PostgreSQL ssl_groups enables X25519MLKEM768 ($conf)"
                    else
                        warn "PostgreSQL ssl_groups omits X25519MLKEM768 (disables PQ in $conf)"
                    fi
                elif [[ -n "$ssl_ecdh" ]]; then
                    warn "PostgreSQL sets legacy ssl_ecdh_curve; on PG 18+ use ssl_groups with X25519MLKEM768 ($conf)"
                else
                    info "PostgreSQL inherits OpenSSL 3.5+ default TLS groups (verify with openssl s_client -starttls postgres -tls1_3 -groups X25519MLKEM768)"
                fi
            fi
            pw_enc="$(grep -iE '^[[:space:]]*password_encryption[[:space:]]*=' <<< "$txt" | tail -n 1 || true)"
            if grep -qi 'scram-sha-256' <<< "$pw_enc"; then
                pass "PostgreSQL uses scram-sha-256 ($conf)"
            elif grep -qi 'md5' <<< "$pw_enc"; then
                warn "PostgreSQL uses legacy md5 password_encryption ($conf)"
            fi
        done

        for hba in "${pg_hbas[@]}"; do
            if [[ ! -r "$hba" ]]; then
                info "Cannot read $hba (run as root)"
                record_skipped "postgresql_hba:${hba}" "file not readable (requires root)"
                record_partial "database" "unreadable_config" "$hba"
                continue
            fi
            txt="$(grep -vE '^[[:space:]]*(#|$)' "$hba" 2>/dev/null || true)"
            if grep -qE '^[[:space:]]*(host|hostnossl|hostssl)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+trust([[:space:]]|$)' <<< "$txt"; then
                fail "PostgreSQL $hba allows passwordless TCP 'trust' auth"
            else
                pass "PostgreSQL $hba has no TCP 'trust' rules"
            fi
            if grep -qE '^[[:space:]]*(host|hostnossl|hostssl)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+(md5|password)([[:space:]]|$)' <<< "$txt"; then
                warn "PostgreSQL $hba uses md5 or cleartext password auth on TCP"
            fi
            if grep -qE '^[[:space:]]*(host|hostnossl)[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+(0\.0\.0\.0/0|::/0)[[:space:]]' <<< "$txt"; then
                warn "PostgreSQL $hba allows non-TLS connections from 0.0.0.0/0 or ::/0"
            fi
        done
    fi

    # MySQL / MariaDB (standard paths + --defaults-file from process args)
    if command -v mysqld >/dev/null 2>&1 || command -v mariadbd >/dev/null 2>&1 || [[ -d /etc/mysql ]] || grep -qE '(^|/)(mysqld|mariadbd)([[:space:]]|$)' <<< "$ps_args"; then
        db_found=1
        info "Checking MySQL/MariaDB..."
        if command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet mariadb 2>/dev/null || systemctl is-active --quiet mysql 2>/dev/null; then
                pass "MySQL/MariaDB service is active"
            else
                info "MySQL/MariaDB service is not active"
            fi
        fi
        local my_files=() my_txt="" f my_df
        for f in /etc/my.cnf /etc/my.cnf.d/*.cnf /etc/mysql/my.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf; do
            [[ -r "$f" ]] && add_unique_file my_files "$f"
        done
        while IFS= read -r my_df; do
            [[ -n "$my_df" && -r "$my_df" ]] && add_unique_file my_files "$my_df"
        done < <(grep -oE -- '--defaults(-extra)?-file=[^[:space:]]+' <<< "$ps_args" | cut -d= -f2 || true)
        if [[ "${#my_files[@]}" -gt 0 ]]; then
            my_txt="$(grep -hE -v '^[[:space:]]*(#|$|;)' "${my_files[@]}" 2>/dev/null || true)"
            if grep -qiE '^[[:space:]]*skip-grant-tables\b' <<< "$my_txt"; then
                fail "MySQL/MariaDB enables skip-grant-tables"
            else
                pass "MySQL/MariaDB does not enable skip-grant-tables"
            fi
            local my_bind
            my_bind="$(grep -iE '^[[:space:]]*bind[-_]address[[:space:]]*=' <<< "$my_txt" | tail -n 1 || true)"
            if [[ -n "$my_bind" ]]; then
                if grep -qiE '=[[:space:]]*(0\.0\.0\.0|::|\*)' <<< "$my_bind"; then
                    warn "MySQL/MariaDB bind-address exposes all interfaces"
                elif grep -qiE '=[[:space:]]*(127\.0\.0\.1|::1|localhost)' <<< "$my_bind"; then
                    pass "MySQL/MariaDB bound to loopback"
                fi
            fi
            if grep -qiE '^[[:space:]]*local[-_]infile[[:space:]]*=[[:space:]]*(1|on|true)' <<< "$my_txt"; then
                warn "MySQL/MariaDB local_infile is enabled"
            fi
            local my_tls
            my_tls="$(grep -iE '^[[:space:]]*tls[-_]version[[:space:]]*=' <<< "$my_txt" | tail -n 1 || true)"
            if [[ -n "$my_tls" ]] && grep -qiE 'TLSv1(\.1)?([^0-9.]|$)' <<< "$my_tls"; then
                fail "MySQL/MariaDB tls_version allows legacy TLS 1.0/1.1"
            elif [[ -n "$my_tls" ]] && ! grep -qi 'TLSv1\.3' <<< "$my_tls"; then
                warn "MySQL/MariaDB tls_version omits TLSv1.3 (blocks X25519MLKEM768 PQ)"
            elif [[ "$HAS_OSSL_PQ" == "true" ]]; then
                pass "MySQL/MariaDB allows TLS 1.3 (inherits OpenSSL 3.5+ X25519MLKEM768 when TLS active)"
            fi
        fi
    fi

    # ClickHouse (standard paths + --config-file from process args)
    if command -v clickhouse-server >/dev/null 2>&1 || [[ -d /etc/clickhouse-server ]] || grep -qE '(^|/)clickhouse-server([[:space:]]|$)' <<< "$ps_args"; then
        db_found=1
        info "Checking ClickHouse..."
        if command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet clickhouse-server 2>/dev/null; then
                pass "clickhouse-server service is active"
            else
                info "clickhouse-server service is not active"
            fi
        fi
        local ch_cfg_files=() ch_usr_files=() f ch_cfg="" ch_usr="" ch_cf ch_dir
        for f in /etc/clickhouse-server/config.xml /etc/clickhouse-server/config.d/*.xml; do
            [[ -r "$f" ]] && add_unique_file ch_cfg_files "$f"
        done
        for f in /etc/clickhouse-server/users.xml /etc/clickhouse-server/users.d/*.xml; do
            [[ -r "$f" ]] && add_unique_file ch_usr_files "$f"
        done
        while IFS= read -r ch_cf; do
            [[ -n "$ch_cf" ]] || continue
            [[ -r "$ch_cf" ]] && add_unique_file ch_cfg_files "$ch_cf"
            ch_dir="$(dirname "$ch_cf")"
            for f in "$ch_dir"/config.d/*.xml; do
                [[ -r "$f" ]] && add_unique_file ch_cfg_files "$f"
            done
            [[ -r "$ch_dir/users.xml" ]] && add_unique_file ch_usr_files "$ch_dir/users.xml"
            for f in "$ch_dir"/users.d/*.xml; do
                [[ -r "$f" ]] && add_unique_file ch_usr_files "$f"
            done
        done < <(grep -oE -- '--config(-file)?=[^[:space:]]+' <<< "$(grep -E 'clickhouse-server' <<< "$ps_args" || true)" | cut -d= -f2 || true)
        if [[ "${#ch_cfg_files[@]}" -gt 0 ]]; then
            ch_cfg="$(cat "${ch_cfg_files[@]}" 2>/dev/null || true)"
            local ch_has_tls="false"
            if grep -qE '<(https_port|tcp_port_secure)>' <<< "$ch_cfg"; then
                ch_has_tls="true"
                pass "ClickHouse defines TLS port(s) (https_port/tcp_port_secure)"
            else
                info "ClickHouse has no https_port or tcp_port_secure configured"
            fi
            if [[ "$ch_has_tls" == "true" ]] || grep -q '<openSSL>' <<< "$ch_cfg"; then
                if grep -qiE '<disableProtocols>[^<]*tlsv1_3' <<< "$ch_cfg"; then
                    warn "ClickHouse disableProtocols disables TLS 1.3 (blocks PQ)"
                elif grep -qE '<ecdhCurve>' <<< "$ch_cfg" && ! grep -qiE '<ecdhCurve>[^<]*X25519MLKEM768' <<< "$ch_cfg"; then
                    warn "ClickHouse sets classical-only <ecdhCurve> (disables PQ)"
                else
                    info "ClickHouse TLS configured; verify PQ live with openssl s_client -tls1_3 -groups X25519MLKEM768"
                fi
            fi
            if grep -qE '<listen_host>[[:space:]]*(0\.0\.0\.0|::)[[:space:]]*</listen_host>' <<< "$ch_cfg"; then
                if [[ "$ch_has_tls" == "true" ]]; then
                    warn "ClickHouse listen_host binds all interfaces"
                else
                    warn "ClickHouse listen_host binds all interfaces without TLS ports"
                fi
            elif grep -qE '<listen_host>[[:space:]]*(127\.0\.0\.1|::1)[[:space:]]*</listen_host>' <<< "$ch_cfg"; then
                pass "ClickHouse listen_host includes loopback"
            fi
        fi
        if [[ "${#ch_usr_files[@]}" -gt 0 ]]; then
            ch_usr="$(cat "${ch_usr_files[@]}" 2>/dev/null || true)"
            if grep -qE '<default[^>]*remove=["'\'']?1' <<< "$ch_usr"; then
                pass "ClickHouse default user removed"
            elif grep -qE '<no_password[[:space:]]*/?>' <<< "$ch_usr"; then
                fail "ClickHouse users config allows passwordless <no_password/> access"
            elif grep -qE '<password_sha256_hex>[^<]+</password_sha256_hex>|<password_double_sha1_hex>[^<]+</password_double_sha1_hex>|<password>[^<]+</password>' <<< "$ch_usr"; then
                pass "ClickHouse users config sets password/hash"
            else
                warn "ClickHouse default user appears to have no password set; verify users.d/"
            fi
        fi
    fi

    # Redis and Valkey
    local kv_pair kv_name kv_bin kc1 kc2 kv_conf_candidates=() kc kv_txt kv_bind kv_perm kv_auth kv_wild
    for kv_pair in "Redis:redis-server:/etc/redis/redis.conf:/etc/redis.conf" "Valkey:valkey-server:/etc/valkey/valkey.conf:/etc/valkey.conf"; do
        IFS=':' read -r kv_name kv_bin kc1 kc2 <<< "$kv_pair"
        if ! command -v "$kv_bin" >/dev/null 2>&1 && [[ ! -f "$kc1" && ! -f "$kc2" ]]; then
            continue
        fi
        db_found=1
        info "Checking ${kv_name}..."
        kv_conf_candidates=()
        [[ -f "$kc1" ]] && add_unique_file kv_conf_candidates "$kc1"
        [[ -f "$kc2" ]] && add_unique_file kv_conf_candidates "$kc2"
        local kv_dyn
        while IFS= read -r kv_dyn; do
            [[ -n "$kv_dyn" ]] && add_unique_file kv_conf_candidates "$kv_dyn"
        done < <(grep -E "(^|/)${kv_bin}([[:space:]]|$)" <<< "$ps_args" | grep -oE '/[^[:space:]]+\.conf' || true)
        for kc in "${kv_conf_candidates[@]}"; do
            if [[ ! -r "$kc" ]]; then
                info "Cannot read $kc (run as root)"
                record_skipped "kv_config:${kc}" "file not readable (requires root)"
                record_partial "database" "unreadable_config" "$kc"
                continue
            fi
            kv_txt="$(grep -vE '^[[:space:]]*(#|$)' "$kc" 2>/dev/null || true)"
            kv_bind="$(grep -iE '^[[:space:]]*bind[[:space:]]+' <<< "$kv_txt" | tail -n 1 || true)"
            kv_wild="false"
            if [[ -z "$kv_bind" ]] || grep -qE '(^|[[:space:]])(0\.0\.0\.0|::|\*|-\::1)([[:space:]]|$)' <<< "$kv_bind"; then
                if [[ -n "$kv_bind" ]] && grep -qE '(^|[[:space:]])(0\.0\.0\.0|::|\*)([[:space:]]|$)' <<< "$kv_bind"; then
                    kv_wild="true"
                fi
            fi
            if [[ "$kv_wild" == "true" ]]; then
                warn "${kv_name} ($kc) binds a wildcard address"
            elif [[ -n "$kv_bind" ]]; then
                pass "${kv_name} ($kc) restricts bind address"
            fi

            kv_auth="false"
            if grep -qiE '^[[:space:]]*(requirepass|aclfile)[[:space:]]+[^[:space:]]+' <<< "$kv_txt" || grep -qiE '^[[:space:]]*user[[:space:]]+default[[:space:]].*>' <<< "$kv_txt"; then
                kv_auth="true"
                pass "${kv_name} ($kc) configures authentication"
            elif [[ "$kv_wild" == "true" ]]; then
                fail "${kv_name} ($kc) binds wildcard without requirepass/ACL"
            else
                warn "${kv_name} ($kc) has no requirepass/ACL configured"
            fi

            if grep -qiE '^[[:space:]]*protected-mode[[:space:]]+no\b' <<< "$kv_txt"; then
                if [[ "$kv_wild" == "true" ]]; then
                    fail "${kv_name} ($kc) disables protected-mode on wildcard bind"
                else
                    warn "${kv_name} ($kc) sets protected-mode no"
                fi
            fi

            if [[ "$kv_auth" == "true" ]]; then
                kv_perm="$(stat -c '%a' "$kc" 2>/dev/null || true)"
                if [[ -n "$kv_perm" ]] && [[ "$((8#${kv_perm} & 4))" -ne 0 ]]; then
                    warn "${kv_name} config $kc contains auth settings and is world-readable ($kv_perm)"
                fi
            fi

            if [[ "$kv_wild" == "true" ]] && ! grep -qiE '^[[:space:]]*tls-port[[:space:]]+[1-9]' <<< "$kv_txt"; then
                warn "${kv_name} ($kc) binds non-loopback without tls-port"
            elif grep -qiE '^[[:space:]]*tls-port[[:space:]]+[1-9]' <<< "$kv_txt"; then
                local kv_tproto
                kv_tproto="$(grep -iE '^[[:space:]]*tls-protocols[[:space:]]+' <<< "$kv_txt" | tail -n 1 || true)"
                if [[ -n "$kv_tproto" ]] && ! grep -qi 'TLSv1\.3' <<< "$kv_tproto"; then
                    warn "${kv_name} ($kc) tls-protocols omits TLSv1.3 (blocks PQ)"
                elif [[ "$HAS_OSSL_PQ" == "true" ]]; then
                    pass "${kv_name} ($kc) TLS allows TLS 1.3 (inherits OpenSSL 3.5+ X25519MLKEM768)"
                fi
            fi
        done
    done

    # Dragonfly
    if command -v dragonfly >/dev/null 2>&1 || pgrep -x dragonfly >/dev/null 2>&1; then
        db_found=1
        info "Checking Dragonfly..."
        local df_src=""
        df_src+="$(ps -eo args 2>/dev/null | grep -E '(^|/)dragonfly([[:space:]]|$)' | grep -v grep || true)"$'\n'
        for f in /etc/dragonfly/dragonfly.conf /etc/default/dragonfly /etc/systemd/system/dragonfly*.service /lib/systemd/system/dragonfly*.service; do
            [[ -f "$f" && -r "$f" ]] && df_src+="$(cat "$f" 2>/dev/null || true)"$'\n'
        done

        local df_loopback="false" df_wild="false"
        if grep -qE '(--bind[= ]|DFLY_bind=)(127\.0\.0\.1|::1|localhost)\b' <<< "$df_src"; then
            df_loopback="true"
            pass "Dragonfly configured with loopback bind"
        elif grep -qE '(--bind[= ]|DFLY_bind=)(0\.0\.0\.0|::)' <<< "$df_src" || ! grep -qE '(--bind[= ]|DFLY_bind=)' <<< "$df_src"; then
            df_wild="true"
            warn "Dragonfly binds all interfaces (explicit or default)"
        fi

        local df_auth="false"
        if grep -qE '(--requirepass[= ]|DFLY_requirepass=|--aclfile[= ]|DFLY_aclfile=)' <<< "$df_src"; then
            df_auth="true"
            pass "Dragonfly configures requirepass or ACL file"
        fi
        if grep -qE '(--admin_nopass|DFLY_admin_nopass=true)' <<< "$df_src"; then
            fail "Dragonfly enables --admin_nopass"
        fi
        if [[ "$df_auth" == "false" ]]; then
            if [[ "$df_wild" == "true" ]]; then
                fail "Dragonfly binds all interfaces without requirepass/ACL"
            else
                warn "Dragonfly has no requirepass/ACL detected"
            fi
        fi

        if grep -qE '(--tls([= ]true)?|DFLY_tls=true)' <<< "$df_src"; then
            if [[ "$HAS_OSSL_PQ" == "true" ]]; then
                pass "Dragonfly TLS active on OpenSSL 3.5+ host (verify PQ with openssl s_client -tls1_3 -groups X25519MLKEM768)"
            else
                pass "Dragonfly TLS enabled"
            fi
        elif [[ "$df_wild" == "true" ]]; then
            warn "Dragonfly binds non-loopback without TLS (--tls)"
        fi
    fi

    # MongoDB
    if command -v mongod >/dev/null 2>&1 || [[ -f /etc/mongod.conf ]]; then
        db_found=1
        info "Checking MongoDB..."
        if [[ -f /etc/mongod.conf && -r /etc/mongod.conf ]]; then
            local mg_txt mg_wild="false"
            mg_txt="$(grep -vE '^[[:space:]]*(#|$)' /etc/mongod.conf 2>/dev/null || true)"
            if grep -qE 'bindIp:.*(0\.0\.0\.0|::)' <<< "$mg_txt" || grep -qE 'bindIpAll:[[:space:]]*true' <<< "$mg_txt"; then
                mg_wild="true"
                warn "MongoDB bindIp exposes all interfaces"
            elif grep -qE 'bindIp:.*(127\.0\.0\.1|::1)' <<< "$mg_txt"; then
                pass "MongoDB bound to loopback"
            fi
            if grep -qE 'authorization:[[:space:]]*enabled' <<< "$mg_txt"; then
                pass "MongoDB authorization enabled"
            elif [[ "$mg_wild" == "true" ]]; then
                fail "MongoDB binds wildcard without authorization: enabled"
            else
                warn "MongoDB authorization not explicitly enabled"
            fi
            if [[ "$mg_wild" == "true" ]] && ! grep -qE '(mode:[[:space:]]*requireTLS|mode:[[:space:]]*preferTLS)' <<< "$mg_txt"; then
                warn "MongoDB binds non-loopback without TLS mode"
            fi
            if grep -qE 'disabledProtocols:.*TLS1_3' <<< "$mg_txt"; then
                warn "MongoDB disabledProtocols disables TLS 1.3 (blocks PQ)"
            elif grep -qE '(mode:[[:space:]]*requireTLS|mode:[[:space:]]*preferTLS)' <<< "$mg_txt" && [[ "$HAS_OSSL_PQ" == "true" ]]; then
                pass "MongoDB TLS allows TLS 1.3 (inherits OpenSSL 3.5+ X25519MLKEM768)"
            fi
        fi
    fi

    # Memcached
    if command -v memcached >/dev/null 2>&1 || [[ -f /etc/memcached.conf || -f /etc/sysconfig/memcached ]]; then
        db_found=1
        info "Checking Memcached..."
        local mc_src=""
        for f in /etc/memcached.conf /etc/sysconfig/memcached; do
            [[ -f "$f" && -r "$f" ]] && mc_src+="$(grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null || true)"$'\n'
        done
        if [[ -n "$mc_src" ]]; then
            if grep -qE '(^|[[:space:]])-l[[:space:]]+(127\.0\.0\.1|::1)\b' <<< "$mc_src"; then
                pass "Memcached bound to loopback"
            else
                warn "Memcached does not explicitly bind loopback (-l 127.0.0.1)"
            fi
            if grep -qE '(^|[[:space:]])-U[[:space:]]+0\b' <<< "$mc_src"; then
                pass "Memcached UDP disabled (-U 0)"
            else
                warn "Memcached UDP not explicitly disabled (-U 0)"
            fi
        fi
    fi

    # Elasticsearch / OpenSearch
    local es_f es_txt
    for es_f in /etc/elasticsearch/elasticsearch.yml /etc/opensearch/opensearch.yml; do
        [[ -f "$es_f" ]] || continue
        db_found=1
        info "Checking $es_f..."
        if [[ ! -r "$es_f" ]]; then
            info "Cannot read $es_f (run as root)"
            record_skipped "search_config:${es_f}" "file not readable (requires root)"
            record_partial "database" "unreadable_config" "$es_f"
            continue
        fi
        es_txt="$(grep -vE '^[[:space:]]*(#|$)' "$es_f" 2>/dev/null || true)"
        if grep -qiE 'xpack\.security\.enabled:[[:space:]]*false|plugins\.security\.disabled:[[:space:]]*true' <<< "$es_txt"; then
            fail "$es_f disables built-in security"
        else
            pass "$es_f does not disable built-in security"
        fi
        if grep -qiE 'network\.host:.*(0\.0\.0\.0|::)' <<< "$es_txt"; then
            warn "$es_f binds network.host to all interfaces"
        fi
        if grep -qi 'supported_protocols' <<< "$es_txt" && ! grep -qiE 'supported_protocols.*TLSv1\.3' <<< "$es_txt"; then
            warn "$es_f omits TLSv1.3 in supported_protocols (blocks PQ)"
        fi
    done

    if [[ "$db_found" -eq 0 ]]; then
        info "No supported database or data-store installations detected"
    fi
}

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

# Note: finalize_report is defined later, so --probe-origin and --only-db run after all function definitions.
if [[ -z "$PROBE_ORIGIN" && "$ONLY_DB" != "true" ]]; then
    set_category "os"
    if [[ -f /etc/os-release ]]; then
        info "OS: ${OS_PRETTY} | kernel: ${KERNEL_VER} | arch: ${ARCH_VAL}"
    else
        warn "/etc/os-release missing" "os.release_missing" "/etc/os-release"
    fi
fi

if [[ -z "$PROBE_ORIGIN" && "$ONLY_DB" != "true" ]]; then
set_category "crypto"
if [[ -n "$OPENSSL_VER" ]]; then
    info "OpenSSL: $OPENSSL_VER"
    if [[ "$HAS_OSSL_PQ" == "true" ]]; then
        pass "Host OpenSSL supports hybrid PQ KEM (X25519MLKEM768)"
    else
        info "Host OpenSSL lacks X25519MLKEM768 (requires OpenSSL 3.5+)"
    fi
fi

if command -v update-crypto-policies >/dev/null 2>&1; then
    CPOL="$(update-crypto-policies --show 2>/dev/null || true)"
    case "$CPOL" in
        LEGACY*) fail "System crypto policy is $CPOL" ;;
        *:PQ*|*:TEST-PQ*|FUTURE*) pass "System crypto policy: $CPOL" ;;
        *) info "System crypto policy: ${CPOL:-unknown}" ;;
    esac
fi

# Pending updates (offline cache check across package managers)
set_category "updates"
if command -v apt >/dev/null 2>&1; then
    APT_OUT="$(apt list --upgradable 2>/dev/null || true)"
    UPG_COUNT="$(sed '1d' <<< "$APT_OUT" | grep -c . || true)"
    if [[ "$UPG_COUNT" -eq 0 ]]; then
        pass "apt packages up to date (0 upgradable)"
    else
        warn "$UPG_COUNT upgradable apt package(s) pending"
    fi
elif command -v dnf >/dev/null 2>&1; then
    DNF_RC=0
    dnf -q check-update --cacheonly >/dev/null 2>&1 || DNF_RC=$?
    if [[ "$DNF_RC" -eq 0 ]]; then
        pass "dnf packages up to date (cached metadata)"
    elif [[ "$DNF_RC" -eq 100 ]]; then
        warn "dnf updates available (run 'dnf check-update' to review)"
    else
        info "dnf offline cache check returned $DNF_RC"
    fi
elif command -v apk >/dev/null 2>&1; then
    APK_OUT="$(apk version -l '<' 2>/dev/null || true)"
    UPG_COUNT="$(sed '1d' <<< "$APK_OUT" | grep -c . || true)"
    if [[ "$UPG_COUNT" -eq 0 ]]; then
        pass "apk packages up to date (cached index)"
    else
        warn "$UPG_COUNT upgradable apk package(s) pending"
    fi
elif command -v pacman >/dev/null 2>&1; then
    PAC_OUT="$(pacman -Qu 2>/dev/null || true)"
    UPG_COUNT="$(grep -c . <<< "$PAC_OUT" || true)"
    if [[ "$UPG_COUNT" -eq 0 ]]; then
        pass "pacman packages up to date (cached db)"
    else
        warn "$UPG_COUNT upgradable pacman package(s) pending"
    fi
fi

if [[ -f /var/run/reboot-required ]]; then
    warn "System reboot required (/var/run/reboot-required exists)"
elif command -v needs-restarting >/dev/null 2>&1; then
    NR_RC=0
    needs-restarting -r >/dev/null 2>&1 || NR_RC=$?
    if [[ "$NR_RC" -eq 1 ]]; then
        warn "System reboot required (needs-restarting -r)"
    else
        pass "No reboot required"
    fi
elif [[ -d /lib/modules && ! -d "/lib/modules/${KERNEL_VER}" ]]; then
    warn "Running kernel ${KERNEL_VER} modules directory missing under /lib/modules; reboot required"
else
    pass "No reboot required"
fi

# Disk and RAM headroom
set_category "resources"
DISK_PCT="$(df -P / 2>/dev/null | awk 'NR==2{gsub("%","",$5); print $5}' || true)"
if [[ "$DISK_PCT" =~ ^[0-9]+$ ]]; then
    if [[ "$DISK_PCT" -ge 90 ]]; then
        fail "Root filesystem at ${DISK_PCT}%"
    elif [[ "$DISK_PCT" -ge 80 ]]; then
        warn "Root filesystem at ${DISK_PCT}%"
    else
        pass "Root filesystem usage healthy (${DISK_PCT}%)"
    fi
fi

RAM_MB="$(awk '/^MemAvailable:/{printf "%d", $2/1024; exit}' /proc/meminfo 2>/dev/null || true)"
if [[ "$RAM_MB" =~ ^[0-9]+$ ]]; then
    if [[ "$RAM_MB" -lt 128 ]]; then
        warn "Low available RAM (${RAM_MB} MB)"
    else
        pass "Available RAM healthy (${RAM_MB} MB)"
    fi
fi

# Failed systemd units
set_category "systemd"
if command -v systemctl >/dev/null 2>&1; then
    FAILED_UNITS="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, - || true)"
    if [[ -z "$FAILED_UNITS" ]]; then
        pass "No failed systemd units"
    else
        fail "Failed systemd units: $FAILED_UNITS"
    fi
fi

# Accounts and sensitive file permissions
set_category "accounts"
if [[ "$IS_ROOT" == "true" ]]; then
    EXTRA_UID0="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd 2>/dev/null | paste -sd, - || true)"
    if [[ -z "$EXTRA_UID0" ]]; then
        pass "Only root has UID 0"
    else
        fail "Non-root UID 0 account(s) found: $EXTRA_UID0"
    fi

    if [[ -r /etc/shadow ]]; then
        EMPTY_PW="$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null | paste -sd, - || true)"
        if [[ -z "$EMPTY_PW" ]]; then
            pass "No empty password hashes in /etc/shadow"
        else
            fail "Account(s) with empty password in /etc/shadow: $EMPTY_PW"
        fi
    fi

    WW_FILES=""
    SEARCH_PATHS=()
    for sp in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/systemd/system; do
        [[ -d "$sp" ]] && SEARCH_PATHS+=("$sp")
    done
    if [[ "${#SEARCH_PATHS[@]}" -gt 0 ]]; then
        WW_FILES="$(find "${SEARCH_PATHS[@]}" -maxdepth 2 -type f -perm -0002 2>/dev/null | paste -sd, - || true)"
    fi
    if [[ -z "$WW_FILES" ]]; then
        pass "No world-writable cron or systemd unit files"
    else
        fail "World-writable cron/unit file(s): $WW_FILES"
    fi

    # High-impact exposure and privilege-escalation checks
    WEB_ROOTS=()
    for wr in /var/www /srv; do
        [[ -d "$wr" ]] && WEB_ROOTS+=("$wr")
    done
    if [[ "${#WEB_ROOTS[@]}" -gt 0 ]]; then
        EXPOSED_GIT="$(find "${WEB_ROOTS[@]}" -xdev -maxdepth 3 -type d -name '.git' 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$EXPOSED_GIT" ]]; then
            fail "Exposed .git directory inside web root: $EXPOSED_GIT"
        else
            pass "No .git directories found in web roots"
        fi
        EXPOSED_DUMPS="$(find "${WEB_ROOTS[@]}" -xdev -maxdepth 3 -type f \( -name '*.sql' -o -name '*.sql.gz' -o -name '*.dump' \) 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$EXPOSED_DUMPS" ]]; then
            fail "Exposed database dump file(s) inside web root: $EXPOSED_DUMPS"
        else
            pass "No database dump files found in web roots"
        fi
    fi

    ENV_ROOTS=()
    for er in /var/www /srv /opt; do
        [[ -d "$er" ]] && ENV_ROOTS+=("$er")
    done
    if [[ "${#ENV_ROOTS[@]}" -gt 0 ]]; then
        WR_ENV_LIST="$(find "${ENV_ROOTS[@]}" -xdev -maxdepth 3 -type f \( -name '.env' -o -name '.env.*' \) ! -name '.env.example' ! -name '.env.sample' ! -name '.env.template' -perm -0004 2>/dev/null || true)"
        WR_ENV="$(paste -sd, - <<< "$WR_ENV_LIST" || true)"
        if [[ -n "$WR_ENV_LIST" ]]; then
            if [[ "$DO_FIX" == "true" ]]; then
                while IFS= read -r env_f; do
                    [[ -n "$env_f" && -f "$env_f" ]] && chmod o-rwx "$env_f" 2>/dev/null || true
                done <<< "$WR_ENV_LIST"
                pass "Tightened world-readable .env file(s) with chmod o-rwx: $WR_ENV"
            else
                fail "World-readable .env file(s): $WR_ENV"
            fi
        else
            pass "No world-readable .env files in web/app roots"
        fi
    fi

    SSH_DIRS=()
    [[ -d /root/.ssh ]] && SSH_DIRS+=("/root/.ssh")
    for hd in /home/*/.ssh; do
        [[ -d "$hd" ]] && SSH_DIRS+=("$hd")
    done
    if [[ "${#SSH_DIRS[@]}" -gt 0 ]]; then
        BAD_KEYS_LIST="$(find "${SSH_DIRS[@]}" -maxdepth 1 -type f \( -name 'id_rsa*' -o -name 'id_ed25519*' -o -name 'id_ecdsa*' -o -name 'id_mldsa*' -o -name '*.pem' -o -name '*.key' \) ! -name '*.pub' -perm /0077 2>/dev/null || true)"
        BAD_KEYS="$(paste -sd, - <<< "$BAD_KEYS_LIST" || true)"
        if [[ -n "$BAD_KEYS_LIST" ]]; then
            if [[ "$DO_FIX" == "true" ]]; then
                while IFS= read -r key_f; do
                    [[ -n "$key_f" && -f "$key_f" ]] && chmod 0600 "$key_f" 2>/dev/null || true
                done <<< "$BAD_KEYS_LIST"
                pass "Tightened SSH private key permissions to 0600: $BAD_KEYS"
            else
                fail "SSH private key(s) readable/writable by group/other: $BAD_KEYS"
            fi
        else
            pass "SSH private key permissions are strict"
        fi
    fi

    if [[ -d /etc/ssh ]]; then
        BAD_HOST_KEYS="$(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' ! -name '*.pub' -perm /0026 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$BAD_HOST_KEYS" ]]; then
            fail "SSH host private key(s) have overly permissive mode: $BAD_HOST_KEYS"
        else
            pass "SSH host private key permissions are strict"
        fi
    fi

    CRED_BAD_LIST=""
    for cred_home in /root /home/*; do
        [[ -d "$cred_home" ]] || continue
        for cred_rel in .aws/credentials .kube/config .docker/config.json .pgpass .my.cnf .netrc .git-credentials; do
            cred_path="${cred_home}/${cred_rel}"
            [[ -f "$cred_path" ]] || continue
            if [[ -n "$(find "$cred_path" -maxdepth 0 -type f -perm /0077 2>/dev/null || true)" ]]; then
                CRED_BAD_LIST+="${cred_path}"$'\n'
            fi
        done
    done
    CRED_BAD_LIST="$(sed '/^$/d' <<< "$CRED_BAD_LIST" || true)"
    if [[ -n "$CRED_BAD_LIST" ]]; then
        CRED_BAD_CSV="$(paste -sd, - <<< "$CRED_BAD_LIST" || true)"
        if [[ "$DO_FIX" == "true" ]]; then
            while IFS= read -r cred_f; do
                [[ -n "$cred_f" && -f "$cred_f" ]] && chmod 0600 "$cred_f" 2>/dev/null || true
            done <<< "$CRED_BAD_LIST"
            pass "Tightened credential file permissions to 0600: $CRED_BAD_CSV"
        else
            fail "Credential file(s) readable/writable by group/other: $CRED_BAD_CSV"
        fi
    else
        pass "User cloud/DB/CLI credential file permissions are strict"
    fi

    TLS_KEY_BAD=""
    for tls_pat in /etc/letsencrypt/archive/*/privkey*.pem /etc/ssl/private/*.key /etc/ssl/private/*.pem; do
        [[ -f "$tls_pat" ]] || continue
        if [[ -n "$(find "$tls_pat" -maxdepth 0 -type f -perm -0004 2>/dev/null || true)" ]]; then
            TLS_KEY_BAD+="${tls_pat}"$'\n'
        fi
    done
    TLS_KEY_BAD="$(sed '/^$/d' <<< "$TLS_KEY_BAD" || true)"
    if [[ -n "$TLS_KEY_BAD" ]]; then
        fail "World-readable TLS private key(s): $(paste -sd, - <<< "$TLS_KEY_BAD" || true)"
    fi

    if [[ -f /etc/ld.so.preload ]]; then
        LD_PRELOAD_LINES="$(grep -vE '^[[:space:]]*(#|$)' /etc/ld.so.preload 2>/dev/null || true)"
        if [[ -n "$LD_PRELOAD_LINES" ]]; then
            LD_PRELOAD_CNT="$(grep -c . <<< "$LD_PRELOAD_LINES" || true)"
            fail "/etc/ld.so.preload is non-empty (${LD_PRELOAD_CNT} active entry/entries; verify no unauthorized shared library preloading)"
        else
            pass "No active /etc/ld.so.preload entries"
        fi
    else
        pass "No active /etc/ld.so.preload entries"
    fi

    SUDO_NOPW=""
    if [[ -f /etc/sudoers ]]; then
        SUDO_NOPW+="$(grep -E '^[^#]*NOPASSWD:[[:space:]]*ALL' /etc/sudoers 2>/dev/null || true)"$'\n'
    fi
    if [[ -d /etc/sudoers.d ]]; then
        for sf in /etc/sudoers.d/*; do
            [[ -f "$sf" && "$sf" != *.dpkg-* && "$sf" != */README ]] || continue
            SUDO_NOPW+="$(grep -E '^[^#]*NOPASSWD:[[:space:]]*ALL' "$sf" 2>/dev/null || true)"$'\n'
        done
    fi
    SUDO_NOPW="$(sed '/^$/d' <<< "$SUDO_NOPW" || true)"
    if [[ -n "$SUDO_NOPW" ]]; then
        warn "sudoers contains NOPASSWD: ALL rule(s)"
    else
        pass "No sudoers NOPASSWD: ALL rules"
    fi

    TMP_SUID="$(find /tmp /var/tmp /dev/shm -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | paste -sd, - || true)"
    if [[ -n "$TMP_SUID" ]]; then
        fail "SUID/SGID binary found in temp path: $TMP_SUID"
    else
        pass "No SUID/SGID binaries in /tmp, /var/tmp, or /dev/shm"
    fi
else
    info "Skipping privileged account and permission checks (run as root)"
    record_skipped "accounts_and_permissions" "requires root privileges"
    record_partial "accounts_and_permissions" "requires_root" "run as root to inspect /etc/shadow, sudoers, SSH private keys, web-root secrets, and temp SUID files"
fi

# Mandatory Access Control (AppArmor / SELinux)
set_category "mac"
if [[ -r /sys/module/apparmor/parameters/enabled ]] && [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == "Y" ]]; then
    pass "AppArmor enabled"
elif command -v getenforce >/dev/null 2>&1; then
    SE_STATE="$(getenforce 2>/dev/null || echo unknown)"
    if [[ "$SE_STATE" == "Enforcing" ]]; then
        pass "SELinux enforcing"
    else
        warn "SELinux is $SE_STATE (expected Enforcing)"
    fi
else
    info "Neither AppArmor nor SELinux active"
fi

# Kernel sysctl hardening
set_category "sysctl"
write_sysctl_hardening() {
    cat <<'EOF' > /etc/sysctl.d/99-hardening.conf
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.randomize_va_space = 2
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 1
fs.protected_regular = 1
kernel.yama.ptrace_scope = 1
net.core.bpf_jit_harden = 2

net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.ip_forward = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0

vm.swappiness = 10
vm.vfs_cache_pressure = 50
EOF
    chmod 0644 /etc/sysctl.d/99-hardening.conf
    sysctl --system >/dev/null 2>&1 || true
}

if [[ -f /etc/sysctl.d/99-hardening.conf ]]; then
    pass "/etc/sysctl.d/99-hardening.conf present"
elif [[ "$DO_FIX" == "true" ]]; then
    write_sysctl_hardening
    pass "Created /etc/sysctl.d/99-hardening.conf and applied sysctl"
else
    warn "/etc/sysctl.d/99-hardening.conf missing"
fi

if command -v sysctl >/dev/null 2>&1; then
    SYSCTL_BAD=0
    for kv in \
        "kernel.kptr_restrict=2" \
        "kernel.dmesg_restrict=1" \
        "kernel.randomize_va_space=2" \
        "fs.suid_dumpable=0" \
        "kernel.yama.ptrace_scope=1" \
        "net.core.bpf_jit_harden=2" \
        "net.ipv4.conf.all.rp_filter=1" \
        "net.ipv4.conf.all.accept_source_route=0" \
        "net.ipv6.conf.all.accept_redirects=0" \
        "net.ipv4.tcp_syncookies=1" \
        "fs.protected_hardlinks=1" \
        "fs.protected_symlinks=1"; do
        key="${kv%%=*}"
        expected="${kv#*=}"
        actual="$(sysctl -n "$key" 2>/dev/null || echo missing)"
        if [[ "$actual" == "missing" && "$IS_ROOT" != "true" && -e "/proc/sys/${key//.//}" && ! -r "/proc/sys/${key//.//}" ]]; then
            record_skipped "sysctl:${key}" "requires root privileges"
            record_partial "sysctl" "requires_root" "$key is not readable as non-root"
        elif [[ "$actual" != "$expected" ]]; then
            warn "sysctl $key=$actual (expected $expected)"
            SYSCTL_BAD=1
        fi
    done
    for kv_min in \
        "fs.protected_fifos=1" \
        "fs.protected_regular=1" \
        "kernel.unprivileged_bpf_disabled=1"; do
        key="${kv_min%%=*}"
        min_val="${kv_min#*=}"
        actual="$(sysctl -n "$key" 2>/dev/null || echo missing)"
        if [[ "$actual" == "missing" && "$IS_ROOT" != "true" && -e "/proc/sys/${key//.//}" && ! -r "/proc/sys/${key//.//}" ]]; then
            record_skipped "sysctl:${key}" "requires root privileges"
            record_partial "sysctl" "requires_root" "$key is not readable as non-root"
        elif [[ ! "$actual" =~ ^[0-9]+$ || "$actual" -lt "$min_val" ]]; then
            warn "sysctl $key=$actual (expected >= $min_val)"
            SYSCTL_BAD=1
        fi
    done
    if [[ "$SYSCTL_BAD" -eq 0 ]]; then
        pass "Live sysctl hardening values match baseline"
    fi
fi

# Mount hardening for temp/shared memory paths
if [[ -r /proc/mounts ]]; then
    MOUNTS_TXT="$(cat /proc/mounts 2>/dev/null || true)"
    SHM_OPTS="$(awk '$2 == "/dev/shm" {print $4; exit}' <<< "$MOUNTS_TXT" || true)"
    if [[ -n "$SHM_OPTS" ]]; then
        if grep -qE '(^|,)nodev(,|$)' <<< "$SHM_OPTS" && grep -qE '(^|,)nosuid(,|$)' <<< "$SHM_OPTS" && grep -qE '(^|,)noexec(,|$)' <<< "$SHM_OPTS"; then
            pass "/dev/shm mounted with nodev,nosuid,noexec"
        else
            warn "/dev/shm mounted without full hardening options (expected nodev,nosuid,noexec; got: $SHM_OPTS)"
        fi
    fi
    for tmp_mp in /tmp /var/tmp; do
        TMP_OPTS="$(awk -v mp="$tmp_mp" '$2 == mp {print $4; exit}' <<< "$MOUNTS_TXT" || true)"
        if [[ -n "$TMP_OPTS" ]]; then
            if grep -qE '(^|,)nodev(,|$)' <<< "$TMP_OPTS" && grep -qE '(^|,)nosuid(,|$)' <<< "$TMP_OPTS"; then
                pass "${tmp_mp} mounted with nodev,nosuid"
            else
                warn "${tmp_mp} mounted without nodev,nosuid (got: $TMP_OPTS)"
            fi
        fi
    done
fi

# VPN, intrusion prevention, and firewall (evaluated before OpenSSH so SSH_TAILSCALE_ONLY is accurate)
set_category "vpn"
HAS_TAILSCALE="false"
HAS_VPN="false"
if command -v tailscale >/dev/null 2>&1; then
    HAS_TAILSCALE="true"
    HAS_VPN="true"
    info "Tailscale: $(tailscale version 2>/dev/null | head -n 1 || echo unknown)"
    if systemctl is-active --quiet tailscaled 2>/dev/null; then
        pass "tailscaled is active"
    else
        warn "tailscaled is not active"
    fi

    if [[ -f /etc/default/tailscaled ]] && grep -q '^TS_SSH_DISABLE_FORWARDING=1$' /etc/default/tailscaled; then
        pass "TS_SSH_DISABLE_FORWARDING=1 set"
    elif [[ "$DO_FIX" == "true" ]]; then
        mkdir -p /etc/default
        if [[ ! -f /etc/default/tailscaled ]]; then
            printf 'PORT="41641"\nFLAGS=""\nTS_SSH_DISABLE_FORWARDING=1\n' > /etc/default/tailscaled
        else
            printf '\nTS_SSH_DISABLE_FORWARDING=1\n' >> /etc/default/tailscaled
        fi
        chmod 0644 /etc/default/tailscaled
        systemctl restart tailscaled 2>/dev/null || true
        pass "Enabled TS_SSH_DISABLE_FORWARDING=1 and restarted tailscaled"
    else
        warn "TS_SSH_DISABLE_FORWARDING=1 missing from /etc/default/tailscaled"
    fi
fi

if command -v wg >/dev/null 2>&1; then
    WG_IFACES="$(wg show interfaces 2>/dev/null || true)"
    if [[ -n "$WG_IFACES" ]]; then
        HAS_VPN="true"
        info "WireGuard active interface(s): $WG_IFACES"
    fi
fi

HAS_IPS="false"
if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        HAS_IPS="true"
        pass "fail2ban is active"
    elif systemctl is-active --quiet crowdsec 2>/dev/null; then
        HAS_IPS="true"
        pass "crowdsec is active"
    fi
fi

# Firewall auto-detection (nftables, ufw, firewalld; read-only even with --fix)
set_category "firewall"
FW_DEFAULT_DROP="false"
HAS_CDN_SETS="false"
FW_CDN_RESTRICTED="false"
FW_OPEN_WEB="false"
FW_PUBLIC_SSH="false"
FW_TS_SSH="false"
IP6_ADDRS="$(ip -6 addr show scope global 2>/dev/null || true)"
if command -v nft >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then
    pass "nftables service is active"
    if [[ "$IS_ROOT" != "true" ]]; then
        info "Skipping nft ruleset inspection (run as root to inspect nftables)"
        record_skipped "nftables_ruleset" "requires root privileges"
        record_partial "firewall" "requires_root" "nftables active but ruleset inspection requires root"
    else
        NFT_RULESET="$(nft list ruleset 2>/dev/null || true)"
        NFT_SETS_RAW="$(nft list sets 2>/dev/null || true)"
        NFT_CDN_LIST="$(awk '/^table / {fam=$2; tbl=$3} /^[[:space:]]+set / {sname=$2; if (tolower(sname) ~ /(cf|cloudflare|bunny|fastly|cloudfront|cdn|akamai)/) print fam, tbl, sname}' <<< "$NFT_SETS_RAW" || true)"
        if [[ -n "$NFT_CDN_LIST" ]]; then
            local_fam="" local_tbl="" local_sname=""
            while read -r local_fam local_tbl local_sname; do
                [[ -z "$local_sname" ]] && continue
                HAS_CDN_SETS="true"
                NFT_SET_BODY="$(nft list set "$local_fam" "$local_tbl" "$local_sname" 2>/dev/null || true)"
                if grep -q 'elements = {' <<< "$NFT_SET_BODY"; then
                    pass "nftables CDN set ${local_sname} is populated"
                else
                    warn "nftables CDN set ${local_sname} is empty"
                fi
            done <<< "$NFT_CDN_LIST"
        fi

        NFT_IN="$(nft list chain inet firewall input 2>/dev/null || true)"
        NFT_WEB_SCOPE="$NFT_IN"
        if [[ -n "$NFT_IN" ]]; then
            if grep -q 'policy drop;' <<< "$NFT_IN"; then
                FW_DEFAULT_DROP="true"
                pass "nftables inet firewall input policy is drop"
            else
                fail "nftables inet firewall input policy is not drop"
            fi
            if grep -q 'ct state invalid drop' <<< "$NFT_IN"; then
                pass "nftables drops invalid conntrack state"
            else
                warn "nftables missing 'ct state invalid drop'"
            fi
            if [[ "$HAS_TAILSCALE" == "true" ]]; then
                if grep -qE 'iifname "tailscale0" accept$' <<< "$NFT_IN"; then
                    warn "nftables allows blanket traffic on tailscale0"
                else
                    pass "nftables restricts tailscale0 traffic"
                fi
            fi
            if grep -q 'inet6 ' <<< "$IP6_ADDRS"; then
                if grep -q 'nd-neighbor-solicit' <<< "$NFT_IN"; then
                    pass "nftables includes IPv6 NDP rules"
                else
                    warn "Global IPv6 present but nftables input chain lacks nd-neighbor-solicit"
                fi
            fi
            NFT_FWD="$(nft list chain inet firewall forward 2>/dev/null || true)"
            if [[ -n "$NFT_FWD" ]]; then
                if grep -q 'policy drop;' <<< "$NFT_FWD"; then
                    pass "nftables inet firewall forward policy is drop"
                else
                    warn "nftables inet firewall forward policy is not drop"
                fi
            else
                info "nftables inet firewall forward chain not defined"
            fi
        else
            NFT_WEB_SCOPE="$NFT_RULESET"
            if grep -qE 'hook input .*policy drop;' <<< "$NFT_RULESET"; then
                FW_DEFAULT_DROP="true"
                pass "nftables has an input chain with policy drop"
            else
                warn "nftables active but no input chain with policy drop found"
            fi
        fi

        # Check CDN-only HTTP/HTTPS ingress and SSH exposure
        while IFS= read -r rule_line; do
            [[ -z "$rule_line" ]] && continue
            grep -qE '\baccept\b' <<< "$rule_line" || continue
            if grep -qE 'tcp dport (\{[^}]*\b22\b|22\b)' <<< "$rule_line"; then
                if grep -qE 'iif(name)? "tailscale0"' <<< "$rule_line"; then
                    FW_TS_SSH="true"
                elif ! grep -qE 'iif(name)? "(lo|wg[0-9]*)"' <<< "$rule_line"; then
                    FW_PUBLIC_SSH="true"
                fi
            fi
            grep -qE 'iif(name)? "(lo|tailscale0|wg[0-9]*)"' <<< "$rule_line" && continue
            if grep -qE 'tcp dport (\{[^}]*\b(80|443)\b|(80|443)\b)' <<< "$rule_line"; then
                if grep -qE '(ip|ip6) saddr ' <<< "$rule_line"; then
                    FW_CDN_RESTRICTED="true"
                else
                    FW_OPEN_WEB="true"
                fi
            fi
        done <<< "$NFT_WEB_SCOPE"

        if [[ "$HAS_CDN_SETS" == "true" && "$FW_OPEN_WEB" == "true" ]]; then
            fail "CDN bypass in nftables: unrestricted port 80/443 accept rule exists alongside CDN sets"
        elif [[ "$HAS_CDN_SETS" == "true" && "$FW_CDN_RESTRICTED" == "true" && "$FW_OPEN_WEB" == "false" ]]; then
            pass "nftables restricts HTTP/HTTPS ingress strictly to source IP sets (no open 80/443 bypass)"
        fi
    fi
elif command -v ufw >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
    if [[ "$IS_ROOT" != "true" ]]; then
        info "ufw installed; run as root to inspect rules"
        record_skipped "ufw_rules" "requires root privileges"
        record_partial "firewall" "requires_root" "ufw active but rules inspection requires root"
    else
        UFW_OUT="$(ufw status verbose 2>/dev/null || true)"
        if grep -qi '^Status: active' <<< "$UFW_OUT"; then
            pass "ufw is active"
            if grep -qiE '^Default: (deny|reject) \(incoming\)' <<< "$UFW_OUT"; then
                FW_DEFAULT_DROP="true"
                pass "ufw defaults to deny/reject incoming"
            else
                warn "ufw default incoming policy is not deny/reject"
            fi
            if grep -qiE '^22(/tcp)?[[:space:]]+ALLOW[[:space:]]+Anywhere' <<< "$UFW_OUT"; then
                FW_PUBLIC_SSH="true"
            fi
            if [[ -f /usr/local/bin/cdn-whitelist.sh || -f /opt/cdn-whitelist.sh ]]; then
                if grep -qiE '^(80|443)(/tcp)?[[:space:]]+ALLOW[[:space:]]+Anywhere' <<< "$UFW_OUT"; then
                    fail "CDN bypass in ufw: port 80/443 allowed from Anywhere alongside CDN whitelist script"
                fi
            fi
        else
            warn "ufw service is running but ufw status is inactive"
        fi
    fi
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    pass "firewalld is active"
    DEF_ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo unknown)"
    info "firewalld default zone: $DEF_ZONE"
else
    warn "No active host firewall detected (nftables/ufw/firewalld); verify cloud security group rules"
fi

SSH_TAILSCALE_ONLY="false"
if [[ "$HAS_TAILSCALE" == "true" && "$FW_DEFAULT_DROP" == "true" && "$FW_PUBLIC_SSH" == "false" ]]; then
    SSH_TAILSCALE_ONLY="true"
fi

# OpenSSH hardening, key strength, and post-quantum KEX/keys
set_category "ssh"
if command -v sshd >/dev/null 2>&1; then
    SSHD_VER="$(sshd -V 2>&1 | head -n 1 || true)"
    info "OpenSSH: ${SSHD_VER:-unknown}"
    SUPPORTED_KEX="$(ssh -Q kex 2>/dev/null || true)"
    SUPPORTED_KEYS="$(ssh -Q key 2>/dev/null || true)"
    HAS_SSH_PQ_KEYS="false"
    if grep -qi 'mldsa' <<< "$SUPPORTED_KEYS"; then
        HAS_SSH_PQ_KEYS="true"
    fi
    if [[ "$SSH_TAILSCALE_ONLY" == "true" ]]; then
        info "SSH appears Tailscale-only (default-drop firewall, no public port 22 rule)"
    fi

    if [[ "$IS_ROOT" != "true" ]]; then
        info "Skipping sshd -t and sshd -T (run as root to inspect effective sshd config)"
        record_skipped "sshd_effective_config" "requires root privileges"
        record_partial "ssh" "requires_root" "sshd installed but sshd -t, sshd -T, and authorized_keys checks require root"
    else
        SSHD_CONF="/etc/ssh/sshd_config.d/99-hardening.conf"
        if [[ ! -f "$SSHD_CONF" && "$DO_FIX" == "true" ]]; then
            mkdir -p /etc/ssh/sshd_config.d /run/sshd
            if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then
                ssh-keygen -A
            fi
            PQ_KEX=()
            for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
                if grep -qx "$alg" <<< "$SUPPORTED_KEX"; then
                    PQ_KEX+=("$alg")
                fi
            done
            if [[ "${#PQ_KEX[@]}" -eq 0 ]]; then
                PQ_KEX=("curve25519-sha256")
            fi
            KEX_LIST="$(IFS=,; echo "${PQ_KEX[*]}")"
            PUBKEY_ALGS="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com"
            if command -v ssh-keygen >/dev/null 2>&1; then
                FIX_HAS_RSA="false"
                FIX_HAS_ECDSA="false"
                for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
                    [[ -f "$ak" && -r "$ak" ]] || continue
                    AK_FIX_FP="$(ssh-keygen -lf "$ak" 2>/dev/null || true)"
                    while IFS= read -r kline; do
                        [[ -z "$kline" ]] && continue
                        kbits="$(awk '{print $1}' <<< "$kline")"
                        ktype="$(grep -oE '\([A-Za-z0-9@._-]+\)$' <<< "$kline" | tr -d '()' || true)"
                        case "$ktype" in
                            RSA)
                                if [[ "$kbits" =~ ^[0-9]+$ && "$kbits" -ge 2048 ]]; then
                                    FIX_HAS_RSA="true"
                                fi
                                ;;
                            ECDSA|ECDSA-SK)
                                FIX_HAS_ECDSA="true"
                                ;;
                        esac
                    done <<< "$AK_FIX_FP"
                done
                if [[ "$FIX_HAS_RSA" == "true" ]]; then
                    PUBKEY_ALGS+=",rsa-sha2-512,rsa-sha2-256"
                    warn "Kept rsa-sha2-512/256 in PubkeyAcceptedAlgorithms to avoid locking out existing RSA authorized_keys; migrate to Ed25519 and tighten"
                fi
                if [[ "$FIX_HAS_ECDSA" == "true" ]]; then
                    PUBKEY_ALGS+=",ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com"
                    warn "Kept ECDSA algorithms in PubkeyAcceptedAlgorithms to avoid locking out existing ECDSA authorized_keys; migrate to Ed25519 and tighten"
                fi
            fi
            cat <<EOF > "$SSHD_CONF"
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 20
ClientAliveInterval 120
ClientAliveCountMax 2
LogLevel VERBOSE
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
HostKey /etc/ssh/ssh_host_ed25519_key
HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com
PubkeyAcceptedAlgorithms ${PUBKEY_ALGS}
KexAlgorithms ${KEX_LIST}
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
EOF
            chmod 0644 "$SSHD_CONF"
            if sshd -t 2>/dev/null; then
                systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || true
                pass "Created $SSHD_CONF and reloaded sshd"
            else
                rm -f "$SSHD_CONF"
                fail "Generated $SSHD_CONF failed sshd -t; rolled back"
            fi
        fi

        mkdir -p /run/sshd
        if sshd -t 2>/dev/null; then
            pass "sshd -t passed"
        else
            fail "sshd -t failed"
        fi

        SSHD_T="$(sshd -T 2>/dev/null || true)"
        check_sshd_val() {
            local key="$1" pattern="$2" label="$3" sev="${4:-warn}"
            local line
            line="$(grep -iE "^${key} " <<< "$SSHD_T" | head -n 1 || true)"
            if grep -qiE "^${key} ${pattern}$" <<< "$line"; then
                pass "sshd $label"
            elif [[ "$sev" == "fail" ]]; then
                fail "sshd $label (got: ${line:-missing})"
            else
                warn "sshd $label (got: ${line:-missing})"
            fi
        }
        PW_SEV="fail"
        [[ "$SSH_TAILSCALE_ONLY" == "true" ]] && PW_SEV="warn"
        check_sshd_val "permitrootlogin" "(prohibit-password|without-password|no)" "PermitRootLogin restricts passwords" "$PW_SEV"
        check_sshd_val "passwordauthentication" "no" "PasswordAuthentication no (use SSH keys)" "$PW_SEV"
        check_sshd_val "kbdinteractiveauthentication" "no" "KbdInteractiveAuthentication no" "$PW_SEV"
        check_sshd_val "allowtcpforwarding" "no" "AllowTcpForwarding no"
        check_sshd_val "allowagentforwarding" "no" "AllowAgentForwarding no"
        check_sshd_val "allowstreamlocalforwarding" "no" "AllowStreamLocalForwarding no"
        check_sshd_val "permittunnel" "no" "PermitTunnel no"
        check_sshd_val "x11forwarding" "no" "X11Forwarding no"
        check_sshd_val "maxauthtries" "[1-4]" "MaxAuthTries <= 4"

        if [[ "$SSH_TAILSCALE_ONLY" == "false" ]] && command -v journalctl >/dev/null 2>&1; then
            RECENT_PW="$(journalctl -u ssh -u sshd --since "7 days ago" --no-pager 2>/dev/null | grep -E 'Accepted password|Accepted keyboard-interactive' | tail -n 1 || true)"
            if [[ -n "$RECENT_PW" ]]; then
                fail "Recent password SSH login(s) detected on publicly reachable sshd; migrate to strong SSH keys"
            fi
        fi

        KEX_LINE="$(grep -iE '^kexalgorithms ' <<< "$SSHD_T" | head -n 1 || true)"
        if grep -qi 'mlkem768x25519-sha256' <<< "$KEX_LINE"; then
            pass "sshd post-quantum KEX enabled (mlkem768x25519-sha256)"
        elif grep -qi 'sntrup761x25519-sha512' <<< "$KEX_LINE"; then
            pass "sshd post-quantum KEX enabled (sntrup761x25519-sha512)"
            if grep -qx 'mlkem768x25519-sha256' <<< "$SUPPORTED_KEX"; then
                info "OpenSSH also supports mlkem768x25519-sha256 (FIPS 203 ML-KEM); consider enabling it first"
            fi
        elif grep -qE '^(mlkem768x25519-sha256|sntrup761x25519-sha512)' <<< "$SUPPORTED_KEX"; then
            warn "OpenSSH supports post-quantum KEX but sshd config disables it (${KEX_LINE:-missing})"
        else
            info "Installed OpenSSH lacks post-quantum KEX support (requires OpenSSH 9.0+)"
        fi

        if grep -qiE '^hostkey .*/ssh_host_ed25519_key' <<< "$SSHD_T"; then
            pass "sshd Ed25519 host key configured"
        else
            warn "sshd Ed25519 host key not explicitly configured"
        fi

        AKC_LINE="$(grep -iE '^authorizedkeyscommand ' <<< "$SSHD_T" | head -n 1 || true)"
        if [[ -n "$AKC_LINE" ]] && ! grep -qiE '^authorizedkeyscommand[[:space:]]+none$' <<< "$AKC_LINE"; then
            info "sshd AuthorizedKeysCommand is configured (verify script integrity)"
        fi

        AK_FORCED_CMD=0
        for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
            [[ -f "$ak" && -r "$ak" ]] || continue
            AK_RAW="$(grep -vE '^[[:space:]]*(#|$)' "$ak" 2>/dev/null || true)"
            if grep -qE '(^|[[:space:],])command=' <<< "$AK_RAW"; then
                AK_FORCED_CMD=1
            fi
        done
        if [[ "$AK_FORCED_CMD" -eq 1 ]]; then
            info "SSH authorized_keys contains forced command= option(s); verify entries are intentional"
        fi

        # Inspect authorized_keys strength (DSA, RSA, ECDSA, Ed25519, ML-DSA hybrid)
        if command -v ssh-keygen >/dev/null 2>&1; then
            AK_WEAK=0
            AK_LEGACY=0
            AK_STRONG=0
            AK_PQ=0
            for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
                [[ -f "$ak" && -r "$ak" ]] || continue
                AK_FP="$(ssh-keygen -lf "$ak" 2>/dev/null || true)"
                while IFS= read -r kline; do
                    [[ -z "$kline" ]] && continue
                    kbits="$(awk '{print $1}' <<< "$kline")"
                    ktype="$(grep -oE '\([A-Za-z0-9@._-]+\)$' <<< "$kline" | tr -d '()' || true)"
                    case "$ktype" in
                        *MLDSA*|*mldsa*)
                            AK_PQ=$((AK_PQ + 1))
                            AK_STRONG=$((AK_STRONG + 1))
                            ;;
                        ED25519|ED25519-SK)
                            AK_STRONG=$((AK_STRONG + 1))
                            ;;
                        DSA)
                            AK_WEAK=$((AK_WEAK + 1))
                            ;;
                        RSA)
                            if [[ "$kbits" =~ ^[0-9]+$ && "$kbits" -lt 2048 ]]; then
                                AK_WEAK=$((AK_WEAK + 1))
                            else
                                AK_LEGACY=$((AK_LEGACY + 1))
                            fi
                            ;;
                        ECDSA|ECDSA-SK)
                            AK_LEGACY=$((AK_LEGACY + 1))
                            ;;
                    esac
                done <<< "$AK_FP"
            done

            if [[ "$SSH_TAILSCALE_ONLY" == "true" ]]; then
                info "authorized_keys (Tailscale-only host): strong=${AK_STRONG}, legacy_rsa_ecdsa=${AK_LEGACY}, weak=${AK_WEAK}, pq=${AK_PQ}"
            else
                if [[ "$AK_WEAK" -gt 0 ]]; then
                    fail "Found ${AK_WEAK} weak SSH authorized_keys entry (DSA or RSA < 2048-bit)"
                elif [[ "$AK_LEGACY" -gt 0 ]]; then
                    if [[ "$HAS_SSH_PQ_KEYS" == "true" ]]; then
                        warn "Found ${AK_LEGACY} legacy RSA/ECDSA SSH key(s); migrate to ssh-keygen -t mldsa44-ed25519 (or ed25519-sk/ed25519)"
                    else
                        warn "Found ${AK_LEGACY} legacy RSA/ECDSA SSH key(s); migrate to sk-ssh-ed25519@openssh.com or ssh-ed25519"
                    fi
                elif [[ "$AK_STRONG" -gt 0 ]]; then
                    pass "All SSH authorized_keys use modern strong key types (count=${AK_STRONG})"
                fi
                if [[ "$HAS_SSH_PQ_KEYS" == "true" && "$AK_PQ" -eq 0 ]]; then
                    warn "OpenSSH supports hybrid post-quantum keys (mldsa44-ed25519) but none are in authorized_keys"
                fi
            fi
        fi
    fi
else
    info "sshd not installed"
fi

# Public listening sockets
set_category "network"
if command -v ss >/dev/null 2>&1; then
    SS_OUT="$(ss -tulpn 2>/dev/null || true)"
    check_exposed_port "$SS_OUT" 2375 "Unencrypted Docker API" "fail"
    check_exposed_port "$SS_OUT" 2019 "Caddy admin API" "fail"
    check_exposed_port "$SS_OUT" 5900 "VNC" "fail"
    check_exposed_port "$SS_OUT" 10250 "Kubernetes kubelet API" "fail"
    check_exposed_port "$SS_OUT" 8500 "Consul API" "warn"
    check_exposed_port "$SS_OUT" 3389 "RDP" "warn"
    check_exposed_port "$SS_OUT" 11434 "Ollama API" "warn"
    check_exposed_port "$SS_OUT" 8888 "Jupyter notebook" "warn"
    check_exposed_port "$SS_OUT" 6333 "Qdrant HTTP API" "warn"
    check_exposed_port "$SS_OUT" 6334 "Qdrant gRPC API" "warn"
    check_exposed_port "$SS_OUT" 19530 "Milvus" "warn"
    check_exposed_port "$SS_OUT" 8188 "ComfyUI" "warn"
    if grep -qE '(0\.0\.0\.0|\[::\]|\*):9090[[:space:]]' <<< "$SS_OUT"; then
        if [[ "$FW_DEFAULT_DROP" == "true" ]]; then
            info "Prometheus listens on :9090 (default-drop host firewall active)"
        else
            warn "Prometheus listens on wildcard :9090 without a detected default-drop firewall"
        fi
    fi
    if [[ "$SKIP_DB" != "true" ]]; then
        run_db_socket_checks "$SS_OUT"
    fi
    if grep -qE '(0\.0\.0\.0|\[::\]|\*):9100[[:space:]]' <<< "$SS_OUT"; then
        if [[ "$FW_DEFAULT_DROP" == "true" ]]; then
            info "node_exporter listens on :9100 (default-drop host firewall active)"
        else
            warn "node_exporter listens on wildcard :9100 without a detected default-drop firewall"
        fi
    fi
    if [[ "$HAS_VPN" == "false" && "$HAS_IPS" == "false" ]]; then
        if grep -qE '(0\.0\.0\.0|\[::\]|\*):22[[:space:]]' <<< "$SS_OUT"; then
            info "SSH listens publicly without Tailscale/WireGuard or fail2ban/crowdsec"
        fi
    fi
else
    info "ss command not found; skipping listening socket exposure checks"
    record_skipped "socket_listeners" "ss command not installed"
    record_partial "network" "missing_tool" "ss command not installed"
fi

# HAProxy
set_category "proxy"
HAPROXY_VER=""
if command -v haproxy >/dev/null 2>&1; then
    HAPROXY_LINE="$(haproxy -v 2>/dev/null | head -n 1 || true)"
    HAPROXY_VER="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<< "$HAPROXY_LINE" | head -n 1 || true)"
    HAP_VV="$(haproxy -vv 2>/dev/null || true)"
    HAP_OSSL_LINE="$(grep -iE 'Built with (OpenSSL|LibreSSL|BoringSSL|wolfSSL)' <<< "$HAP_VV" | head -n 1 || true)"
    info "HAProxy: ${HAPROXY_LINE:-unknown}"
    [[ -n "$HAP_OSSL_LINE" ]] && info "HAProxy TLS library: $HAP_OSSL_LINE"

    if systemctl is-active --quiet haproxy 2>/dev/null; then
        pass "haproxy service is active"
    else
        warn "haproxy service is not active"
    fi

    if [[ -f /etc/haproxy/haproxy.cfg ]]; then
        if [[ "$IS_ROOT" != "true" ]]; then
            info "Skipping haproxy -c config validation (run as root to validate config and TLS certs)"
            record_skipped "haproxy_config" "requires root privileges"
            record_partial "proxy" "requires_root" "haproxy config validation requires root to read config and TLS keys"
        elif haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1; then
            pass "haproxy config check passed"
        else
            fail "haproxy config check failed"
        fi
        if grep -qE 'ssl-default-bind-options.*ssl-min-ver TLSv1\.3' /etc/haproxy/haproxy.cfg; then
            pass "haproxy enforces TLS 1.3 minimum"
        else
            warn "haproxy missing 'ssl-min-ver TLSv1.3' in /etc/haproxy/haproxy.cfg (manual change required)"
        fi
        if [[ "$HAS_OSSL_PQ" == "true" ]] || is_openssl_35_plus "$HAP_OSSL_LINE"; then
            if grep -q 'X25519MLKEM768' /etc/haproxy/haproxy.cfg; then
                pass "haproxy hybrid PQ curve X25519MLKEM768 enabled"
            elif grep -qE '^\s*ssl-default-bind-curves' /etc/haproxy/haproxy.cfg; then
                warn "haproxy sets custom ssl-default-bind-curves without X25519MLKEM768 (disables PQ)"
            else
                info "haproxy relies on OpenSSL defaults for TLS groups (verify with s_client -groups X25519MLKEM768)"
            fi
        else
            info "HAProxy TLS library lacks OpenSSL 3.5+ X25519MLKEM768 support"
        fi
        if grep -qiE 'CF-Connecting-IP|req\.hdr\([^)]*X-Forwarded-For|hdr\([^)]*X-Forwarded-For|set-src[[:space:]]+hdr|accept-proxy' /etc/haproxy/haproxy.cfg; then
            if [[ "$FW_CDN_RESTRICTED" == "true" ]] || grep -qiE 'http-request[[:space:]]+deny|tcp-request[[:space:]]+connection[[:space:]]+reject' /etc/haproxy/haproxy.cfg; then
                pass "HAProxy proxy/CDN header handling is backed by origin IP restriction"
            else
                warn "HAProxy trusts proxy/CDN headers without verified CDN-only firewall or src ACL (bypass/IP spoofing risk)"
            fi
        fi
    else
        warn "/etc/haproxy/haproxy.cfg missing"
    fi

    HAP_DROPIN="/etc/systemd/system/haproxy.service.d/hardening.conf"
    if [[ -f "$HAP_DROPIN" ]]; then
        pass "HAProxy systemd hardening drop-in present"
    elif [[ "$DO_FIX" == "true" ]]; then
        mkdir -p /etc/systemd/system/haproxy.service.d
        cat <<'EOF' > "$HAP_DROPIN"
[Service]
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/run /var/lib/haproxy
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
PrivateTmp=true
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SYS_CHROOT CAP_KILL CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
EOF
        chmod 0644 "$HAP_DROPIN"
        systemctl daemon-reload
        pass "Created $HAP_DROPIN and ran daemon-reload (restart haproxy manually when ready)"
    else
        warn "$HAP_DROPIN missing"
    fi
fi

# Nginx
if command -v nginx >/dev/null 2>&1; then
    NGINX_V="$(nginx -V 2>&1 || true)"
    NGINX_VER="$(grep -oE 'nginx/[0-9.]+' <<< "$NGINX_V" | head -n 1 || echo nginx)"
    NGINX_OSSL="$(grep -oE 'OpenSSL [0-9.]+' <<< "$NGINX_V" | head -n 1 || echo "$OPENSSL_VER")"
    info "Nginx: $NGINX_VER (TLS: ${NGINX_OSSL:-unknown})"

    if systemctl is-active --quiet nginx 2>/dev/null; then
        pass "nginx service is active"
    else
        warn "nginx service is not active"
    fi

    if nginx -t >/dev/null 2>&1; then
        pass "nginx -t passed"
    else
        fail "nginx -t failed"
    fi

    NGINX_DUMP="$(nginx -T 2>/dev/null || true)"
    if [[ -n "$NGINX_DUMP" ]]; then
        SSL_PROTOS="$(grep -E '^[[:space:]]*ssl_protocols[[:space:]]' <<< "$NGINX_DUMP" || true)"
        if grep -qE '\bTLSv1(\.1)?\b' <<< "$SSL_PROTOS"; then
            fail "nginx enables deprecated TLSv1 or TLSv1.1"
        elif [[ -n "$SSL_PROTOS" ]]; then
            if grep -q 'TLSv1\.3' <<< "$SSL_PROTOS"; then
                pass "nginx enables TLS 1.3 and disables TLS 1.0/1.1"
            else
                warn "nginx ssl_protocols missing TLSv1.3"
            fi
        fi

        if grep -qE '^[[:space:]]*server_tokens[[:space:]]+off;' <<< "$NGINX_DUMP"; then
            pass "nginx server_tokens off"
        else
            warn "nginx server_tokens is not set to off"
        fi

        if is_openssl_35_plus "$NGINX_OSSL" || [[ "$HAS_OSSL_PQ" == "true" ]]; then
            NGINX_CURVES="$(grep -E '^[[:space:]]*(ssl_ecdh_curve|ssl_conf_command[[:space:]]+Groups)[[:space:]]' <<< "$NGINX_DUMP" || true)"
            if [[ -z "$NGINX_CURVES" ]] || grep -qiE '\bauto\b|X25519MLKEM768' <<< "$NGINX_CURVES"; then
                pass "nginx allows hybrid PQ key exchange (X25519MLKEM768)"
            else
                warn "nginx sets custom ssl_ecdh_curve/Groups without X25519MLKEM768 (disables PQ)"
            fi
        else
            info "nginx linked OpenSSL < 3.5; do not add X25519MLKEM768 (startup will fail)"
        fi
        if grep -qE '^[[:space:]]*set_real_ip_from[[:space:]]' <<< "$NGINX_DUMP"; then
            if [[ "$FW_CDN_RESTRICTED" == "true" ]] || grep -qE '^[[:space:]]*deny[[:space:]]+all;' <<< "$NGINX_DUMP"; then
                pass "nginx set_real_ip_from is backed by CDN-only restriction"
            else
                warn "nginx trusts real-IP headers (set_real_ip_from) without verified CDN-only firewall or 'deny all;' (bypass/IP spoofing risk)"
            fi
        fi
    fi
fi

# Caddy
if command -v caddy >/dev/null 2>&1; then
    CADDY_VER="$(caddy version 2>/dev/null | head -n 1 || echo unknown)"
    CADDY_INFO="$(caddy build-info 2>/dev/null || true)"
    CADDY_GO="$(awk '/^go[0-9]+\.[0-9]+/ {print $1; exit}' <<< "$CADDY_INFO" || true)"
    info "Caddy: $CADDY_VER (${CADDY_GO:-go unknown})"

    if systemctl is-active --quiet caddy 2>/dev/null; then
        pass "caddy service is active"
    else
        warn "caddy service is not active"
    fi

    if [[ -f /etc/caddy/Caddyfile ]]; then
        if caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; then
            pass "caddy validate passed"
        else
            fail "caddy validate failed"
        fi
        CADDY_ADMIN="$(grep -E '^[[:space:]]*admin[[:space:]]' /etc/caddy/Caddyfile || true)"
        if [[ -n "$CADDY_ADMIN" ]] && ! grep -qE 'off|127\.0\.0\.1|localhost|\[::1\]|unix/' <<< "$CADDY_ADMIN"; then
            fail "Caddy admin API appears exposed off loopback: $CADDY_ADMIN"
        fi
        CADDY_CURVES="$(grep -E '^[[:space:]]*curves[[:space:]]' /etc/caddy/Caddyfile || true)"
        if [[ -n "$CADDY_CURVES" ]] && ! grep -qi 'x25519mlkem768' <<< "$CADDY_CURVES"; then
            warn "Caddyfile specifies custom curves without x25519mlkem768 (disables PQ)"
        elif has_go_pq "${CADDY_GO:-}"; then
            pass "Caddy built with ${CADDY_GO} (X25519MLKEM768 enabled by default)"
        else
            warn "Caddy built with older Go (${CADDY_GO:-unknown}); upgrade to a Go 1.24+ build for PQ TLS"
        fi
    elif has_go_pq "${CADDY_GO:-}"; then
        pass "Caddy built with ${CADDY_GO} (X25519MLKEM768 enabled by default)"
    fi
fi

# Traefik
if command -v traefik >/dev/null 2>&1; then
    TRAEFIK_OUT="$(traefik version 2>/dev/null || true)"
    TRAEFIK_VER="$(awk '/^Version:/ {print $2; exit}' <<< "$TRAEFIK_OUT" || echo unknown)"
    TRAEFIK_GO="$(awk '/^Go version:/ {print $3; exit}' <<< "$TRAEFIK_OUT" || true)"
    info "Traefik: $TRAEFIK_VER (${TRAEFIK_GO:-go unknown})"

    if has_go_pq "${TRAEFIK_GO:-}"; then
        pass "Traefik built with ${TRAEFIK_GO} (X25519MLKEM768 enabled by default unless overridden)"
    else
        warn "Traefik built with older Go (${TRAEFIK_GO:-unknown}); upgrade to a Go 1.24+ build for PQ TLS"
    fi

    if [[ -d /etc/traefik ]]; then
        if grep -rqiE 'insecure[[:space:]]*[:=][[:space:]]*true' /etc/traefik 2>/dev/null; then
            fail "Traefik config enables insecure dashboard/API (insecure: true)"
        fi
        TF_CURVES="$(grep -riE 'curvePreferences' /etc/traefik 2>/dev/null || true)"
        if [[ -n "$TF_CURVES" ]] && ! grep -rqi 'X25519MLKEM768' /etc/traefik 2>/dev/null; then
            warn "Traefik sets curvePreferences without X25519MLKEM768 (replaces Go PQ defaults)"
        fi
    fi
fi

# Apache httpd
APACHE_BIN=""
APACHE_DIR=""
if command -v apache2ctl >/dev/null 2>&1; then
    APACHE_BIN="apache2ctl"
    APACHE_DIR="/etc/apache2"
elif command -v httpd >/dev/null 2>&1; then
    APACHE_BIN="httpd"
    APACHE_DIR="/etc/httpd"
fi
if [[ -n "$APACHE_BIN" ]]; then
    info "Apache: $("$APACHE_BIN" -v 2>/dev/null | head -n 1 || echo unknown)"
    if "$APACHE_BIN" -t >/dev/null 2>&1; then
        pass "$APACHE_BIN -t passed"
    else
        fail "$APACHE_BIN -t failed"
    fi
    if [[ -d "$APACHE_DIR" ]]; then
        AP_PROTO="$(grep -rhiE '^[[:space:]]*SSLProtocol[[:space:]]' "$APACHE_DIR" 2>/dev/null || true)"
        if grep -qiE '\+TLSv1(\.1)?\b' <<< "$AP_PROTO"; then
            fail "Apache enables deprecated TLSv1 or TLSv1.1"
        elif grep -qiE 'SSLProtocol.*(all|TLSv1\b)' <<< "$AP_PROTO" && ! grep -qiE '\-TLSv1(\.1)?\b' <<< "$AP_PROTO"; then
            warn "Apache SSLProtocol may allow legacy TLS 1.0/1.1; verify explicitly"
        fi
        if [[ "$HAS_OSSL_PQ" == "true" ]]; then
            AP_GROUPS="$(grep -rhiE '^[[:space:]]*SSLOpenSSLConfCmd[[:space:]]+(Curves|Groups)[[:space:]]' "$APACHE_DIR" 2>/dev/null || true)"
            if [[ -n "$AP_GROUPS" ]] && ! grep -qi 'X25519MLKEM768' <<< "$AP_GROUPS"; then
                warn "Apache sets SSLOpenSSLConfCmd Curves/Groups without X25519MLKEM768 (disables PQ)"
            elif [[ -n "$AP_GROUPS" ]]; then
                pass "Apache SSLOpenSSLConfCmd enables X25519MLKEM768"
            else
                info "Apache uses OpenSSL 3.5+ default TLS groups (verify with s_client -groups X25519MLKEM768)"
            fi
        fi
        if grep -rqiE '^[[:space:]]*ServerTokens[[:space:]]+Prod' "$APACHE_DIR" 2>/dev/null; then
            pass "Apache ServerTokens Prod"
        else
            warn "Apache ServerTokens is not set to Prod"
        fi
        if grep -rqiE '^[[:space:]]*ServerSignature[[:space:]]+Off' "$APACHE_DIR" 2>/dev/null; then
            pass "Apache ServerSignature Off"
        else
            warn "Apache ServerSignature is not set to Off"
        fi
    fi
fi

# Local TLS certificate expiry and key health (never reads private keys)
set_category "tls_certs"
if command -v openssl >/dev/null 2>&1; then
    TLS_CERT_FILES=()
    for cp_cand in /etc/letsencrypt/live/*/fullchain.pem; do
        [[ -r "$cp_cand" ]] && add_unique_file TLS_CERT_FILES "$cp_cand"
    done
    if [[ -n "${NGINX_DUMP:-}" ]]; then
        while IFS= read -r ng_cert; do
            [[ -n "$ng_cert" && -r "$ng_cert" ]] && add_unique_file TLS_CERT_FILES "$ng_cert"
        done < <(grep -E '^[[:space:]]*ssl_certificate[[:space:]]+' <<< "$NGINX_DUMP" | awk '{gsub(/;/,"",$2); print $2}' | head -n 40 || true)
    fi
    if [[ -n "${APACHE_DIR:-}" && -d "${APACHE_DIR:-}" ]]; then
        while IFS= read -r ap_cert; do
            [[ -n "$ap_cert" && -r "$ap_cert" ]] && add_unique_file TLS_CERT_FILES "$ap_cert"
        done < <(grep -rhiE '^[[:space:]]*SSLCertificateFile[[:space:]]+' "$APACHE_DIR" 2>/dev/null | awk '{print $2}' | head -n 40 || true)
    fi
    if [[ -f /etc/haproxy/haproxy.cfg && -r /etc/haproxy/haproxy.cfg ]]; then
        while IFS= read -r hap_cert; do
            [[ -n "$hap_cert" && -r "$hap_cert" ]] && add_unique_file TLS_CERT_FILES "$hap_cert"
        done < <(grep -oE '[[:space:]]crt[[:space:]]+/[^[:space:];]+' /etc/haproxy/haproxy.cfg 2>/dev/null | awk '{print $2}' | head -n 40 || true)
    fi
    TLS_CERT_COUNT=0
    for cert in "${TLS_CERT_FILES[@]}"; do
        [[ "$TLS_CERT_COUNT" -ge 40 ]] && break
        TLS_CERT_COUNT=$((TLS_CERT_COUNT + 1))
        if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
            fail "TLS certificate is expired: $cert"
        elif ! openssl x509 -in "$cert" -noout -checkend 1209600 >/dev/null 2>&1; then
            warn "TLS certificate expires within 14 days: $cert"
        else
            pass "TLS certificate valid (>14d remaining): $cert"
        fi
        CERT_TXT="$(openssl x509 -in "$cert" -noout -text 2>/dev/null || true)"
        if grep -qiE 'sha1WithRSAEncryption' <<< "$CERT_TXT"; then
            warn "TLS certificate uses weak SHA-1 signature: $cert"
        else
            CERT_RSA_BITS="$(grep -oE 'Public-Key: \([0-9]+ bit\)' <<< "$CERT_TXT" | grep -oE '[0-9]+' | head -n 1 || true)"
            if grep -qi 'id-ecPublicKey' <<< "$CERT_TXT"; then
                :
            elif [[ -n "$CERT_RSA_BITS" && "$CERT_RSA_BITS" -lt 2048 ]]; then
                warn "TLS certificate uses weak key (${CERT_RSA_BITS}-bit): $cert"
            fi
        fi
    done
    LE_FOUND=0
    for le_c in /etc/letsencrypt/live/*/fullchain.pem; do
        [[ -e "$le_c" ]] && LE_FOUND=1
    done
    if [[ "$LE_FOUND" -eq 1 ]]; then
        LE_RENEW="false"
        if command -v systemctl >/dev/null 2>&1 && (systemctl is-enabled --quiet certbot.timer 2>/dev/null || systemctl is-active --quiet certbot.timer 2>/dev/null); then
            LE_RENEW="true"
        elif [[ -f /etc/cron.d/certbot ]]; then
            LE_RENEW="true"
        elif ls /etc/cron.d/*acme* >/dev/null 2>&1; then
            LE_RENEW="true"
        elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet acme-renew.timer 2>/dev/null; then
            LE_RENEW="true"
        fi
        if [[ "$LE_RENEW" == "true" ]]; then
            pass "Let's Encrypt renewal timer/cron detected"
        else
            warn "Let's Encrypt certificates present but no active certbot/acme renewal timer or cron detected"
        fi
    fi
fi

# Vinyl Cache / legacy Varnish
set_category "cache"
VINYL_VER=""
if command -v vinyld >/dev/null 2>&1; then
    VINYL_LINE="$(/usr/sbin/vinyld -V 2>&1 | head -n 1 || vinyld -V 2>&1 | head -n 1 || true)"
    VINYL_VER="$(grep -oE '9\.[0-9]+\.[0-9]+' <<< "$VINYL_LINE" | head -n 1 || true)"
    info "Vinyl Cache: ${VINYL_LINE:-unknown}"
    if systemctl is-active --quiet vinyl-cache 2>/dev/null; then
        pass "vinyl-cache service is active"
    else
        warn "vinyl-cache service is not active"
    fi
fi
if command -v varnishd >/dev/null 2>&1; then
    warn "Legacy varnishd installed; consider migrating to Vinyl Cache 9 (https://vinyl-cache.org/)"
fi

# Containers (Docker and Podman)
set_category "containers"
if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
    info "Docker daemon is active"
    if [[ -f /etc/docker/daemon.json ]] && grep -qE 'tcp://0\.0\.0\.0:2375|tcp://:2375' /etc/docker/daemon.json; then
        fail "Docker daemon exposes unencrypted TCP API (:2375)"
    fi
    if [[ -S /var/run/docker.sock ]]; then
        DK_SOCK_PERM="$(stat -c '%a' /var/run/docker.sock 2>/dev/null || true)"
        if [[ -n "$DK_SOCK_PERM" ]] && [[ "$((8#${DK_SOCK_PERM} & 6))" -ne 0 ]]; then
            fail "/var/run/docker.sock is world-accessible ($DK_SOCK_PERM)"
        fi
    fi
    if [[ -r /etc/group ]]; then
        DOCKER_USERS="$(awk -F: '$1 == "docker" && $4 != "" {print $4}' /etc/group 2>/dev/null | tr ',' '\n' | grep -vx 'root' | paste -sd, - || true)"
        if [[ -n "$DOCKER_USERS" ]]; then
            warn "Non-root user(s) in docker group (equivalent to root access): $DOCKER_USERS"
        fi
    fi
    if command -v ufw >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
        warn "Docker and ufw both active; published container ports bypass ufw rules unless bound to 127.0.0.1 or restricted via DOCKER-USER"
    fi
fi

if command -v podman >/dev/null 2>&1; then
    info "Podman: $(podman --version 2>/dev/null | head -n 1 || echo unknown)"
    if [[ -f /etc/systemd/system/timers.target.wants/podman-auto-update.timer || -f /usr/lib/systemd/system/podman-auto-update.timer ]]; then
        if systemctl is-enabled --quiet podman-auto-update.timer 2>/dev/null; then
            pass "podman-auto-update.timer enabled"
        fi
    fi
fi

# Prometheus node_exporter
set_category "monitoring"
NODE_EXP_VER=""
if [[ -x /usr/local/bin/node_exporter ]]; then
    NODE_EXP_LINE="$(/usr/local/bin/node_exporter --version 2>&1 | head -n 1 || true)"
    NODE_EXP_VER="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<< "$NODE_EXP_LINE" | head -n 1 || true)"
    info "node_exporter: ${NODE_EXP_VER:-unknown}"
    if systemctl is-active --quiet node_exporter 2>/dev/null; then
        pass "node_exporter service is active"
    else
        warn "node_exporter service is not active"
    fi
    NE_UNIT="/etc/systemd/system/node_exporter.service"
    if [[ -f "$NE_UNIT" ]] && grep -q '^DynamicUser=true' "$NE_UNIT" && grep -q '^ProtectSystem=strict' "$NE_UNIT"; then
        pass "node_exporter systemd sandboxing enabled"
    else
        warn "node_exporter unit missing DynamicUser=true or ProtectSystem=strict"
    fi
fi

# Automatic security updates and optional timers
if [[ "$OS_ID" == "debian" || "$OS_ID" == "ubuntu" ]] || command -v apt >/dev/null 2>&1; then
    if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] && dpkg -s unattended-upgrades >/dev/null 2>&1; then
        pass "unattended-upgrades installed and configured"
    else
        warn "unattended-upgrades missing or 20auto-upgrades not configured"
    fi
elif command -v dnf >/dev/null 2>&1; then
    if systemctl is-enabled --quiet dnf-automatic-install.timer 2>/dev/null || systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
        pass "dnf-automatic timer enabled"
    else
        warn "dnf-automatic timer not enabled"
    fi
fi

for timer in cdn-whitelist.timer unattended-reboot.timer bark-monitor.timer; do
    if [[ -f "/etc/systemd/system/$timer" ]]; then
        if systemctl is-enabled --quiet "$timer" 2>/dev/null; then
            pass "$timer enabled"
        else
            warn "$timer present but not enabled"
        fi
    fi
done

# Logging, auditd, FIM, time sync, and backup readiness
set_category "logging_readiness"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
    if [[ "$IS_ROOT" == "true" ]] && command -v auditctl >/dev/null 2>&1; then
        AUDIT_RULES="$(auditctl -l 2>/dev/null || true)"
        if [[ -z "$AUDIT_RULES" ]] || grep -qi 'No rules' <<< "$AUDIT_RULES"; then
            warn "auditd is active but has no audit rules loaded"
        else
            pass "auditd is active with audit rules loaded"
        fi
    else
        pass "auditd is active"
    fi
else
    info "auditd is not active (kernel audit trail not enabled)"
fi

if [[ -f /etc/systemd/journald.conf || -d /etc/systemd/journald.conf.d ]]; then
    J_FILES=()
    [[ -r /etc/systemd/journald.conf ]] && J_FILES+=("/etc/systemd/journald.conf")
    for jf in /etc/systemd/journald.conf.d/*.conf; do
        [[ -r "$jf" ]] && J_FILES+=("$jf")
    done
    J_STORAGE=""
    if [[ "${#J_FILES[@]}" -gt 0 ]]; then
        J_STORAGE="$(grep -hiE '^[[:space:]]*Storage=' "${J_FILES[@]}" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' || true)"
    fi
    if [[ "$J_STORAGE" == "volatile" ]]; then
        warn "systemd-journald Storage=volatile (logs lost on reboot)"
    elif [[ "$J_STORAGE" == "persistent" || -d /var/log/journal ]]; then
        pass "systemd-journald persistent log storage enabled"
    else
        warn "systemd-journald persistent storage not enabled (/var/log/journal missing)"
    fi
fi

LOG_SHIPPERS=()
if command -v systemctl >/dev/null 2>&1; then
    for ls_svc in rsyslog vector promtail alloy fluent-bit; do
        if systemctl is-active --quiet "$ls_svc" 2>/dev/null; then
            LOG_SHIPPERS+=("$ls_svc")
        fi
    done
fi
if [[ "${#LOG_SHIPPERS[@]}" -gt 0 ]]; then
    info "Active log forwarder/shipper(s): ${LOG_SHIPPERS[*]}"
fi

FIM_FOUND=()
for fim_tool in aide wazuh-agent ossec-hids tripwire samhain; do
    if command -v "$fim_tool" >/dev/null 2>&1 || (command -v systemctl >/dev/null 2>&1 && (systemctl is-active --quiet "$fim_tool" 2>/dev/null || systemctl is-enabled --quiet "${fim_tool}.timer" 2>/dev/null || systemctl is-enabled --quiet "dailyaidecheck.timer" 2>/dev/null)); then
        FIM_FOUND+=("$fim_tool")
    fi
done
if [[ "${#FIM_FOUND[@]}" -gt 0 ]]; then
    pass "FIM tool detected: ${FIM_FOUND[*]}"
else
    info "No file integrity monitoring tool detected (aide/wazuh/tripwire)"
fi

NTP_OK="false"
if command -v timedatectl >/dev/null 2>&1; then
    NTP_VAL="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    if [[ "$NTP_VAL" == "yes" ]]; then
        NTP_OK="true"
        pass "System clock NTP synchronized"
    fi
fi
if [[ "$NTP_OK" == "false" ]] && command -v systemctl >/dev/null 2>&1; then
    for ntp_svc in chronyd chrony systemd-timesyncd ntpd; do
        if systemctl is-active --quiet "$ntp_svc" 2>/dev/null; then
            NTP_OK="true"
            pass "Time synchronization daemon is active ($ntp_svc)"
            break
        fi
    done
fi
if [[ "$NTP_OK" == "false" ]]; then
    warn "No active NTP time synchronization detected (breaks TLS validation and forensic timestamps)"
fi

BACKUP_TOOLS=()
for bt in restic borg kopia barman wal-g duplicity; do
    command -v "$bt" >/dev/null 2>&1 && BACKUP_TOOLS+=("$bt")
done
BACKUP_TIMERS=""
BACKUP_FAILED=""
if command -v systemctl >/dev/null 2>&1; then
    BACKUP_TIMERS="$(systemctl list-unit-files --type=timer --state=enabled --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia|barman|wal-g)' | paste -sd, - || true)"
    BACKUP_FAILED="$(systemctl --failed --type=service --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia|barman|wal-g)' | paste -sd, - || true)"
fi
if [[ -n "$BACKUP_FAILED" ]]; then
    fail "Backup service unit is in failed state: $BACKUP_FAILED"
elif [[ -n "$BACKUP_TIMERS" ]]; then
    pass "Backup timer(s) enabled: $BACKUP_TIMERS"
elif [[ "${#BACKUP_TOOLS[@]}" -gt 0 ]]; then
    info "Backup tool(s) installed (verify schedule and restore tests): ${BACKUP_TOOLS[*]}"
else
    info "No local backup agent or timer detected (backup status unknown)"
fi

# Databases and data stores
if [[ "$SKIP_DB" != "true" ]]; then
    run_db_audits
fi

# Container and structured service discovery
discover_service_inventory

# Optional CVE check via OSV (IPv6-native, distro-aware, context-joined)
if [[ "$CHECK_CVES" == "true" ]]; then
    set_category "cve"
    if [[ "$HAS_PYTHON3" == "true" ]]; then
        run_cve_audit
    else
        warn "python3 required for --check-cves" "cve.missing_python3" "cve"
        record_partial "cve" "missing_tool" "python3 not installed"
    fi
fi

# Optional upstream version checks (official origins only)
if [[ "$CHECK_UPSTREAM" == "true" ]]; then
    set_category "upstream"
    if ! command -v curl >/dev/null 2>&1; then
        warn "curl missing; cannot run --check-upstream" "upstream.missing_curl" "upstream"
        record_skipped "upstream_checks" "curl not installed"
        record_partial "upstream" "missing_tool" "curl not installed"
    else
        if [[ -n "$HAPROXY_VER" ]]; then
            HAP_BRANCH="${HAPROXY_VER%.*}"
            HAP_HTML="$(curl -fsSL --max-time 15 "https://www.haproxy.org/" 2>/dev/null | sed 's/<[^>]*>/ /g' | tr -s '[:space:]' ' ' || true)"
            if [[ -n "$HAP_HTML" ]]; then
                HAP_LATEST_IN_BRANCH="$(grep -oE "${HAP_BRANCH} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{4}-Q[1-4] \\((LTS|stable)\\) ${HAP_BRANCH}\\.[0-9]+" <<< "$HAP_HTML" | awk '{print $NF}' | head -n 1 || true)"
                if [[ -n "$HAP_LATEST_IN_BRANCH" ]]; then
                    if [[ "$HAPROXY_VER" == "$HAP_LATEST_IN_BRANCH" ]]; then
                        pass "HAProxy $HAPROXY_VER is the latest patch in branch $HAP_BRANCH" "upstream.haproxy_current" "haproxy"
                    else
                        warn "HAProxy $HAPROXY_VER behind latest $HAP_BRANCH patch ($HAP_LATEST_IN_BRANCH)" "upstream.haproxy_outdated" "haproxy"
                    fi
                else
                    info "Could not determine latest patch for HAProxy branch $HAP_BRANCH" "upstream.haproxy_unknown" "haproxy"
                    record_partial "upstream" "parse_failed" "could not parse latest patch for HAProxy branch $HAP_BRANCH"
                fi
                HAP_NEWEST_LTS="$(grep -oE '[0-9]+\.[0-9]+ [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{4}-Q[1-4] \(LTS\) [0-9]+\.[0-9]+\.[0-9]+' <<< "$HAP_HTML" | awk '{print $NF}' | sort -V | tail -n 1 || true)"
                if [[ -n "$HAP_NEWEST_LTS" && "${HAP_NEWEST_LTS%.*}" != "$HAP_BRANCH" ]]; then
                    info "Newer HAProxy LTS branch available upstream: $HAP_NEWEST_LTS (branch upgrade is manual)" "upstream.haproxy_new_lts" "haproxy"
                fi
            else
                warn "Failed to fetch https://www.haproxy.org/ (may time out on IPv6-only hosts)" "upstream.haproxy_fetch_failed" "haproxy"
                record_partial "upstream" "fetch_failed" "https://www.haproxy.org/"
            fi
        fi

        if [[ -n "$VINYL_VER" ]]; then
            VINYL_LATEST="$(curl -fsSL --max-time 15 "https://vinyl-cache.org/releases/index.html" 2>/dev/null | grep -oE 'vinyl-cache-9\.[0-9]+\.[0-9]+\.tgz' | sed -E 's/^vinyl-cache-|\.tgz$//g' | sort -V | tail -n 1 || true)"
            if [[ -n "$VINYL_LATEST" ]]; then
                if [[ "$VINYL_VER" == "$VINYL_LATEST" ]]; then
                    pass "Vinyl Cache $VINYL_VER is the latest stable 9.x release" "upstream.vinyl_current" "vinyl-cache"
                else
                    warn "Vinyl Cache $VINYL_VER behind latest stable ($VINYL_LATEST)" "upstream.vinyl_outdated" "vinyl-cache"
                fi
            else
                warn "Failed to fetch https://vinyl-cache.org/releases/index.html" "upstream.vinyl_fetch_failed" "vinyl-cache"
                record_partial "upstream" "fetch_failed" "https://vinyl-cache.org/releases/index.html"
            fi
        fi

        if [[ -n "$NODE_EXP_VER" ]]; then
            NE_LATEST="$(curl -fsSL --max-time 15 "https://api.github.com/repos/prometheus/node_exporter/releases/latest" 2>/dev/null | grep -oE '"tag_name": *"v?[0-9]+\.[0-9]+\.[0-9]+"' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
            if [[ -n "$NE_LATEST" ]]; then
                if [[ "$NODE_EXP_VER" == "$NE_LATEST" ]]; then
                    pass "node_exporter $NODE_EXP_VER is up to date" "upstream.node_exporter_current" "node_exporter"
                else
                    warn "node_exporter $NODE_EXP_VER behind latest ($NE_LATEST)" "upstream.node_exporter_outdated" "node_exporter"
                fi
            else
                warn "Failed to fetch latest node_exporter release" "upstream.node_exporter_fetch_failed" "node_exporter"
                record_partial "upstream" "fetch_failed" "https://api.github.com/repos/prometheus/node_exporter/releases/latest"
            fi
        fi
    fi
fi

# Close full-audit conditional opened before crypto checks
fi

# Run focused modes if requested
if [[ -n "$PROBE_ORIGIN" ]]; then
    run_probe_origin "$PROBE_ORIGIN"
elif [[ "$ONLY_DB" == "true" ]]; then
    set_category "crypto"
    if [[ -n "$OPENSSL_VER" ]]; then
        info "OpenSSL: $OPENSSL_VER (PQ X25519MLKEM768: $HAS_OSSL_PQ)"
    fi
    set_category "network"
    if command -v ss >/dev/null 2>&1; then
        SS_OUT="$(ss -tulpn 2>/dev/null || true)"
        run_db_socket_checks "$SS_OUT"
    else
        record_skipped "socket_listeners" "ss command not installed"
        record_partial "network" "missing_tool" "ss command not installed"
    fi
    run_db_audits
fi

finalize_report() {
    if [[ "$HAS_PYTHON3" != "true" ]]; then
        echo "Summary: ${PASS_COUNT} passed, ${WARN_COUNT} warnings, ${FAIL_COUNT} failed (partial=${PARTIAL_AUDIT})"
        if [[ "$FAIL_COUNT" -gt 0 ]]; then
            return 1
        elif [[ "$PARTIAL_AUDIT" == "true" ]]; then
            return 4
        elif [[ "$WARN_COUNT" -gt 0 ]]; then
            return 3
        fi
        return 0
    fi

    local py_fin
    read -r -d '' py_fin <<'PY' || true
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile

BOUNDARY_PREFIX = "@@SA_BOUNDARY_9e8f1c2d:"
BOUNDARY_SUFFIX = "@@"

SCHEMA_VERSION = os.environ.get("SA_SCHEMA_VERSION", "1.0")
STARTED_AT = os.environ.get("SA_STARTED_AT", "unknown")
FINISHED_AT = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
OUT_FORMAT = os.environ.get("SA_FORMAT", "text")
JSON_OUT = os.environ.get("SA_JSON_OUT", "")
MD_OUT = os.environ.get("SA_MD_OUT", "")
STATE_FILE = os.environ.get("SA_STATE_FILE", "")
COMPARE_STATE = os.environ.get("SA_COMPARE_STATE", "")
EXCEPTIONS_FILE = os.environ.get("SA_EXCEPTIONS", "")
CHANGES_ONLY = os.environ.get("SA_CHANGES_ONLY", "false") == "true"
try:
    REMINDER_DAYS = max(0, int(os.environ.get("SA_REMINDER_DAYS", "30")))
except ValueError:
    REMINDER_DAYS = 30

# Recursive secret redaction
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
BEARER_RE = re.compile(r"(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._~+/=-]+", re.I)
KV_SECRET_RE = re.compile(r"(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?secret|client[_-]?secret|private[_-]?key|webhook[_-]?secret|requirepass)\b\s*[:=]\s*['\"]?)([^\s'\",;]{4,})", re.I)
TOKEN_PREFIX_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")
HASH_RE = re.compile(r"(\$[156y]\$[A-Za-z0-9./=+$_-]{12,}|\$2[aby]\$\d{2}\$[A-Za-z0-9./]{40,}|\$argon2[id]{0,2}\$[A-Za-z0-9./=+$_,-]{16,}|SCRAM-SHA-(?:256|512)\$[A-Za-z0-9:/=+$,_-]{16,})")

def redact_str(s):
    if not s:
        return s
    s = PEM_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = URL_CRED_RE.sub(r"\1[REDACTED]@", s)
    s = BEARER_RE.sub(r"\1[REDACTED]", s)
    s = KV_SECRET_RE.sub(r"\1[REDACTED]", s)
    s = TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", s)
    s = HASH_RE.sub("[REDACTED_HASH]", s)
    return s

def redact_obj(obj):
    if isinstance(obj, str):
        return redact_str(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if ks.lower() in ("password", "passwd", "secret", "token", "api_key", "private_key", "connection_string"):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_obj(v)
        return out
    return obj

def parse_sections(raw):
    sections = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line.startswith(BOUNDARY_PREFIX) and line.endswith(BOUNDARY_SUFFIX):
            if cur is not None:
                sections[cur] = "\n".join(buf)
            cur = line[len(BOUNDARY_PREFIX):-len(BOUNDARY_SUFFIX)]
            buf = []
        else:
            buf.append(line)
    if cur is not None:
        sections[cur] = "\n".join(buf)
    return sections

def make_stable_id(category, target, message):
    cat = re.sub(r"[^a-z0-9_]+", "_", (category or "general").lower()).strip("_") or "general"
    norm = (message or "").lower()
    norm = re.sub(r"\b\d+(?:\.\d+)?%?\b", "N", norm)
    norm = re.sub(r"/[a-z0-9._/-]+", "<path>", norm)
    norm = re.sub(r"[^a-z0-9]+", "_", norm).strip("_")
    slug = norm[:42] or "item"
    tgt_part = ""
    if target:
        ts = re.sub(r"[^a-z0-9._-]+", "-", target.lower()).strip("-")[:32]
        if ts:
            tgt_part = f".{ts}"
    h = hashlib.sha256(f"{cat}|{target}|{norm}".encode("utf-8")).hexdigest()[:6]
    return f"{cat}.{slug}{tgt_part}.{h}"

def parse_iso_utc(ts):
    if not ts or ts == "unknown":
        return None
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None

def parse_date_utc(ds):
    if not ds:
        return None
    try:
        return datetime.datetime.strptime(str(ds).strip()[:10], "%Y-%m-%d").date()
    except ValueError:
        return None

SEV_RANK = {"PASS": 0, "INFO": 1, "WARN": 2, "FAIL": 3}

def write_atomic_0600(path, content):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd, tmp_path = tempfile.mkstemp(prefix=".sa_tmp_", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

raw_in = sys.stdin.read()
sec = parse_sections(raw_in)

# Load inventory JSON
inventory = {}
inv_raw = sec.get("INVENTORY", "").strip()
if inv_raw:
    try:
        inventory = json.loads(inv_raw)
    except ValueError:
        inventory = {}

# Load CVE JSON
cve_data = {}
cve_raw = sec.get("CVE", "").strip()
if cve_raw:
    try:
        cve_data = json.loads(cve_raw)
    except ValueError:
        cve_data = {}

# Collect skipped checks and partial coverage
skipped = []
seen_skip = set()
for line in sec.get("SKIPPED", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t", 1)
    chk = parts[0].strip()
    rsn = parts[1].strip() if len(parts) > 1 else "unknown"
    if (chk, rsn) not in seen_skip:
        seen_skip.add((chk, rsn))
        skipped.append({"check": chk, "reason": rsn})

partial_reasons = []
seen_part = set()
def add_part(area, reason, detail=""):
    key = (str(area), str(reason), str(detail))
    if key not in seen_part:
        seen_part.add(key)
        partial_reasons.append({"area": str(area), "reason": str(reason), "detail": str(detail)})

for line in sec.get("PARTIAL", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t", 2)
    add_part(parts[0], parts[1] if len(parts) > 1 else "unknown", parts[2] if len(parts) > 2 else "")
for p in (inventory.get("partial_coverage") or []):
    if isinstance(p, dict):
        add_part(p.get("area", "discovery"), p.get("reason", "unknown"), p.get("detail", ""))
for p in (cve_data.get("partial_coverage") or []):
    if isinstance(p, dict):
        add_part(p.get("area", "cve"), p.get("reason", "unknown"), p.get("detail", ""))

# Collect findings from bash, inventory, and CVE engine
findings = []
def add_f(level, fid, category, target, message, evidence="", risk="", recommendation="", fixability="unknown", approval_required=False, cve=None):
    lvl = str(level).upper()
    if lvl not in SEV_RANK:
        lvl = "INFO"
    clean_id = str(fid).strip() if fid else make_stable_id(category, target, message)
    app_bool = approval_required if isinstance(approval_required, bool) else str(approval_required).lower() == "true"
    rec = {
        "id": clean_id,
        "severity": lvl,
        "category": str(category or "general"),
        "target": str(target or ""),
        "message": str(message or ""),
        "evidence": str(evidence or ""),
        "risk": str(risk or ""),
        "recommendation": str(recommendation or ""),
        "fixability": str(fixability or "unknown"),
        "approval_required": app_bool,
        "status": "active",
        "alert": lvl in ("WARN", "FAIL"),
        "alert_reason": "initial" if lvl in ("WARN", "FAIL") else "",
        "first_seen": FINISHED_AT,
        "last_seen": FINISHED_AT,
    }
    if cve:
        rec["cve"] = cve
    findings.append(rec)

for line in sec.get("FINDINGS", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t")
    while len(parts) < 10:
        parts.append("")
    add_f(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8], parts[9])

for f in (inventory.get("findings") or []):
    if isinstance(f, dict):
        add_f(
            f.get("level", "INFO"),
            f.get("id", ""),
            f.get("category", "discovery"),
            f.get("target", ""),
            f.get("message", ""),
            f.get("evidence", ""),
            f.get("risk", ""),
            f.get("recommendation", ""),
            f.get("fixability", "manual"),
            f.get("approval_required", False),
        )

for f in (cve_data.get("findings") or []):
    if isinstance(f, dict):
        add_f(
            f.get("level", "INFO"),
            f.get("id", ""),
            f.get("category", "cve"),
            f.get("target", ""),
            f.get("message", ""),
            f.get("evidence", ""),
            f.get("risk", ""),
            f.get("recommendation", ""),
            f.get("fixability", "unknown"),
            f.get("approval_required", False),
            cve=f.get("cve"),
        )

# Deduplicate finding keys (preserve order, append index suffix if truly colliding)
seen_keys = {}
for f in findings:
    base_k = f"{f['id']}::{f['target']}"
    if base_k in seen_keys:
        seen_keys[base_k] += 1
        f["_state_key"] = f"{base_k}#{seen_keys[base_k]}"
    else:
        seen_keys[base_k] = 0
        f["_state_key"] = base_k

# Load previous state (if --state-file exists or --compare-state provided)
prev_state_path = STATE_FILE if (STATE_FILE and os.path.exists(STATE_FILE)) else COMPARE_STATE
prev_state = None
if prev_state_path:
    try:
        with open(prev_state_path, "r", encoding="utf-8") as sf:
            prev_state = json.load(sf)
        if not isinstance(prev_state, dict):
            raise ValueError("State root must be a JSON object")
    except Exception as e:
        sys.stderr.write(f"ERROR: Invalid state file {prev_state_path}: {e}\n")
        sys.exit(2)

# Load approved exceptions
exceptions_list = []
if EXCEPTIONS_FILE:
    try:
        with open(EXCEPTIONS_FILE, "r", encoding="utf-8") as ef:
            ex_raw = json.load(ef)
        if isinstance(ex_raw, dict) and isinstance(ex_raw.get("exceptions"), list):
            exceptions_list = ex_raw["exceptions"]
        elif isinstance(ex_raw, list):
            exceptions_list = ex_raw
        else:
            raise ValueError("Exceptions JSON must be a list or an object containing an 'exceptions' list")
    except Exception as e:
        sys.stderr.write(f"ERROR: Invalid exceptions file {EXCEPTIONS_FILE}: {e}\n")
        sys.exit(2)

today = datetime.datetime.now(datetime.timezone.utc).date()
prev_findings = (prev_state or {}).get("findings") or {}

# Evaluate exceptions
exc_accepted = []
exc_expired = []
exc_invalidated = []

def match_exception(f):
    for ex in exceptions_list:
        if not isinstance(ex, dict):
            continue
        efid = str(ex.get("finding_id", "")).strip()
        etgt = str(ex.get("target", "*")).strip() or "*"
        if efid and efid == f["id"]:
            if etgt == "*" or etgt == f["target"]:
                return ex
    return None

for f in findings:
    ex = match_exception(f)
    if not ex:
        continue
    exp_date = parse_date_utc(ex.get("expiry_date"))
    inval_reason = ""
    conds = ex.get("invalidation_conditions") or {}
    if isinstance(conds, dict):
        if conds.get("fix_available") and f["fixability"] == "fix_available":
            inval_reason = "fix_available"
        elif conds.get("in_kev") and (f.get("cve") or {}).get("in_kev"):
            inval_reason = "in_kev"
        elif conds.get("exposure_changes_to"):
            exp_targets = conds["exposure_changes_to"]
            if isinstance(exp_targets, str):
                exp_targets = [exp_targets]
            cur_exp = (f.get("cve") or {}).get("max_exposure", "")
            if cur_exp and cur_exp in exp_targets:
                inval_reason = f"exposure_changes_to:{cur_exp}"
        elif conds.get("severity_increases"):
            pf = prev_findings.get(f["_state_key"]) or {}
            prev_s = pf.get("severity", "")
            if prev_s and SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(prev_s, 0):
                inval_reason = f"severity_increased:{prev_s}->{f['severity']}"
    ex_summary = {
        "finding_id": f["id"],
        "target": f["target"],
        "reason": str(ex.get("reason", "")),
        "approver": str(ex.get("approver", "")),
        "approval_date": str(ex.get("approval_date", "")),
        "expiry_date": str(ex.get("expiry_date", "")),
    }
    if inval_reason:
        ex_summary["invalidation_reason"] = inval_reason
        f["status"] = "invalidated_exception"
        f["exception"] = ex_summary
        f["alert"] = f["severity"] in ("WARN", "FAIL")
        f["alert_reason"] = f"exception_invalidated:{inval_reason}"
        exc_invalidated.append(ex_summary)
    elif exp_date is not None and exp_date < today:
        f["status"] = "expired_exception"
        f["exception"] = ex_summary
        f["alert"] = f["severity"] in ("WARN", "FAIL")
        f["alert_reason"] = "exception_expired"
        exc_expired.append(ex_summary)
    else:
        f["status"] = "accepted_exception"
        f["exception"] = ex_summary
        f["alert"] = False
        f["alert_reason"] = ""
        exc_accepted.append(ex_summary)

# State diff and alert decisions
now_dt = parse_iso_utc(FINISHED_AT) or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
changes = {
    "compared_to": prev_state_path or "none",
    "services_added": [],
    "services_removed": [],
    "service_versions_changed": [],
    "container_digests_changed": [],
    "custom_binary_hashes_changed": [],
    "listeners_added": [],
    "listeners_removed": [],
    "users_added": [],
    "users_removed": [],
    "sudo_changed": False,
    "ssh_keys_added": [],
    "ssh_keys_removed": [],
    "firewall_changed": False,
    "proxy_configs_changed": [],
    "findings_new": [],
    "findings_changed": [],
    "findings_resolved": [],
    "new_fixable_or_exploited_cves": [],
}

new_findings_state = {}
for f in findings:
    sk = f["_state_key"]
    pf = prev_findings.get(sk)
    if pf:
        f["first_seen"] = pf.get("first_seen", FINISHED_AT)
        f["last_seen"] = FINISHED_AT
        if f["status"] == "active":
            reasons = []
            if SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(pf.get("severity", "INFO"), 0):
                reasons.append(f"severity_increased:{pf.get('severity')}->{f['severity']}")
            if f["fixability"] == "fix_available" and pf.get("fixability") != "fix_available":
                reasons.append("fix_newly_available")
            cur_kev = bool((f.get("cve") or {}).get("in_kev"))
            prev_kev = bool(pf.get("in_kev"))
            if cur_kev and not prev_kev:
                reasons.append("kev_confirmed")
            cur_exp = (f.get("cve") or {}).get("max_exposure", "")
            prev_exp = pf.get("max_exposure", "")
            if cur_exp and prev_exp and cur_exp != prev_exp:
                reasons.append(f"exposure_changed:{prev_exp}->{cur_exp}")
            if reasons:
                f["status"] = "changed"
                f["alert"] = f["severity"] in ("WARN", "FAIL")
                f["alert_reason"] = ",".join(reasons)
                changes["findings_changed"].append({"id": f["id"], "target": f["target"], "reasons": reasons})
                if f["category"] == "cve" and ("fix_newly_available" in reasons or "kev_confirmed" in reasons):
                    changes["new_fixable_or_exploited_cves"].append(f["id"])
            else:
                f["status"] = "unchanged"
                last_al = parse_iso_utc(pf.get("last_alerted", ""))
                if f["severity"] in ("WARN", "FAIL") and REMINDER_DAYS >= 0 and last_al is not None and (now_dt - last_al).days >= REMINDER_DAYS:
                    f["alert"] = True
                    f["alert_reason"] = f"reminder_interval_{REMINDER_DAYS}d"
                else:
                    f["alert"] = False
                    f["alert_reason"] = ""
    else:
        if f["status"] == "active" and prev_state is not None:
            f["status"] = "new"
            if f["severity"] in ("WARN", "FAIL"):
                f["alert"] = True
                f["alert_reason"] = "new"
                changes["findings_new"].append(f["id"])
            if f["category"] == "cve" and (f["fixability"] == "fix_available" or (f.get("cve") or {}).get("in_kev")):
                changes["new_fixable_or_exploited_cves"].append(f["id"])

    last_alerted = FINISHED_AT if f["alert"] else ((pf or {}).get("last_alerted", ""))
    new_findings_state[sk] = {
        "id": f["id"],
        "target": f["target"],
        "severity": f["severity"],
        "fixability": f["fixability"],
        "in_kev": bool((f.get("cve") or {}).get("in_kev")),
        "max_exposure": (f.get("cve") or {}).get("max_exposure", ""),
        "first_seen": f["first_seen"],
        "last_seen": f["last_seen"],
        "last_alerted": last_alerted,
        "status": f["status"],
    }

if prev_state is not None:
    cur_keys = set(new_findings_state.keys())
    for sk, pf in prev_findings.items():
        if sk not in cur_keys and pf.get("severity") in ("WARN", "FAIL"):
            changes["findings_resolved"].append(pf.get("id", sk))

    # Diff services
    prev_svcs = {s.get("id"): s for s in (prev_state.get("services") or []) if isinstance(s, dict) and s.get("id")}
    cur_svcs = {s.get("id"): s for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("id")}
    changes["services_added"] = sorted(set(cur_svcs.keys()) - set(prev_svcs.keys()))
    changes["services_removed"] = sorted(set(prev_svcs.keys()) - set(cur_svcs.keys()))
    for sid in sorted(set(cur_svcs.keys()) & set(prev_svcs.keys())):
        cv = cur_svcs[sid].get("version", "unknown")
        pv = prev_svcs[sid].get("version", "unknown")
        if cv != pv:
            changes["service_versions_changed"].append({"id": sid, "from": pv, "to": cv})
        cd = cur_svcs[sid].get("image_digest", "unknown")
        pd = prev_svcs[sid].get("image_digest", "unknown")
        if cd != pd:
            changes["container_digests_changed"].append({"id": sid, "from": pd, "to": cd})

    # Diff custom binary hashes
    prev_bins = prev_state.get("custom_binary_hashes") or {}
    cur_bins = {b.get("path"): b.get("sha256") for b in (inventory.get("custom_binaries") or []) if isinstance(b, dict) and b.get("path")}
    for bp in sorted(set(cur_bins.keys()) | set(prev_bins.keys())):
        if cur_bins.get(bp) != prev_bins.get(bp):
            changes["custom_binary_hashes_changed"].append({"path": bp, "from": prev_bins.get(bp, "absent"), "to": cur_bins.get(bp, "absent")})

    # Diff listeners
    prev_ls = set(prev_state.get("listeners") or [])
    cur_ls = {f"{l.get('proto')}:{l.get('family')}:{l.get('bind')}:{l.get('port')}" for l in (inventory.get("listeners") or []) if isinstance(l, dict)}
    changes["listeners_added"] = sorted(cur_ls - prev_ls)
    changes["listeners_removed"] = sorted(prev_ls - cur_ls)

    # Diff host snapshot
    prev_hs = prev_state.get("host_snapshot") or {}
    cur_hs = inventory.get("host_snapshot") or {}
    prev_u = {u.get("name") for u in (prev_hs.get("users") or []) if isinstance(u, dict)}
    cur_u = {u.get("name") for u in (cur_hs.get("users") or []) if isinstance(u, dict)}
    changes["users_added"] = sorted(x for x in (cur_u - prev_u) if x)
    changes["users_removed"] = sorted(x for x in (prev_u - cur_u) if x)
    if prev_hs.get("sudo_rules_hash", "unknown") != cur_hs.get("sudo_rules_hash", "unknown"):
        changes["sudo_changed"] = True
    prev_ak = set(prev_hs.get("ssh_authorized_keys_fingerprints") or [])
    cur_ak = set(cur_hs.get("ssh_authorized_keys_fingerprints") or [])
    changes["ssh_keys_added"] = sorted(cur_ak - prev_ak)
    changes["ssh_keys_removed"] = sorted(prev_ak - cur_ak)
    if prev_hs.get("firewall_hash", "unknown") != cur_hs.get("firewall_hash", "unknown"):
        changes["firewall_changed"] = True
    prev_ph = prev_hs.get("proxy_config_hashes") or {}
    cur_ph = cur_hs.get("proxy_config_hashes") or {}
    for pp in sorted(set(prev_ph.keys()) | set(cur_ph.keys())):
        if prev_ph.get(pp) != cur_ph.get(pp):
            changes["proxy_configs_changed"].append(pp)

# Strip internal _state_key before output
for f in findings:
    f.pop("_state_key", None)

# Compute summary & exit code
pass_total = sum(1 for f in findings if f["severity"] == "PASS")
info_total = sum(1 for f in findings if f["severity"] == "INFO")
warn_total = sum(1 for f in findings if f["severity"] == "WARN")
fail_total = sum(1 for f in findings if f["severity"] == "FAIL")

warn_unaccepted = sum(1 for f in findings if f["severity"] == "WARN" and f["status"] != "accepted_exception")
fail_unaccepted = sum(1 for f in findings if f["severity"] == "FAIL" and f["status"] != "accepted_exception")
warn_alertable = sum(1 for f in findings if f["severity"] == "WARN" and f["alert"])
fail_alertable = sum(1 for f in findings if f["severity"] == "FAIL" and f["alert"])

eff_fail = fail_alertable if CHANGES_ONLY else fail_unaccepted
eff_warn = warn_alertable if CHANGES_ONLY else warn_unaccepted
is_partial = bool(partial_reasons) or os.environ.get("SA_PARTIAL_AUDIT", "false") == "true"

if eff_fail > 0:
    result = "failed"
    exit_code = 1
elif is_partial:
    result = "partial"
    exit_code = 4
elif eff_warn > 0:
    result = "warnings"
    exit_code = 3
else:
    result = "clean"
    exit_code = 0

summary = {
    "passed": pass_total,
    "info": info_total,
    "warnings": warn_total,
    "failed": fail_total,
    "warnings_unaccepted": warn_unaccepted,
    "failed_unaccepted": fail_unaccepted,
    "warnings_alertable": warn_alertable,
    "failed_alertable": fail_alertable,
    "accepted_exceptions": len(exc_accepted),
    "expired_exceptions": len(exc_expired),
    "invalidated_exceptions": len(exc_invalidated),
    "services_discovered": len(inventory.get("services") or []),
    "unknown_services": sum(1 for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("category") == "unknown"),
    "skipped_checks": len(skipped),
    "partial_coverage_items": len(partial_reasons),
    "partial": is_partial,
}

report = {
    "schema_version": SCHEMA_VERSION,
    "started_at": STARTED_AT,
    "finished_at": FINISHED_AT,
    "host": {
        "os_id": os.environ.get("SA_OS_ID", "unknown"),
        "os_pretty": os.environ.get("SA_OS_PRETTY", "unknown"),
        "kernel": os.environ.get("SA_KERNEL", "unknown"),
        "arch": os.environ.get("SA_ARCH", "unknown"),
        "is_root": os.environ.get("SA_IS_ROOT", "false") == "true",
        "openssl_version": os.environ.get("SA_OSSL_VER", "unknown"),
        "openssl_pq": os.environ.get("SA_HAS_OSSL_PQ", "false") == "true",
    },
    "options": {
        "format": OUT_FORMAT,
        "changes_only": CHANGES_ONLY,
        "reminder_days": REMINDER_DAYS,
        "check_cves": os.environ.get("SA_CHECK_CVES", "false") == "true",
        "check_kev_epss": os.environ.get("SA_CHECK_KEV_EPSS", "false") == "true",
        "check_upstream": os.environ.get("SA_CHECK_UPSTREAM", "false") == "true",
        "only_db": os.environ.get("SA_ONLY_DB", "false") == "true",
        "skip_db": os.environ.get("SA_SKIP_DB", "false") == "true",
        "fix": os.environ.get("SA_DO_FIX", "false") == "true",
        "probe_origin": os.environ.get("SA_PROBE_ORIGIN", ""),
    },
    "result": result,
    "exit_code": exit_code,
    "summary": summary,
    "inventory": {
        "services": inventory.get("services") or [],
        "listeners": inventory.get("listeners") or [],
        "custom_binaries": inventory.get("custom_binaries") or [],
        "deployment_definitions": inventory.get("deployment_definitions") or [],
        "language_artifacts_and_sboms": inventory.get("language_artifacts_and_sboms") or [],
        "schedules": inventory.get("schedules") or [],
        "proxy_routes": inventory.get("proxy_routes") or [],
    },
    "findings": findings,
    "exceptions": {
        "accepted": exc_accepted,
        "expired": exc_expired,
        "invalidated": exc_invalidated,
    },
    "changes": changes,
    "cve_summary": cve_data.get("cve_summary") or {},
    "skipped_checks": skipped,
    "partial_coverage": partial_reasons,
}

# Build state object for persistence
state_out = {
    "schema_version": SCHEMA_VERSION,
    "updated_at": FINISHED_AT,
    "findings": new_findings_state,
    "services": [
        {
            "id": s.get("id"),
            "version": s.get("version", "unknown"),
            "image_digest": (s.get("container") or {}).get("image_digest", "unknown") if isinstance(s.get("container"), dict) else "unknown",
            "category": s.get("category", "unknown"),
        }
        for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("id")
    ],
    "custom_binary_hashes": {
        b.get("path"): b.get("sha256")
        for b in (inventory.get("custom_binaries") or []) if isinstance(b, dict) and b.get("path")
    },
    "listeners": sorted({
        f"{l.get('proto')}:{l.get('family')}:{l.get('bind')}:{l.get('port')}"
        for l in (inventory.get("listeners") or []) if isinstance(l, dict)
    }),
    "host_snapshot": inventory.get("host_snapshot") or {},
}

# Redact EVERYTHING recursively before writing or printing
report = redact_obj(report)
state_out = redact_obj(state_out)

def render_markdown(rep):
    lines = []
    lines.append("# Server Audit Report")
    lines.append("")
    lines.append(f"- Schema version: `{rep['schema_version']}`")
    lines.append(f"- Finished at: `{rep['finished_at']}`")
    lines.append(f"- Result: **{rep['result']}** (exit code `{rep['exit_code']}`)")
    lines.append(f"- OS: `{rep['host']['os_pretty']}` | kernel: `{rep['host']['kernel']}` | arch: `{rep['host']['arch']}`")
    lines.append("")
    s = rep["summary"]
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | ---: |")
    lines.append(f"| Passed | {s['passed']} |")
    lines.append(f"| Warnings (unaccepted) | {s['warnings']} ({s['warnings_unaccepted']}) |")
    lines.append(f"| Failed (unaccepted) | {s['failed']} ({s['failed_unaccepted']}) |")
    lines.append(f"| Info | {s['info']} |")
    lines.append(f"| Accepted / Expired / Invalidated exceptions | {s['accepted_exceptions']} / {s['expired_exceptions']} / {s['invalidated_exceptions']} |")
    lines.append(f"| Services discovered (unknown) | {s['services_discovered']} ({s['unknown_services']}) |")
    lines.append(f"| Skipped checks | {s['skipped_checks']} |")
    lines.append(f"| Partial coverage items | {s['partial_coverage_items']} |")
    lines.append("")

    if rep["inventory"]["services"]:
        lines.append("## Service Inventory")
        lines.append("")
        lines.append("| ID | Category | Confidence | Source | Version | Exposure |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for svc in rep["inventory"]["services"]:
            exp = (svc.get("network") or {}).get("exposure", "unknown")
            lines.append(f"| `{svc.get('id')}` | `{svc.get('category')}` | `{svc.get('identity_confidence')}` | `{svc.get('installation_source')}` | `{svc.get('version')}` | `{exp}` |")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    shown = [f for f in rep["findings"] if f["severity"] in ("FAIL", "WARN")]
    if CHANGES_ONLY:
        shown = [f for f in shown if f["alert"]]
    if shown:
        for f in shown:
            lines.append(f"- **[{f['severity']}]** `{f['id']}` ({f['status']}): {f['message']}")
            if f.get("recommendation"):
                lines.append(f"  - Recommendation: {f['recommendation']}")
    else:
        lines.append("No active alertable WARN/FAIL findings.")
    lines.append("")

    if rep["exceptions"]["accepted"] or rep["exceptions"]["expired"] or rep["exceptions"]["invalidated"]:
        lines.append("## Exceptions")
        lines.append("")
        for kind in ("accepted", "expired", "invalidated"):
            for ex in rep["exceptions"][kind]:
                lines.append(f"- **{kind}**: `{ex['finding_id']}` target=`{ex['target']}` expiry=`{ex['expiry_date']}` reason={ex['reason']}")
        lines.append("")

    cs = rep.get("cve_summary") or {}
    if cs:
        lines.append("## CVE Summary")
        lines.append("")
        lines.append(f"- Ecosystem: `{cs.get('ecosystem', 'unknown')}` | Queried: `{cs.get('packages_queried', 0)}` / `{cs.get('packages_total', 0)}` (omitted by cap: `{cs.get('packages_omitted_by_cap', 0)}`)")
        lines.append(f"- Fixable: `{cs.get('fixable', 0)}` | Unfixed: `{cs.get('unfixed', 0)}` | Ignored: `{cs.get('ignored_count', 0)}` | Unscored: `{cs.get('unscored_count', 0)}` | KEV: `{cs.get('kev_matches', 0)}` | EPSS>=0.5: `{cs.get('epss_high_count', 0)}`")
        if cs.get("lockfiles_scanned", 0):
            lines.append(f"- Lockfiles scanned: `{cs.get('lockfiles_scanned', 0)}` | Lockfile pkgs queried: `{cs.get('lockfile_packages_queried', 0)}` (omitted: `{cs.get('lockfile_packages_omitted_by_cap', 0)}`) | Lockfile fixable/unfixed: `{cs.get('lockfile_fixable', 0)}` / `{cs.get('lockfile_unfixed', 0)}`")
        if cs.get("coverage_note"):
            lines.append(f"- Coverage note: {cs['coverage_note']}")
        lines.append("")

    ch = rep["changes"]
    if ch.get("compared_to") != "none":
        lines.append("## Changes Since Previous State")
        lines.append("")
        lines.append(f"- Added services: {len(ch['services_added'])} | Removed: {len(ch['services_removed'])} | Version changes: {len(ch['service_versions_changed'])} | Digest changes: {len(ch['container_digests_changed'])}")
        lines.append(f"- Custom binary hash changes: {len(ch['custom_binary_hashes_changed'])} | Listeners +/-: {len(ch['listeners_added'])}/{len(ch['listeners_removed'])}")
        lines.append(f"- Users +/-: {len(ch['users_added'])}/{len(ch['users_removed'])} | Sudo changed: {ch['sudo_changed']} | Firewall changed: {ch['firewall_changed']} | SSH keys +/-: {len(ch['ssh_keys_added'])}/{len(ch['ssh_keys_removed'])}")
        lines.append(f"- Findings new/changed/resolved: {len(ch['findings_new'])}/{len(ch['findings_changed'])}/{len(ch['findings_resolved'])}")
        lines.append("")

    if rep["partial_coverage"] or rep["skipped_checks"]:
        lines.append("## Partial Coverage and Skipped Checks")
        lines.append("")
        for p in rep["partial_coverage"]:
            lines.append(f"- Partial (`{p['area']}` / `{p['reason']}`): {p['detail']}")
        for sk in rep["skipped_checks"]:
            lines.append(f"- Skipped (`{sk['check']}`): {sk['reason']}")
        lines.append("")
    return "\n".join(lines) + "\n"

def render_text(rep):
    out = []
    suppressed = 0
    for f in rep["findings"]:
        if f["status"] == "accepted_exception":
            out.append(f"[INFO] [ACCEPTED EXCEPTION] {f['id']}: {f['message']}")
            continue
        if CHANGES_ONLY and f["severity"] in ("WARN", "FAIL") and not f["alert"]:
            suppressed += 1
            continue
        if CHANGES_ONLY and f["severity"] in ("PASS", "INFO"):
            continue
        out.append(f"[{f['severity']}] {f['message']}")
    if suppressed:
        out.append(f"[INFO] Suppressed {suppressed} unchanged previously seen finding(s) (--changes-only)")

    svcs = rep["inventory"]["services"]
    if svcs:
        unk = sum(1 for s in svcs if s.get("category") == "unknown")
        out.append(f"[INFO] Service inventory: {len(svcs)} service(s) discovered ({unk} unknown classification)")
        for s in svcs[:25]:
            exp = (s.get("network") or {}).get("exposure", "unknown")
            out.append(f"[INFO] Service {s.get('id')} | category={s.get('category')} | confidence={s.get('identity_confidence')} | source={s.get('installation_source')} | version={s.get('version')} | exposure={exp}")
        if len(svcs) > 25:
            out.append(f"[INFO] {len(svcs) - 25} more service(s) in JSON/Markdown output")

    cs = rep.get("cve_summary") or {}
    if cs:
        urg = cs.get("by_urgency") or {}
        urg_s = ", ".join(f"{k}={v}" for k, v in urg.items() if v)
        out.append(
            f"[INFO] OSV summary ({cs.get('ecosystem', 'unknown')}, {cs.get('packages_queried', 0)}/{cs.get('packages_total', 0)} pkgs, omitted={cs.get('packages_omitted_by_cap', 0)}, detail_failed={cs.get('detail_fetch_failed', 0)}): "
            f"fixable={cs.get('fixable', 0)}, unfixed={cs.get('unfixed', 0)}, ignored={cs.get('ignored_count', 0)}, unscored={cs.get('unscored_count', 0)}, kev={cs.get('kev_matches', 0)}, epss_high={cs.get('epss_high_count', 0)}"
            + (f" | lockfiles={cs.get('lockfiles_scanned', 0)}(pkgs={cs.get('lockfile_packages_queried', 0)},fixable={cs.get('lockfile_fixable', 0)})" if cs.get("lockfiles_scanned", 0) else "")
            + (f" | urgency: {urg_s}" if urg_s else "")
        )
        if cs.get("coverage_note"):
            out.append(f"[INFO] {cs['coverage_note']}")

    ch = rep["changes"]
    if ch.get("compared_to") != "none":
        out.append(
            f"[INFO] State diff ({ch['compared_to']}): services +{len(ch['services_added'])}/-{len(ch['services_removed'])}, "
            f"listeners +{len(ch['listeners_added'])}/-{len(ch['listeners_removed'])}, "
            f"findings new={len(ch['findings_new'])} changed={len(ch['findings_changed'])} resolved={len(ch['findings_resolved'])}, "
            f"bin_hash_chg={len(ch['custom_binary_hashes_changed'])}, digest_chg={len(ch['container_digests_changed'])}"
        )

    if rep["exceptions"]["accepted"] or rep["exceptions"]["expired"] or rep["exceptions"]["invalidated"]:
        out.append(
            f"[INFO] Exceptions: accepted={len(rep['exceptions']['accepted'])}, expired={len(rep['exceptions']['expired'])}, invalidated={len(rep['exceptions']['invalidated'])}"
        )

    if rep["partial_coverage"] or rep["skipped_checks"]:
        out.append(f"[INFO] Partial coverage: {len(rep['partial_coverage'])} gap(s), {len(rep['skipped_checks'])} skipped check(s)")
        for p in rep["partial_coverage"][:10]:
            out.append(f"[INFO] Partial ({p['area']}/{p['reason']}): {p['detail']}")

    sm = rep["summary"]
    out.append(
        f"Summary: {sm['passed']} passed, {sm['warnings']} warnings, {sm['failed']} failed"
        + (f", {sm['accepted_exceptions']} accepted" if sm["accepted_exceptions"] else "")
        + (f", partial ({sm['partial_coverage_items']} gap(s))" if sm["partial"] else "")
        + f" | result={rep['result']} exit_code={rep['exit_code']}"
    )
    return "\n".join(out) + "\n"

# Opt-in file outputs only (zero writes in default mode)
if JSON_OUT:
    try:
        write_atomic_0600(JSON_OUT, json.dumps(report, indent=2) + "\n")
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --json-out {JSON_OUT}: {e}\n")
        sys.exit(2)

if MD_OUT:
    try:
        write_atomic_0600(MD_OUT, render_markdown(report))
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --markdown-out {MD_OUT}: {e}\n")
        sys.exit(2)

if STATE_FILE:
    try:
        write_atomic_0600(STATE_FILE, json.dumps(state_out, indent=2) + "\n")
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --state-file {STATE_FILE}: {e}\n")
        sys.exit(2)

if OUT_FORMAT == "json":
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
elif OUT_FORMAT == "markdown":
    sys.stdout.write(render_markdown(report))
else:
    sys.stdout.write(render_text(report))

sys.exit(exit_code)
PY

    local fin_rc=0
    {
        printf '@@SA_BOUNDARY_9e8f1c2d:FINDINGS@@\n%s\n' "$FINDING_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:SKIPPED@@\n%s\n' "$SKIPPED_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:PARTIAL@@\n%s\n' "$PARTIAL_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:INVENTORY@@\n%s\n' "$INVENTORY_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:CVE@@\n%s\n' "$CVE_RESULT_JSON"
    } | SA_SCHEMA_VERSION="$AUDIT_SCHEMA_VERSION" \
        SA_STARTED_AT="$AUDIT_STARTED_AT" \
        SA_FORMAT="$OUTPUT_FORMAT" \
        SA_JSON_OUT="$JSON_OUT" \
        SA_MD_OUT="$MARKDOWN_OUT" \
        SA_STATE_FILE="$STATE_FILE" \
        SA_COMPARE_STATE="$COMPARE_STATE" \
        SA_EXCEPTIONS="$EXCEPTIONS_FILE" \
        SA_CHANGES_ONLY="$CHANGES_ONLY" \
        SA_REMINDER_DAYS="$REMINDER_DAYS" \
        SA_CHECK_CVES="$CHECK_CVES" \
        SA_CHECK_KEV_EPSS="$CHECK_KEV_EPSS" \
        SA_CHECK_UPSTREAM="$CHECK_UPSTREAM" \
        SA_ONLY_DB="$ONLY_DB" \
        SA_SKIP_DB="$SKIP_DB" \
        SA_DO_FIX="$DO_FIX" \
        SA_PROBE_ORIGIN="$PROBE_ORIGIN" \
        SA_IS_ROOT="$IS_ROOT" \
        SA_OS_ID="$OS_ID" \
        SA_OS_PRETTY="$OS_PRETTY" \
        SA_KERNEL="$KERNEL_VER" \
        SA_ARCH="$ARCH_VAL" \
        SA_OSSL_VER="$OPENSSL_VER" \
        SA_HAS_OSSL_PQ="$HAS_OSSL_PQ" \
        SA_PARTIAL_AUDIT="$PARTIAL_AUDIT" \
        python3 -c "$py_fin" || fin_rc=$?
    return "$fin_rc"
}

finalize_report
exit $?
