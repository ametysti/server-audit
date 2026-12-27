audit_nginx_config_mistakes() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    run_py_module nginx_check.py 2>/dev/null || true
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

    local disc_rc=0
    local disc_out=""
    disc_out="$(SA_IS_ROOT="$IS_ROOT" \
        SA_SSH_TAILSCALE_ONLY="${SSH_TAILSCALE_ONLY:-false}" \
        SA_FW_DEFAULT_DROP="${FW_DEFAULT_DROP:-false}" \
        SA_FW_CDN_RESTRICTED="${FW_CDN_RESTRICTED:-false}" \
        SA_HAS_TAILSCALE="${HAS_TAILSCALE:-false}" \
        SA_HAS_VPN="${HAS_VPN:-false}" \
        run_py_module discovery.py)" || disc_rc=$?
    if [[ "$disc_rc" -ne 0 || -z "$disc_out" ]]; then
        INVENTORY_JSON="{}"
        warn "Structured service discovery failed (exit code $disc_rc)" "discovery.engine_failed" "inventory"
        record_partial "discovery" "engine_error" "discover_service_inventory exited with code $disc_rc"
        return 0
    fi
    INVENTORY_JSON="$disc_out"
}

run_cve_audit() {
    local cve_rc=0
    local cve_out=""
    cve_out="$(printf '%s' "$INVENTORY_JSON" | AUDIT_CHECK_KEV_EPSS="$CHECK_KEV_EPSS" AUDIT_CVE_MAX_PACKAGES="$CVE_MAX_PACKAGES" run_py_module_timeout 90 cve.py)" || cve_rc=$?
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

run_credentials_audit() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$(SA_IS_ROOT="$IS_ROOT" run_py_module_timeout 30 credentials_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        CRED_RESULT_JSON='{}'
        record_partial "credentials" "engine_error" "credentials_check.py exited with code $rc"
        return 0
    fi
    CRED_RESULT_JSON="$out"
}

run_audit_fim_log_check() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$(SA_IS_ROOT="$IS_ROOT" SA_AUDIT_SCRIPT="${SCRIPT_DIR:+${SCRIPT_DIR}/audit.sh}" run_py_module_timeout 30 audit_fim_log_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        AUDIT_FIM_RESULT_JSON='{}'
        record_partial "audit_fim" "engine_error" "audit_fim_log_check.py exited with code $rc"
        return 0
    fi
    AUDIT_FIM_RESULT_JSON="$out"
}

run_backup_rollback_check() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$(printf '%s' "$INVENTORY_JSON" | SA_IS_ROOT="$IS_ROOT" \
        SA_BACKUP_EVIDENCE="$BACKUP_EVIDENCE_FILE" \
        SA_VERIFY_BACKUP_ARCHIVE="$VERIFY_BACKUP_ARCHIVE" \
        run_py_module_timeout 45 backup_rollback_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        BACKUP_ROLLBACK_RESULT_JSON='{}'
        record_partial "backups" "engine_error" "backup_rollback_check.py exited with code $rc"
        return 0
    fi
    BACKUP_ROLLBACK_RESULT_JSON="$out"
}

run_upstream_audit() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$({
        printf '@@SA_UPSTREAM_INV@@\n%s\n' "$INVENTORY_JSON"
        printf '@@SA_UPSTREAM_CVE@@\n%s\n' "$CVE_RESULT_JSON"
    } | SA_HAPROXY_VER="${HAPROXY_VER:-}" \
        SA_VINYL_VER="${VINYL_VER:-}" \
        SA_NODE_EXP_VER="${NODE_EXP_VER:-}" \
        SA_CHECK_CVES="$CHECK_CVES" \
        run_py_module_timeout 60 upstream_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
        UPSTREAM_RESULT_JSON='{"findings":[],"partial_coverage":[{"area":"upstream","reason":"timeout","detail":"upstream_check.py timed out after 60s"}],"coverage":{"upstream":"partial"},"meta":{}}'
        record_partial "upstream" "timeout" "upstream_check.py timed out after 60s"
        return 0
    fi
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        UPSTREAM_RESULT_JSON='{}'
        record_partial "upstream" "engine_error" "upstream_check.py exited with code $rc"
        return 0
    fi
    UPSTREAM_RESULT_JSON="$out"
}

run_net_probes() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    if [[ "${#PROBE_HTTP_URLS[@]}" -eq 0 && "${#PROBE_DNS_DOMAINS[@]}" -eq 0 && "$PROBE_TLS_LOCAL" != "true" && "$PROBE_METADATA" != "true" ]]; then
        return 0
    fi
    local http_joined="" dns_joined=""
    if [[ "${#PROBE_HTTP_URLS[@]}" -gt 0 ]]; then
        http_joined="$(printf '%s\n' "${PROBE_HTTP_URLS[@]}")"
    fi
    if [[ "${#PROBE_DNS_DOMAINS[@]}" -gt 0 ]]; then
        dns_joined="$(printf '%s\n' "${PROBE_DNS_DOMAINS[@]}")"
    fi
    local rc=0
    local out=""
    out="$(printf '%s' "$INVENTORY_JSON" | SA_PROBE_HTTP_URLS="$http_joined" \
        SA_PROBE_DNS_DOMAINS="$dns_joined" \
        SA_PROBE_TLS_LOCAL="$PROBE_TLS_LOCAL" \
        SA_PROBE_METADATA="$PROBE_METADATA" \
        SA_HAS_OSSL_PQ="$HAS_OSSL_PQ" \
        run_py_module_timeout 60 net_probes.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
        NET_PROBE_RESULT_JSON='{"findings":[],"partial_coverage":[{"area":"http_tls_dns","reason":"timeout","detail":"net_probes.py timed out after 60s"}],"coverage":{"http_tls_dns":"partial"},"meta":{}}'
        record_partial "http_tls_dns" "timeout" "net_probes.py timed out after 60s"
        return 0
    fi
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        NET_PROBE_RESULT_JSON='{}'
        record_partial "http_tls_dns" "engine_error" "net_probes.py exited with code $rc"
        return 0
    fi
    NET_PROBE_RESULT_JSON="$out"
}

run_crypto_cbom_check() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$({
        printf '@@SA_CBOM_INV@@\n%s\n' "$INVENTORY_JSON"
        printf '@@SA_CBOM_PROBES@@\n%s\n' "$NET_PROBE_RESULT_JSON"
    } | SA_IS_ROOT="$IS_ROOT" \
        SA_OSSL_VER="$OPENSSL_VER" \
        SA_HAS_OSSL_PQ="$HAS_OSSL_PQ" \
        SA_WG_SUMMARY="${SA_WG_SUMMARY:-}" \
        SA_SSH_META="${SA_SSH_META:-}" \
        SA_PROXY_META="${SA_PROXY_META:-}" \
        SA_TAILSCALE_VER="${TS_CHECK_VER:-}" \
        SA_TAILSCALE_ACTIVE="${TS_ACTIVE:-false}" \
        SA_TAILSCALE_PQ_PEERS="${TS_PQ_PEERS:-0}" \
        SA_TAILSCALE_CL_PEERS="${TS_CLASSICAL_PEERS:-0}" \
        SA_TAILSCALE_ACTIVE_PEERS="${TS_ACTIVE_PEERS:-0}" \
        run_py_module_timeout 45 crypto_cbom_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
        CRYPTO_CBOM_RESULT_JSON='{"findings":[],"partial_coverage":[{"area":"cbom","reason":"timeout","detail":"crypto_cbom_check.py timed out after 45s"}],"coverage":{"cbom":"partial"},"meta":{"cbom_entries":[],"cbom_summary":{}}}'
        record_partial "cbom" "timeout" "crypto_cbom_check.py timed out after 45s"
        return 0
    fi
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        CRYPTO_CBOM_RESULT_JSON='{}'
        record_partial "cbom" "engine_error" "crypto_cbom_check.py exited with code $rc"
        return 0
    fi
    CRYPTO_CBOM_RESULT_JSON="$out"
}

run_host_security_check() {
    [[ "$HAS_PYTHON3" == "true" ]] || return 0
    local rc=0
    local out=""
    out="$(SA_IS_ROOT="$IS_ROOT" run_py_module_timeout 45 host_security_check.py 2>/dev/null)" || rc=$?
    if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
        HOST_SEC_RESULT_JSON='{"findings":[],"partial_coverage":[{"area":"host_security","reason":"timeout","detail":"host_security_check.py timed out after 45s"}],"coverage":{"host_security":"partial"},"meta":{}}'
        record_partial "host_security" "timeout" "host_security_check.py timed out after 45s"
        return 0
    fi
    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        HOST_SEC_RESULT_JSON='{}'
        record_partial "host_security" "engine_error" "host_security_check.py exited with code $rc"
        return 0
    fi
    HOST_SEC_RESULT_JSON="$out"
}
