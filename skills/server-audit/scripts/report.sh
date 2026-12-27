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

    local fin_rc=0
    {
        printf '@@SA_BOUNDARY_9e8f1c2d:FINDINGS@@\n%s\n' "$FINDING_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:SKIPPED@@\n%s\n' "$SKIPPED_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:PARTIAL@@\n%s\n' "$PARTIAL_RECORDS"
        printf '@@SA_BOUNDARY_9e8f1c2d:INVENTORY@@\n%s\n' "$INVENTORY_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:CVE@@\n%s\n' "$CVE_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:CREDENTIALS@@\n%s\n' "$CRED_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:AUDIT_FIM@@\n%s\n' "$AUDIT_FIM_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:BACKUP_ROLLBACK@@\n%s\n' "$BACKUP_ROLLBACK_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:UPSTREAM@@\n%s\n' "$UPSTREAM_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:NET_PROBES@@\n%s\n' "$NET_PROBE_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:PROVIDER_BOUNDARY@@\n%s\n' "$PROVIDER_BOUNDARY_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:CRYPTO_CBOM@@\n%s\n' "$CRYPTO_CBOM_RESULT_JSON"
        printf '@@SA_BOUNDARY_9e8f1c2d:HOST_SEC@@\n%s\n' "$HOST_SEC_RESULT_JSON"
    } | SA_SCHEMA_VERSION="$AUDIT_SCHEMA_VERSION" \
        SA_STARTED_AT="$AUDIT_STARTED_AT" \
        SA_FORMAT="$OUTPUT_FORMAT" \
        SA_JSON_OUT="$JSON_OUT" \
        SA_MD_OUT="$MARKDOWN_OUT" \
        SA_CBOM_OUT="$CBOM_OUT" \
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
        SA_PROBE_HTTP_COUNT="${#PROBE_HTTP_URLS[@]}" \
        SA_PROBE_DNS_COUNT="${#PROBE_DNS_DOMAINS[@]}" \
        SA_PROBE_TLS_LOCAL="$PROBE_TLS_LOCAL" \
        SA_PROBE_METADATA="$PROBE_METADATA" \
        SA_BACKUP_EVIDENCE="$BACKUP_EVIDENCE_FILE" \
        SA_VERIFY_BACKUP_ARCHIVE="$VERIFY_BACKUP_ARCHIVE" \
        SA_IS_ROOT="$IS_ROOT" \
        SA_OS_ID="$OS_ID" \
        SA_OS_PRETTY="$OS_PRETTY" \
        SA_KERNEL="$KERNEL_VER" \
        SA_ARCH="$ARCH_VAL" \
        SA_OSSL_VER="$OPENSSL_VER" \
        SA_HAS_OSSL_PQ="$HAS_OSSL_PQ" \
        SA_PARTIAL_AUDIT="$PARTIAL_AUDIT" \
        run_py_module report.py || fin_rc=$?
    return "$fin_rc"
}

run_audit_main() {
    detect_host_os_and_openssl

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
    else
        run_os_resources_checks
        run_accounts_checks
        run_kernel_mac_checks
        run_vpn_firewall_checks
        run_ssh_checks
        run_network_proxy_checks
        run_apps_checks
        run_containers_logging_checks
        run_host_security_check
        run_net_probes
        run_crypto_cbom_check
    fi

    finalize_report
    exit $?
}
