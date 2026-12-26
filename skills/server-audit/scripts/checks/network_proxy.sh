run_network_proxy_checks() {
    # Public listening sockets
    set_category "network"
    if command -v ss >/dev/null 2>&1; then
        SS_OUT="$(ss -tulpn 2>/dev/null || true)"
        check_exposed_port "$SS_OUT" 2375 "Unencrypted Docker API" "fail"
        check_exposed_port "$SS_OUT" 2019 "Caddy admin API" "fail"
        check_exposed_port "$SS_OUT" 5900 "VNC" "fail"
        check_exposed_port "$SS_OUT" 10250 "Kubernetes kubelet API" "fail"
        check_exposed_port "$SS_OUT" 23 "Telnet (plaintext)" "fail"
        check_exposed_port "$SS_OUT" 21 "FTP" "warn"
        check_exposed_port "$SS_OUT" 69 "TFTP" "warn"
        check_exposed_port "$SS_OUT" 445 "SMB" "warn"
        check_exposed_port "$SS_OUT" 2049 "NFS" "warn"
        check_exposed_port "$SS_OUT" 873 "rsync daemon" "warn"
        check_exposed_port "$SS_OUT" 5601 "Kibana" "warn"
        check_exposed_port "$SS_OUT" 8086 "InfluxDB" "warn"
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
        if grep -qE '(0\.0\.0\.0|\[::\]|\*):9093[[:space:]]' <<< "$SS_OUT"; then
            if [[ "$FW_DEFAULT_DROP" == "true" ]]; then
                info "Alertmanager listens on :9093 (default-drop host firewall active)"
            else
                warn "Alertmanager listens on wildcard :9093 without a detected default-drop firewall"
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

    if [[ -r /etc/exports ]]; then
        NFS_EXPORTS="$(grep -vE '^[[:space:]]*(#|$)' /etc/exports 2>/dev/null || true)"
        if [[ -n "$NFS_EXPORTS" ]] && grep -qE 'no_root_squash|\*[[:space:]]*\([^)]*\brw\b' <<< "$NFS_EXPORTS"; then
            fail "Insecure NFS export in /etc/exports (wildcard rw or no_root_squash)" "network.nfs_insecure_export" "/etc/exports" "Restrict NFS exports to specific subnets/hosts and enable root_squash" "manual" "true"
        fi
    fi

    if [[ ! -r /etc/resolv.conf ]] || ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' /etc/resolv.conf 2>/dev/null; then
        warn "/etc/resolv.conf is missing or has no nameserver entries configured" "network.dns_no_nameserver" "/etc/resolv.conf" "Configure valid DNS nameservers (or verify systemd-resolved stub)" "manual" "true"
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
            if grep -qiE '^[[:space:]]*stats[[:space:]]+enable\b' /etc/haproxy/haproxy.cfg && ! grep -qiE '^[[:space:]]*(stats[[:space:]]+auth|http-request[[:space:]]+auth)\b' /etc/haproxy/haproxy.cfg; then
                warn "HAProxy stats page is enabled without authentication (unless bound exclusively to loopback/VPN)" "proxy.haproxy.stats_no_auth" "/etc/haproxy/haproxy.cfg" "Add stats auth / http-request auth or bind the stats frontend strictly to 127.0.0.1 or a unix socket" "manual" "true"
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
            if [[ "$HAS_PYTHON3" == "true" ]]; then
                NGINX_MISTAKES="$(audit_nginx_config_mistakes <<< "$NGINX_DUMP" || true)"
                if [[ -n "$NGINX_MISTAKES" ]]; then
                    while IFS=$'\t' read -r _nm_code _nm_detail; do
                        [[ -z "$_nm_code" ]] && continue
                        case "$_nm_code" in
                            alias_traversal)
                                fail "Nginx off-by-slash alias path traversal risk (${_nm_detail}); matching trailing slashes required on location and alias" "proxy.nginx.alias_traversal" "nginx" "Ensure both location and alias end with a trailing slash (or neither does)" "manual" "true"
                                ;;
                            autoindex_on)
                                warn "Nginx enables directory listing (autoindex on)" "proxy.nginx.autoindex_on" "nginx" "Set autoindex off unless public directory browsing is intentional" "manual" "true"
                                ;;
                            stub_status_exposed)
                                warn "Nginx stub_status endpoint (${_nm_detail}) lacks loopback allow/deny all restriction" "proxy.nginx.stub_status_exposed" "nginx" "Restrict stub_status with allow 127.0.0.1; allow ::1; deny all;" "manual" "true"
                                ;;
                            dotfiles_unblocked)
                                warn "Nginx configures a document root without a dotfile deny rule (e.g. location ~ /\\. { deny all; })" "proxy.nginx.dotfiles_unblocked" "nginx" "Add a rule denying requests to hidden dotfiles (allowing /.well-known/ if needed)" "manual" "true"
                                ;;
                            admin_metrics_exposed)
                                warn "Nginx admin/metrics endpoint (${_nm_detail}) lacks auth or loopback restriction" "proxy.nginx.admin_metrics_exposed" "nginx" "Restrict ${_nm_detail} with auth_basic/auth_request or allow 127.0.0.1; deny all;" "manual" "true"
                                ;;
                            missing_hsts)
                                info "Nginx TLS config lacks Strict-Transport-Security (HSTS) header" "proxy.nginx.missing_hsts" "nginx" "Add Strict-Transport-Security header once HTTPS is verified for all subdomains" "manual" "true"
                                ;;
                            missing_csp)
                                info "Nginx TLS config lacks Content-Security-Policy (CSP) header" "proxy.nginx.missing_csp" "nginx" "Add an appropriate Content-Security-Policy header tested in Report-Only mode first" "manual" "true"
                                ;;
                        esac
                    done <<< "$NGINX_MISTAKES"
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
            AP_IDX_FILES=""
            AP_STAT_FILES=""
            while IFS= read -r _apf; do
                [[ -f "$_apf" && -r "$_apf" ]] || continue
                _ap_body="$(grep -vE '^[[:space:]]*#' "$_apf" 2>/dev/null || true)"
                if grep -qiE '^[[:space:]]*Options[[:space:]].*(^|[[:space:]])\+?Indexes([[:space:]]|$)' <<< "$_ap_body"; then
                    AP_IDX_FILES+="${_apf}"$'\n'
                fi
                if grep -qiE 'SetHandler[[:space:]]+(server-status|server-info)\b' <<< "$_ap_body" && ! grep -qiE 'Require[[:space:]]+(local|ip[[:space:]]+127\.0\.0\.1)' <<< "$_ap_body"; then
                    AP_STAT_FILES+="${_apf}"$'\n'
                fi
            done < <(find "$APACHE_DIR" -type f -name '*.conf' 2>/dev/null || true)
            AP_IDX_FILES="$(sed '/^$/d' <<< "$AP_IDX_FILES" || true)"
            AP_STAT_FILES="$(sed '/^$/d' <<< "$AP_STAT_FILES" || true)"
            if [[ -n "$AP_IDX_FILES" ]]; then
                warn "Apache enables directory listing (Options Indexes) in: $(paste -sd, - <<< "$AP_IDX_FILES" || true)" "proxy.apache.indexes_enabled" "$APACHE_DIR" "Remove Indexes (or set Options -Indexes) unless directory listing is intentional" "manual" "true"
            fi
            if [[ -n "$AP_STAT_FILES" ]]; then
                warn "Apache server-status/server-info handler lacks Require local restriction in: $(paste -sd, - <<< "$AP_STAT_FILES" || true)" "proxy.apache.status_exposed" "$APACHE_DIR" "Restrict server-status/server-info handlers with Require local" "manual" "true"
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

        # Basic local cert SAN/CN check against Let's Encrypt directory domain names
        for le_cert in /etc/letsencrypt/live/*/fullchain.pem; do
            [[ -r "$le_cert" ]] || continue
            le_dir="$(dirname "$le_cert")"
            le_dom="$(basename "$le_dir")"
            [[ "$le_dom" == "README" || -z "$le_dom" ]] && continue
            le_sans="$(openssl x509 -in "$le_cert" -noout -ext subjectAltName -subject 2>/dev/null || true)"
            if [[ -n "$le_sans" ]]; then
                le_parent="*.${le_dom#*.}"
                if ! grep -qiF "$le_dom" <<< "$le_sans" && ! grep -qiF "$le_parent" <<< "$le_sans"; then
                    warn "TLS certificate SAN/subject does not appear to match Let's Encrypt domain ${le_dom}: ${le_cert}" "tls_certs.hostname_mismatch" "$le_cert" "Reissue or verify certificate domain coverage for ${le_dom}" "manual" "true"
                fi
            fi
        done
    fi
}
