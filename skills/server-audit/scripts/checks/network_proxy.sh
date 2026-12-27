ftp_conf_anonymous_enabled() {
    local ff="$1"
    [[ -f "$ff" && -r "$ff" ]] || return 1
    if grep -qiE '^[[:space:]]*(anonymous_enable|AnonymousOnly|Anonymous)[[:space:]]*=?[[:space:]]*(YES|yes|on|true|1)([[:space:]]|$)' "$ff" 2>/dev/null; then
        return 0
    fi
    return 1
}

snmp_conf_default_community() {
    local sf="$1"
    [[ -f "$sf" && -r "$sf" ]] || return 1
    if grep -qiE '^[[:space:]]*(rocommunity|rwcommunity|rocommunity6|rwcommunity6)[[:space:]]+(public|private)([[:space:]]|$)' "$sf" 2>/dev/null; then
        return 0
    fi
    if grep -qiE '^[[:space:]]*com2sec[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+(public|private)([[:space:]]|$)' "$sf" 2>/dev/null; then
        return 0
    fi
    return 1
}

rsync_conf_no_auth() {
    local rf="$1"
    [[ -f "$rf" && -r "$rf" ]] || return 1
    local body
    body="$(grep -vE '^[[:space:]]*(#|;|$)' "$rf" 2>/dev/null || true)"
    if grep -qE '^[[:space:]]*\[[^]]+\]' <<< "$body" && ! grep -qiE '^[[:space:]]*(auth[[:space:]]+users|secrets[[:space:]]+file)[[:space:]]*=' <<< "$body"; then
        return 0
    fi
    return 1
}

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
        check_exposed_port "$SS_OUT" 11434 "Ollama API" "warn"
        check_exposed_port "$SS_OUT" 4000 "LiteLLM proxy" "warn"
        check_exposed_port "$SS_OUT" 5678 "n8n workflow automation" "warn"
        check_exposed_port "$SS_OUT" 8265 "Ray dashboard" "fail"
        check_exposed_port "$SS_OUT" 7860 "Gradio/Langflow UI" "warn"
        check_exposed_port "$SS_OUT" 8888 "Jupyter notebook" "warn"
        check_exposed_port "$SS_OUT" 6333 "Qdrant HTTP API" "warn"
        check_exposed_port "$SS_OUT" 6334 "Qdrant gRPC API" "warn"
        check_exposed_port "$SS_OUT" 19530 "Milvus" "warn"
        check_exposed_port "$SS_OUT" 8188 "ComfyUI" "warn"
        check_exposed_port "$SS_OUT" 8200 "HashiCorp Vault" "warn"
        check_exposed_port "$SS_OUT" 4646 "Nomad API" "warn"
        check_exposed_port "$SS_OUT" 6443 "Kubernetes API" "warn"
        check_exposed_port "$SS_OUT" 10255 "Kubernetes kubelet read-only" "warn"
        check_exposed_port "$SS_OUT" 2380 "etcd peer" "warn"
        check_exposed_port "$SS_OUT" 9001 "Portainer/Supervisor/MinIO console" "warn"
        check_exposed_port "$SS_OUT" 3000 "Grafana" "warn"
        check_exposed_port "$SS_OUT" 5984 "CouchDB" "warn"
        check_exposed_port "$SS_OUT" 10000 "Webmin" "warn"
        check_exposed_port "$SS_OUT" 8006 "Proxmox VE" "warn"
        check_exposed_port "$SS_OUT" 5000 "Docker registry" "warn"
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

    # Common exposed service misconfigurations (FTP, SNMP, rsync, admin APIs)
    FTP_ANON_FILES=""
    for ff in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd/proftpd.conf; do
        if ftp_conf_anonymous_enabled "$ff"; then
            FTP_ANON_FILES+="${ff},"
        fi
    done
    if [[ -f /etc/pure-ftpd/conf/NoAnonymous && -r /etc/pure-ftpd/conf/NoAnonymous ]]; then
        if ! grep -qiE '^(yes|on|true|1)$' /etc/pure-ftpd/conf/NoAnonymous 2>/dev/null; then
            FTP_ANON_FILES+="/etc/pure-ftpd/conf/NoAnonymous,"
        fi
    fi
    if [[ -n "$FTP_ANON_FILES" ]]; then
        fail "FTP server allows anonymous login: ${FTP_ANON_FILES%,}" "network.ftp.anonymous_enabled" "ftp" "Disable anonymous FTP (anonymous_enable=NO) or require authenticated TLS-only access" "manual" "true"
    fi

    SNMP_DEFAULT=""
    for sf in /etc/snmp/snmpd.conf /etc/snmp/snmp.conf; do
        if snmp_conf_default_community "$sf"; then
            SNMP_DEFAULT+="${sf},"
        fi
    done
    if [[ -n "$SNMP_DEFAULT" ]]; then
        warn "SNMP daemon uses default community string (public/private): ${SNMP_DEFAULT%,}" "network.snmp.default_community" "snmpd" "Change SNMP community strings or migrate to SNMPv3 authPriv" "manual" "true"
    fi

    if rsync_conf_no_auth /etc/rsyncd.conf; then
        warn "rsync daemon module(s) configured without auth users/secrets file" "network.rsync.no_auth" "/etc/rsyncd.conf" "Require auth users + secrets file or restrict hosts allow and bind to loopback" "manual" "true"
    fi

    if [[ -f /etc/rabbitmq/rabbitmq.conf && -r /etc/rabbitmq/rabbitmq.conf ]]; then
        if grep -qiE '^[[:space:]]*loopback_users\.guest[[:space:]]*=[[:space:]]*false' /etc/rabbitmq/rabbitmq.conf 2>/dev/null; then
            warn "RabbitMQ allows default guest user from remote hosts (loopback_users.guest = false)" "network.rabbitmq.guest_remote" "/etc/rabbitmq/rabbitmq.conf" "Disable remote guest access or change default guest credentials" "manual" "true"
        fi
    fi

    if [[ -d /etc/consul.d || -f /etc/consul.hcl || -f /etc/consul.d/consul.hcl ]]; then
        CONSUL_TXT="$(cat /etc/consul.hcl /etc/consul.d/*.hcl /etc/consul.d/*.json 2>/dev/null || true)"
        if [[ -n "$CONSUL_TXT" ]] && ! grep -qiE 'enabled[[:space:]]*=[[:space:]]*true|"enabled"[[:space:]]*:[[:space:]]*true' <<< "$CONSUL_TXT"; then
            warn "Consul ACLs do not appear enabled in config" "network.consul.acl_disabled" "/etc/consul.d" "Enable Consul ACLs (acl { enabled = true }) and default deny" "manual" "true"
        fi
    fi

    if [[ -f /etc/vault.d/vault.hcl || -f /etc/vault/config.hcl ]]; then
        VAULT_TXT="$(cat /etc/vault.d/vault.hcl /etc/vault/config.hcl 2>/dev/null || true)"
        if grep -qiE 'tls_disable[[:space:]]*=[[:space:]]*(1|true)' <<< "$VAULT_TXT"; then
            warn "Vault listener disables TLS (tls_disable = true)" "network.vault.tls_disabled" "/etc/vault.d/vault.hcl" "Enable TLS on Vault listeners (tls_disable = false)" "manual" "true"
        fi
    fi

    if [[ -f /etc/etcd/etcd.conf || -f /etc/etcd/etcd.conf.yml ]]; then
        ETCD_TXT="$(cat /etc/etcd/etcd.conf /etc/etcd/etcd.conf.yml 2>/dev/null || true)"
        if [[ -n "$ETCD_TXT" ]] && ! grep -qiE 'client-cert-auth[[:space:]]*[:=][[:space:]]*(true|1)|--client-cert-auth' <<< "$ETCD_TXT"; then
            warn "etcd client certificate authentication is not enabled in config" "network.etcd.no_client_cert_auth" "/etc/etcd/etcd.conf" "Enable TLS client-cert-auth on etcd peers and clients" "manual" "true"
        fi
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
            # Strip comments and include /etc/haproxy/conf.d/*.cfg if present
            HAP_CFG_BODY="$(grep -hE -v '^[[:space:]]*#' /etc/haproxy/haproxy.cfg /etc/haproxy/conf.d/*.cfg 2>/dev/null || true)"
            if grep -qiE '^[[:space:]]*(bind|ssl-default-bind-options).*\ballow-0rtt\b' <<< "$HAP_CFG_BODY"; then
                warn "HAProxy enables TLS 1.3 0-RTT early data (allow-0rtt; replay exposure risk)" "proxy.haproxy.tls_0rtt_enabled" "/etc/haproxy/haproxy.cfg" "Remove allow-0rtt unless endpoints are strictly idempotent and protected against replay" "manual" "true"
            fi
            HAP_BUFSIZE="$(grep -iE '^[[:space:]]*tune\.bufsize[[:space:]]+[0-9]+' <<< "$HAP_CFG_BODY" | tail -n 1 | awk '{print $2}' || true)"
            if [[ "$HAP_BUFSIZE" =~ ^[0-9]+$ && "$HAP_BUFSIZE" -lt 8192 ]]; then
                warn "HAProxy tune.bufsize (${HAP_BUFSIZE}) is tight for PQ ClientHello/large headers" "proxy.haproxy.small_bufsize" "/etc/haproxy/haproxy.cfg" "Set tune.bufsize >= 16384 (default) to accommodate larger headers and key shares" "manual" "true"
            fi
            if ! grep -qiE '^[[:space:]]*timeout[[:space:]]+http-request\b' <<< "$HAP_CFG_BODY" || ! grep -qiE '^[[:space:]]*timeout[[:space:]]+client\b' <<< "$HAP_CFG_BODY"; then
                warn "HAProxy config is missing timeout http-request or timeout client (slowloris risk)" "proxy.haproxy.missing_timeouts" "/etc/haproxy/haproxy.cfg" "Configure explicit timeout http-request (e.g. 5s-10s) and timeout client" "manual" "true"
            fi
            if ! grep -qiE 'stick-table|conn_rate|http_req_rate|sc[0-9]_conn_cur' <<< "$HAP_CFG_BODY"; then
                info "HAProxy config has no stick-table rate/connection limiting configured" "proxy.haproxy.no_rate_or_conn_limit" "/etc/haproxy/haproxy.cfg"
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
                            ssl_early_data_on)
                                warn "Nginx enables TLS 1.3 0-RTT early data (ssl_early_data on; replay exposure risk)" "proxy.nginx.tls_0rtt_enabled" "nginx" "Disable ssl_early_data unless endpoints are strictly idempotent and guarded against replay" "manual" "true"
                                ;;
                            long_session_ticket)
                                warn "Nginx ssl_session_timeout exceeds 24h (long TLS resumption ticket lifetime)" "proxy.nginx.long_session_ticket" "nginx" "Keep ssl_session_timeout <= 24h and rotate session ticket keys regularly" "manual" "true"
                                ;;
                            small_header_buffers)
                                warn "Nginx header buffers are tight for PQ ClientHello/headers (${_nm_detail})" "proxy.nginx.small_header_buffers" "nginx" "Ensure client_header_buffer_size >= 1k and large_client_header_buffers >= 4 8k" "manual" "true"
                                ;;
                            unlimited_body_size)
                                warn "Nginx sets client_max_body_size 0 (unlimited request body size)" "proxy.nginx.unlimited_body_size" "nginx" "Set a bounded client_max_body_size appropriate for the application" "manual" "true"
                                ;;
                            high_slowloris_timeout)
                                warn "Nginx sets high client header/body timeout (${_nm_detail}; slowloris risk)" "proxy.nginx.high_slowloris_timeout" "nginx" "Set client_header_timeout and client_body_timeout <= 60s" "manual" "true"
                                ;;
                            no_rate_limit_auth)
                                warn "Nginx auth/admin location(s) lack limit_req rate limiting: ${_nm_detail}" "proxy.nginx.no_rate_limit_auth" "nginx" "Apply limit_req_zone / limit_req on authentication endpoints" "manual" "true"
                                ;;
                            no_conn_limit)
                                info "Nginx TLS config does not use limit_conn per-IP connection limits" "proxy.nginx.no_conn_limit" "nginx"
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
            if ! grep -qE '^[[:space:]]*(timeouts|read_header|read_body)\b' /etc/caddy/Caddyfile; then
                info "Caddyfile does not configure explicit server read_header/read_body timeouts" "proxy.caddy.no_explicit_timeouts" "/etc/caddy/Caddyfile"
            fi
            if ! grep -qE '^[[:space:]]*request_body\b' /etc/caddy/Caddyfile; then
                info "Caddyfile does not configure explicit request_body max_size limit" "proxy.caddy.no_body_limit" "/etc/caddy/Caddyfile"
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
            AP_ACTIVE_CONF="$(grep -rhE -v '^[[:space:]]*#' "$APACHE_DIR" --include='*.conf' 2>/dev/null || true)"
            if ! grep -qiE '^[[:space:]]*RequestReadTimeout[[:space:]]' <<< "$AP_ACTIVE_CONF"; then
                warn "Apache config lacks RequestReadTimeout (mod_reqtimeout slowloris protection)" "proxy.apache.no_reqtimeout" "$APACHE_DIR" "Enable mod_reqtimeout and set RequestReadTimeout header/body limits" "manual" "true"
            fi
            AP_TIMEOUT="$(grep -iE '^[[:space:]]*Timeout[[:space:]]+[0-9]+' <<< "$AP_ACTIVE_CONF" | tail -n 1 | awk '{print $2}' || true)"
            if [[ "$AP_TIMEOUT" =~ ^[0-9]+$ && "$AP_TIMEOUT" -gt 60 ]]; then
                warn "Apache Timeout is high (${AP_TIMEOUT}s; slowloris risk)" "proxy.apache.high_timeout" "$APACHE_DIR" "Lower Apache Timeout to <= 60s" "manual" "true"
            fi
            if grep -qiE '^[[:space:]]*LimitRequestBody[[:space:]]+0([[:space:]]|$)' <<< "$AP_ACTIVE_CONF"; then
                warn "Apache sets LimitRequestBody 0 (unlimited request body size)" "proxy.apache.unlimited_body" "$APACHE_DIR" "Set a bounded LimitRequestBody size" "manual" "true"
            fi
            if grep -qiE '^[[:space:]]*SSLSessionTickets[[:space:]]+on\b' <<< "$AP_ACTIVE_CONF"; then
                info "Apache enables SSLSessionTickets on (ensure regular ticket key rotation or disable for PFS)" "proxy.apache.session_tickets_on" "$APACHE_DIR"
            fi
        fi
    fi

    # Envoy proxy (BoringSSL TLS stack)
    if command -v envoy >/dev/null 2>&1 || [[ -f /etc/envoy/envoy.yaml ]]; then
        ENVOY_VER="$(envoy --version 2>/dev/null | head -n 1 || echo unknown)"
        info "Envoy: ${ENVOY_VER} (TLS: BoringSSL; Envoy 1.33+ supports X25519MLKEM768)"
        if svc_is_active envoy; then
            pass "envoy service is active"
        fi
        for _evf in /etc/envoy/*.yaml /etc/envoy/*.yml; do
            [[ -f "$_evf" && -r "$_evf" ]] || continue
            _ev_body="$(grep -vE '^[[:space:]]*#' "$_evf" 2>/dev/null || true)"
            if grep -qE '^[[:space:]]*admin:' <<< "$_ev_body"; then
                _ev_admin_block="$(awk '/^[[:space:]]*admin:/{in_a=1; next} in_a && /^[A-Za-z0-9_]+:/{in_a=0} in_a{print}' <<< "$_ev_body" || true)"
                if grep -qE 'address:[[:space:]]*["'\'']?(0\.0\.0\.0|::)["'\'']?' <<< "$_ev_admin_block"; then
                    fail "Envoy admin interface appears bound to wildcard address in ${_evf}" "proxy.envoy.admin_exposed" "$_evf" "Bind Envoy admin address strictly to 127.0.0.1 or a unix socket" "manual" "true"
                fi
            fi
            if grep -qiE 'tls_minimum_protocol_version:[[:space:]]*TLSv1_[01]\b' <<< "$_ev_body"; then
                fail "Envoy enables deprecated TLSv1.0/TLSv1.1 in ${_evf}" "proxy.envoy.legacy_tls" "$_evf" "Set tls_minimum_protocol_version to TLSv1_3 (or TLSv1_2 minimum)" "manual" "true"
            elif grep -qiE 'tls_minimum_protocol_version:[[:space:]]*TLSv1_3\b' <<< "$_ev_body"; then
                pass "Envoy enforces TLSv1_3 minimum in ${_evf}" "proxy.envoy.tls13_min" "$_evf"
            fi
            if grep -qiE 'ecdh_curves:' <<< "$_ev_body" && ! grep -qi 'X25519MLKEM768' <<< "$_ev_body"; then
                warn "Envoy sets custom ecdh_curves without X25519MLKEM768 in ${_evf}" "proxy.envoy.curves_omit_pq" "$_evf" "Include X25519MLKEM768 in ecdh_curves on Envoy 1.33+" "manual" "true"
            fi
        done
    fi

    # lighttpd
    if command -v lighttpd >/dev/null 2>&1 || [[ -f /etc/lighttpd/lighttpd.conf ]]; then
        LT_VER="$(lighttpd -v 2>/dev/null | head -n 1 || echo unknown)"
        info "lighttpd: ${LT_VER}"
        if [[ "$IS_ROOT" == "true" && -f /etc/lighttpd/lighttpd.conf ]] && command -v lighttpd >/dev/null 2>&1; then
            if lighttpd -tt -f /etc/lighttpd/lighttpd.conf >/dev/null 2>&1; then
                pass "lighttpd config syntax check passed"
            else
                fail "lighttpd config syntax check failed"
            fi
        fi
        LT_BODY=""
        for _ltf in /etc/lighttpd/lighttpd.conf /etc/lighttpd/conf-enabled/*.conf; do
            [[ -f "$_ltf" && -r "$_ltf" ]] && LT_BODY+="$(grep -vE '^[[:space:]]*#' "$_ltf" 2>/dev/null || true)"$'\n'
        done
        if [[ -n "$LT_BODY" ]]; then
            LT_TLS_MOD="$(grep -oE 'mod_(openssl|gnutls|wolfssl|mbedtls)' <<< "$LT_BODY" | sort -u | paste -sd, - || true)"
            [[ -n "$LT_TLS_MOD" ]] && info "lighttpd TLS module(s): ${LT_TLS_MOD}" "proxy.lighttpd.tls_module" "lighttpd"
            if grep -qiE 'dir-listing\.activate[[:space:]]*=[[:space:]]*"enable"' <<< "$LT_BODY"; then
                warn "lighttpd enables directory listing (dir-listing.activate = enable)" "proxy.lighttpd.dir_listing" "lighttpd" "Set dir-listing.activate = \"disable\"" "manual" "true"
            fi
            if grep -qiE '"MinProtocol"[[:space:]]*=>[[:space:]]*"TLSv1(\.1)?"' <<< "$LT_BODY"; then
                fail "lighttpd enables deprecated TLS 1.0/1.1" "proxy.lighttpd.legacy_tls" "lighttpd" "Set MinProtocol => TLSv1.3 (or TLSv1.2 minimum)" "manual" "true"
            fi
            if [[ "$HAS_OSSL_PQ" == "true" ]] && grep -qiE '"(Groups|Curves)"' <<< "$LT_BODY" && ! grep -qi 'X25519MLKEM768' <<< "$LT_BODY"; then
                warn "lighttpd sets custom Groups/Curves without X25519MLKEM768" "proxy.lighttpd.curves_omit_pq" "lighttpd" "Include X25519MLKEM768 in ssl-conf-cmd Groups" "manual" "true"
            fi
        fi
    fi

    # OpenResty / Angie / Squid
    for _ng_alt in openresty angie; do
        if command -v "$_ng_alt" >/dev/null 2>&1; then
            _na_v="$("$_ng_alt" -V 2>&1 || true)"
            _na_ver="$(head -n 1 <<< "$_na_v" || echo unknown)"
            _na_ossl="$(grep -oE 'OpenSSL [0-9.]+' <<< "$_na_v" | head -n 1 || echo "$OPENSSL_VER")"
            info "${_ng_alt}: ${_na_ver} (TLS: ${_na_ossl:-unknown})" "proxy.${_ng_alt}.detected" "$_ng_alt"
            _na_dump="$("$_ng_alt" -T 2>/dev/null || true)"
            if [[ -n "$_na_dump" ]]; then
                _na_protos="$(grep -E '^[[:space:]]*ssl_protocols[[:space:]]' <<< "$_na_dump" || true)"
                if grep -qE '\bTLSv1(\.1)?\b' <<< "$_na_protos"; then
                    fail "${_ng_alt} enables deprecated TLSv1 or TLSv1.1" "proxy.${_ng_alt}.legacy_tls" "$_ng_alt"
                fi
            fi
        fi
    done
    if command -v squid >/dev/null 2>&1 && [[ -r /etc/squid/squid.conf ]]; then
        SQ_VER="$(squid -v 2>/dev/null | head -n 1 || echo unknown)"
        info "Squid: ${SQ_VER}" "proxy.squid.detected" "squid"
        SQ_BODY="$(grep -vE '^[[:space:]]*(#|$)' /etc/squid/squid.conf 2>/dev/null || true)"
        if grep -qiE 'NO_TLSv1_2|NO_TLSv1_3|ssl-bump.*TLSv1(\.1)?\b|min-version=1\.[01]' <<< "$SQ_BODY"; then
            warn "Squid TLS config may allow legacy TLS or block TLS 1.3" "proxy.squid.tls_policy" "/etc/squid/squid.conf" "Enforce TLS 1.2/1.3 minimum in Squid tls-outgoing-options/https_port" "manual" "true"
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
            if openssl x509 -in "$cert" -noout -checkend 1209600 >/dev/null 2>&1; then
                pass "TLS certificate valid (>14d remaining): $cert"
            elif ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
                fail "TLS certificate is expired: $cert"
            else
                warn "TLS certificate expires within 14 days: $cert"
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
