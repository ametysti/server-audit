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
