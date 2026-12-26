run_apps_checks() {
    # Application, web-root, WordPress, and PHP web SAPI mistakes (read-only; never echo secret values)
    set_category "apps"
    APP_WEB_ROOTS=()
    for _awr in /var/www /srv; do
        [[ -d "$_awr" ]] && APP_WEB_ROOTS+=("$_awr")
    done
    if [[ "${#APP_WEB_ROOTS[@]}" -gt 0 ]]; then
        EXPOSED_VCS="$(find "${APP_WEB_ROOTS[@]}" -xdev -maxdepth 3 \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type d \( -name '.svn' -o -name '.hg' \) -print 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$EXPOSED_VCS" ]]; then
            fail "Exposed VCS metadata directory (.svn/.hg) inside web root: ${EXPOSED_VCS}" "apps.exposed_vcs_dir" "web_roots" "Remove VCS metadata directories from production web roots or block them at the reverse proxy" "manual" "true"
        fi

        EXPOSED_DEBUG_BAK="$(find "${APP_WEB_ROOTS[@]}" -xdev -maxdepth 3 \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type f \( -name 'phpinfo.php' -o -name '.env.bak' -o -name '.env.backup' -o -name '.env.old' -o -name '.env.save' -o -name 'wp-config.php.bak' -o -name 'wp-config.php.old' -o -name 'wp-config.php.save' -o -name 'wp-config.php~' \) -print 2>/dev/null | paste -sd, - || true)"
        if [[ -n "$EXPOSED_DEBUG_BAK" ]]; then
            fail "Exposed debug or config backup file(s) inside web root: ${EXPOSED_DEBUG_BAK}" "apps.exposed_debug_or_backup_file" "web_roots" "Remove phpinfo.php and backup config/.env files from web roots immediately" "manual" "true"
        fi

        if [[ -d /var/www ]]; then
            WEB_PRIVKEYS=""
            while IFS= read -r _pkf; do
                [[ -f "$_pkf" && -r "$_pkf" ]] || continue
                _pk_hdr="$(head -n 5 "$_pkf" 2>/dev/null || true)"
                if grep -qE '^-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' <<< "$_pk_hdr"; then
                    WEB_PRIVKEYS+="${_pkf}"$'\n'
                fi
            done < <(find /var/www -xdev -maxdepth 3 \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type f \( -name '*.pem' -o -name '*.key' -o -name 'id_rsa' -o -name 'id_ed25519' \) -print 2>/dev/null | head -n 40 || true)
            WEB_PRIVKEYS="$(sed '/^$/d' <<< "$WEB_PRIVKEYS" || true)"
            if [[ -n "$WEB_PRIVKEYS" ]]; then
                fail "Private key file(s) found inside /var/www: $(paste -sd, - <<< "$WEB_PRIVKEYS" || true)" "apps.web_root_private_key" "/var/www" "Move private keys outside /var/www and rotate any keys that may have been exposed" "manual" "true"
            fi
        fi

        DOCROOT_DIRS=()
        for _dr in /var/www/html /var/www/*/public /var/www/*/public_html /srv/*/public /srv/*/public_html; do
            [[ -d "$_dr" ]] && DOCROOT_DIRS+=("$_dr")
        done
        if [[ "${#DOCROOT_DIRS[@]}" -gt 0 ]]; then
            WEB_SQLITE="$(find "${DOCROOT_DIRS[@]}" -xdev -maxdepth 2 -type f \( -name '*.sqlite' -o -name '*.sqlite3' \) 2>/dev/null | paste -sd, - || true)"
            if [[ -n "$WEB_SQLITE" ]]; then
                warn "SQLite database file(s) located inside public docroot: ${WEB_SQLITE}" "apps.web_docroot_sqlite" "docroots" "Move SQLite databases outside public web roots or deny direct HTTP access" "manual" "true"
            fi
        fi

        # WordPress wp-config.php checks
        while IFS= read -r _wpc; do
            [[ -f "$_wpc" && -r "$_wpc" ]] || continue
            if [[ -n "$(find "$_wpc" -maxdepth 0 -perm -0004 2>/dev/null || true)" ]]; then
                fail "World-readable WordPress config file: ${_wpc}" "apps.wordpress.world_readable_wp_config" "$_wpc" "Restrict permissions (e.g. chmod 0640) on wp-config.php" "manual" "true"
            fi
            _wpc_body="$(grep -vE '^[[:space:]]*(//|#|\*)' "$_wpc" 2>/dev/null || true)"
            if grep -qiE "define[[:space:]]*\([[:space:]]*['\"]WP_DEBUG['\"][[:space:]]*,[[:space:]]*true[[:space:]]*\)" <<< "$_wpc_body"; then
                warn "WordPress WP_DEBUG is enabled in ${_wpc}" "apps.wordpress.debug_enabled" "$_wpc" "Set WP_DEBUG to false in production wp-config.php" "manual" "true"
            fi
        done < <(find "${APP_WEB_ROOTS[@]}" -xdev -maxdepth 3 \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type f -name 'wp-config.php' -print 2>/dev/null || true)
    fi

    # .env debug / development mode checks (only safe flag keys/values ever printed)
    APP_ENV_ROOTS=()
    for _aer in /var/www /srv /opt; do
        [[ -d "$_aer" ]] && APP_ENV_ROOTS+=("$_aer")
    done
    if [[ "${#APP_ENV_ROOTS[@]}" -gt 0 && "$HAS_PYTHON3" == "true" ]]; then
        ENV_CAND_LIST="$(find "${APP_ENV_ROOTS[@]}" -xdev -maxdepth 3 \( -name node_modules -o -name vendor -o -name .git \) -prune -o -type f \( -name '.env' -o -name '.env.*' \) ! -name '.env.example' ! -name '.env.sample' ! -name '.env.template' ! -name '.env.dist' ! -name '.env.test' ! -name '.env.testing' -print 2>/dev/null | head -n 60 || true)"
        if [[ -n "$ENV_CAND_LIST" ]]; then
            ENV_DBG_OUT="$(scan_env_debug_flags <<< "$ENV_CAND_LIST" || true)"
            if [[ -n "$ENV_DBG_OUT" ]]; then
                while IFS=$'\t' read -r _ef_path _ef_flags; do
                    [[ -z "$_ef_path" ]] && continue
                    warn "Debug or development mode flag enabled in ${_ef_path} (${_ef_flags})" "apps.env_debug_or_dev_mode" "$_ef_path" "Disable debug/development flags in production environment files" "manual" "true"
                done <<< "$ENV_DBG_OUT"
            fi
        fi
    fi

    # PHP web SAPI php.ini checks (skip CLI)
    for _phpi in /etc/php/*/fpm/php.ini /etc/php/*/apache2/php.ini /etc/php/*/cgi/php.ini /etc/php/*/litespeed/php.ini /etc/php.ini /etc/php*/php.ini; do
        [[ -f "$_phpi" && -r "$_phpi" && "$_phpi" != */cli/php.ini ]] || continue
        _php_body="$(grep -vE '^[[:space:]]*(;|#)' "$_phpi" 2>/dev/null || true)"
        _php_aui="$(grep -iE '^[[:space:]]*allow_url_include[[:space:]]*=' <<< "$_php_body" | tail -n 1 | cut -d= -f2 | sed 's/[;#].*$//' | tr -d "[:space:]'\"" | tr '[:upper:]' '[:lower:]' || true)"
        _php_de="$(grep -iE '^[[:space:]]*display_errors[[:space:]]*=' <<< "$_php_body" | tail -n 1 | cut -d= -f2 | sed 's/[;#].*$//' | tr -d "[:space:]'\"" | tr '[:upper:]' '[:lower:]' || true)"
        _php_ep="$(grep -iE '^[[:space:]]*expose_php[[:space:]]*=' <<< "$_php_body" | tail -n 1 | cut -d= -f2 | sed 's/[;#].*$//' | tr -d "[:space:]'\"" | tr '[:upper:]' '[:lower:]' || true)"
        if [[ "$_php_aui" =~ ^(on|1|true|yes)$ ]]; then
            fail "PHP allow_url_include is enabled in ${_phpi} (remote file inclusion risk)" "apps.php.allow_url_include" "$_phpi" "Set allow_url_include = Off in ${_phpi}" "manual" "true"
        fi
        if [[ "$_php_de" =~ ^(on|1|true|yes)$ ]]; then
            warn "PHP display_errors is enabled in ${_phpi} (information disclosure risk)" "apps.php.display_errors" "$_phpi" "Set display_errors = Off in production ${_phpi}" "manual" "true"
        fi
        if [[ "$_php_ep" =~ ^(on|1|true|yes)$ ]]; then
            warn "PHP expose_php is enabled in ${_phpi} (exposes PHP version header)" "apps.php.expose_php" "$_phpi" "Set expose_php = Off in ${_phpi}" "manual" "true"
        fi
    done
}
