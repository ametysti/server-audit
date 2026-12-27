run_accounts_checks() {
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
            WEAK_HASH_USERS="$(awk -F: '$2 != "" && $2 !~ /^(!|\*|x)/ && ($2 ~ /^\$1\$/ || $2 ~ /^\$5\$/ || $2 !~ /^\$/) {print $1}' /etc/shadow 2>/dev/null | paste -sd, - || true)"
            if [[ -n "$WEAK_HASH_USERS" ]]; then
                warn "Account(s) use legacy password hash algorithm in /etc/shadow (DES/MD5/SHA-256 instead of SHA-512/yescrypt): ${WEAK_HASH_USERS}" "accounts.weak_password_hash_algo" "/etc/shadow" "Rotate passwords for affected accounts using modern SHA-512 or yescrypt hashing" "manual" "true"
            fi
        fi

        # Core auth file permissions
        CORE_AUTH_BAD=""
        for caf in /etc/passwd /etc/group; do
            [[ -e "$caf" ]] || continue
            if perm_has_any "$caf" "0022"; then
                CORE_AUTH_BAD+="${caf}"$'\n'
            fi
        done
        for caf in /etc/shadow /etc/gshadow; do
            [[ -e "$caf" ]] || continue
            if perm_has_any "$caf" "0006"; then
                CORE_AUTH_BAD+="${caf}"$'\n'
            fi
        done
        CORE_AUTH_BAD="$(sed '/^$/d' <<< "$CORE_AUTH_BAD" || true)"
        if [[ -n "$CORE_AUTH_BAD" ]]; then
            CORE_AUTH_CSV="$(paste -sd, - <<< "$CORE_AUTH_BAD" || true)"
            fail "Overly permissive core auth file(s): ${CORE_AUTH_CSV}" "accounts.core_auth_file_perms" "/etc" "Restore strict permissions (0644 for passwd/group, 0640 or 0000 for shadow/gshadow)" "manual" "true"
        fi

        # World-writable temp directories must have sticky bit set
        for td in /tmp /var/tmp /dev/shm; do
            [[ -d "$td" ]] || continue
            td_perm="$(stat -c '%a' "$td" 2>/dev/null || true)"
            if [[ "$td_perm" =~ ^[0-7]+$ ]]; then
                if [[ "$((8#${td_perm} & 2))" -ne 0 && "$((8#${td_perm} & 01000))" -eq 0 ]]; then
                    fail "World-writable temp directory ${td} is missing sticky bit (mode ${td_perm}, expected 1777)" "accounts.tmp_missing_sticky_bit" "$td" "Run chmod 1777 ${td}" "manual" "true"
                fi
            fi
        done

        WW_FILES=""
        SEARCH_PATHS=()
        for sp in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/systemd/system /etc/crontab /etc/profile.d /usr/local/bin /usr/local/sbin /var/spool/cron/crontabs /var/spool/cron; do
            [[ -e "$sp" ]] && SEARCH_PATHS+=("$sp")
        done
        if [[ "${#SEARCH_PATHS[@]}" -gt 0 ]]; then
            WW_FILES="$(find "${SEARCH_PATHS[@]}" -maxdepth 2 \( -type f -o -type d \) -perm -0002 2>/dev/null | paste -sd, - || true)"
        fi
        if [[ -z "$WW_FILES" ]]; then
            pass "No world-writable cron, systemd, profile, or local bin paths"
        else
            fail "World-writable cron/unit/system path(s): $WW_FILES" "accounts.world_writable_system_paths" "system_paths" "Remove world-write permissions (chmod o-w) on affected paths" "manual" "true"
        fi

        # Suspicious cron entries (remote script pipes or temp-dir script execution; never print command lines)
        CRON_CANDS=()
        [[ -f /etc/crontab ]] && CRON_CANDS+=("/etc/crontab")
        for cglob in /etc/cron.d/* /etc/cron.daily/* /etc/cron.hourly/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
            [[ -f "$cglob" && -r "$cglob" ]] && CRON_CANDS+=("$cglob")
        done
        if [[ "${#CRON_CANDS[@]}" -gt 0 ]]; then
            CRON_PIPE_FILES=""
            CRON_TMP_FILES=""
            for cf in "${CRON_CANDS[@]}"; do
                CF_BODY="$(grep -vE '^[[:space:]]*(#|$)' "$cf" 2>/dev/null || true)"
                [[ -z "$CF_BODY" ]] && continue
                if grep -qiE '(curl|wget)[^#]*\|[[:space:]]*(ba|da|z|k)?sh\b' <<< "$CF_BODY"; then
                    CRON_PIPE_FILES+="${cf}"$'\n'
                fi
                if grep -qE '(^|[[:space:];&|])(/tmp/|/var/tmp/|/dev/shm/)[^[:space:]]+' <<< "$CF_BODY"; then
                    CRON_TMP_FILES+="${cf}"$'\n'
                fi
            done
            CRON_PIPE_FILES="$(sed '/^$/d' <<< "$CRON_PIPE_FILES" || true)"
            CRON_TMP_FILES="$(sed '/^$/d' <<< "$CRON_TMP_FILES" || true)"
            if [[ -n "$CRON_PIPE_FILES" ]]; then
                fail "Cron file(s) pipe remote download (curl/wget) directly to shell: $(paste -sd, - <<< "$CRON_PIPE_FILES" || true)" "accounts.cron_remote_pipe" "cron" "Replace remote pipe-to-shell cron jobs with verified local scripts" "manual" "true"
            fi
            if [[ -n "$CRON_TMP_FILES" ]]; then
                fail "Cron file(s) execute script from world-writable temp directory (/tmp, /var/tmp, /dev/shm): $(paste -sd, - <<< "$CRON_TMP_FILES" || true)" "accounts.cron_tmp_script" "cron" "Move scheduled scripts to root-owned paths such as /usr/local/sbin" "manual" "true"
            fi
        fi

        # High-impact exposure and privilege-escalation checks
        WEB_ROOTS=()
        for wr in /var/www /srv; do
            [[ -d "$wr" ]] && WEB_ROOTS+=("$wr")
        done
        if [[ "${#WEB_ROOTS[@]}" -gt 0 ]]; then
            EXPOSED_GIT=""
            EXPOSED_DUMPS=""
            while IFS= read -r _wr_item; do
                [[ -n "$_wr_item" ]] || continue
                case "${_wr_item##*/}" in
                    .git) [[ -d "$_wr_item" ]] && EXPOSED_GIT+="${_wr_item}," ;;
                    *.sql|*.sql.gz|*.dump) [[ -f "$_wr_item" ]] && EXPOSED_DUMPS+="${_wr_item}," ;;
                esac
            done < <(find "${WEB_ROOTS[@]}" -xdev -maxdepth 3 \( -type d -name '.git' -o -type f \( -name '*.sql' -o -name '*.sql.gz' -o -name '*.dump' \) \) -print 2>/dev/null || true)
            if [[ -n "$EXPOSED_GIT" ]]; then
                fail "Exposed .git directory inside web root: ${EXPOSED_GIT%,}"
            else
                pass "No .git directories found in web roots"
            fi
            if [[ -n "$EXPOSED_DUMPS" ]]; then
                fail "Exposed database dump file(s) inside web root: ${EXPOSED_DUMPS%,}"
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
            WW_APP_LIST="$(find "${ENV_ROOTS[@]}" -xdev -maxdepth 3 \( -name node_modules -o -name .git -o -name venv -o -name .venv \) -prune -o ! -type l -perm -0002 ! -perm -1000 -print 2>/dev/null || true)"
            if [[ -n "$WW_APP_LIST" ]]; then
                WW_APP_CNT="$(grep -c . <<< "$WW_APP_LIST" || true)"
                WW_APP_SAMPLE="$(head -n 8 <<< "$WW_APP_LIST" | paste -sd, - || true)"
                warn "World-writable (chmod 777) path(s) in web/app roots (count=${WW_APP_CNT}): ${WW_APP_SAMPLE}" "accounts.web_app_world_writable" "web_app_roots" "Remove world-write permissions (chmod o-w) and assign proper owner/group permissions" "manual" "true"
            fi
        fi

        SSH_DIRS=()
        [[ -d /root/.ssh ]] && SSH_DIRS+=("/root/.ssh")
        for hd in /home/*/.ssh; do
            [[ -d "$hd" ]] && SSH_DIRS+=("$hd")
        done
        if [[ "${#SSH_DIRS[@]}" -gt 0 ]]; then
            BAD_SSH_DIRS_LIST=""
            BAD_AK_LIST=""
            for sd in "${SSH_DIRS[@]}"; do
                if [[ -d "$sd" ]] && perm_has_any "$sd" "0077"; then
                    BAD_SSH_DIRS_LIST+="${sd}"$'\n'
                fi
                if [[ -f "${sd}/authorized_keys" ]] && perm_has_any "${sd}/authorized_keys" "0022"; then
                    BAD_AK_LIST+="${sd}/authorized_keys"$'\n'
                fi
            done
            BAD_SSH_DIRS_LIST="$(sed '/^$/d' <<< "$BAD_SSH_DIRS_LIST" || true)"
            BAD_AK_LIST="$(sed '/^$/d' <<< "$BAD_AK_LIST" || true)"
            if [[ -n "$BAD_SSH_DIRS_LIST" ]]; then
                BAD_SSH_DIRS_CSV="$(paste -sd, - <<< "$BAD_SSH_DIRS_LIST" || true)"
                if [[ "$DO_FIX" == "true" ]]; then
                    while IFS= read -r sd_f; do
                        [[ -n "$sd_f" && -d "$sd_f" ]] && chmod 0700 "$sd_f" 2>/dev/null || true
                    done <<< "$BAD_SSH_DIRS_LIST"
                    pass "Tightened .ssh directory permissions to 0700: ${BAD_SSH_DIRS_CSV}" "accounts.ssh_dir_perms" "ssh_dirs"
                else
                    fail "SSH directory has overly permissive mode (expected 0700): ${BAD_SSH_DIRS_CSV}" "accounts.ssh_dir_perms" "ssh_dirs" "Run chmod 0700 on affected .ssh directories" "fixable" "true"
                fi
            fi
            if [[ -n "$BAD_AK_LIST" ]]; then
                BAD_AK_CSV="$(paste -sd, - <<< "$BAD_AK_LIST" || true)"
                if [[ "$DO_FIX" == "true" ]]; then
                    while IFS= read -r ak_f; do
                        [[ -n "$ak_f" && -f "$ak_f" ]] && chmod go-w "$ak_f" 2>/dev/null || true
                    done <<< "$BAD_AK_LIST"
                    pass "Removed group/other write permissions on authorized_keys: ${BAD_AK_CSV}" "accounts.ssh_authorized_keys_writable" "authorized_keys"
                else
                    fail "SSH authorized_keys file is group/world-writable: ${BAD_AK_CSV}" "accounts.ssh_authorized_keys_writable" "authorized_keys" "Run chmod go-w on affected authorized_keys files" "fixable" "true"
                fi
            fi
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
                if [[ -f "$cred_path" ]] && perm_has_any "$cred_path" "0077"; then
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
            if [[ -f "$tls_pat" ]] && perm_has_any "$tls_pat" "0004"; then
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

    if [[ "$HAS_PYTHON3" == "true" ]]; then
        run_credentials_audit
    fi
}
