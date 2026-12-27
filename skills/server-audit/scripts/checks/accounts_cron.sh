is_gtfobin_suid_name() {
    local name="$1" list="$2"
    case " ${list} " in
        *" ${name} "*) return 0 ;;
    esac
    return 1
}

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

        # Core auth file permissions and ownership
        CORE_AUTH_BAD=""
        for caf in /etc/passwd /etc/group; do
            [[ -e "$caf" ]] || continue
            caf_uid="$(stat -c '%u' "$caf" 2>/dev/null || true)"
            if perm_has_any "$caf" "0022" || [[ -n "$caf_uid" && "$caf_uid" != "0" ]]; then
                CORE_AUTH_BAD+="${caf}"$'\n'
            fi
        done
        for caf in /etc/shadow /etc/gshadow; do
            [[ -e "$caf" ]] || continue
            caf_uid="$(stat -c '%u' "$caf" 2>/dev/null || true)"
            if perm_has_any "$caf" "0006" || [[ -n "$caf_uid" && "$caf_uid" != "0" ]]; then
                CORE_AUTH_BAD+="${caf}"$'\n'
            fi
        done
        CORE_AUTH_BAD="$(sed '/^$/d' <<< "$CORE_AUTH_BAD" || true)"
        if [[ -n "$CORE_AUTH_BAD" ]]; then
            CORE_AUTH_CSV="$(paste -sd, - <<< "$CORE_AUTH_BAD" || true)"
            fail "Overly permissive or non-root-owned core auth file(s): ${CORE_AUTH_CSV}" "accounts.core_auth_file_perms" "/etc" "Restore root ownership and strict permissions (0644 for passwd/group, 0640 or 0000 for shadow/gshadow)" "manual" "true"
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
        for sp in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/systemd/system /etc/crontab /etc/profile.d /usr/local/bin /usr/local/sbin /var/spool/cron/crontabs /var/spool/cron /etc/ssh /etc/pam.d /etc/sudoers.d /etc/ld.so.conf.d /lib/systemd/system /usr/lib/systemd/system /etc/sysctl.d /etc/modprobe.d /etc/udev/rules.d /etc/logrotate.d /etc/apt/apt.conf.d /etc/yum.repos.d /etc/dnf /etc/security /etc/polkit-1/rules.d /etc/profile /etc/bash.bashrc /etc/environment; do
            [[ -e "$sp" ]] && SEARCH_PATHS+=("$sp")
        done
        if [[ "${#SEARCH_PATHS[@]}" -gt 0 ]]; then
            WW_FILES="$(find "${SEARCH_PATHS[@]}" -maxdepth 2 \( -type f -o -type d \) -perm -0002 2>/dev/null | paste -sd, - || true)"
        fi
        if [[ -z "$WW_FILES" ]]; then
            pass "No world-writable cron, systemd, profile, auth, or local bin paths"
        else
            fail "World-writable cron/unit/system path(s): $WW_FILES" "accounts.world_writable_system_paths" "system_paths" "Remove world-write permissions (chmod o-w) on affected paths" "manual" "true"
        fi

        # Critical config files writable by group/other or not owned by root (local privilege escalation)
        CRIT_WRITABLE=""
        for cwf in /etc/sudoers /etc/ssh/sshd_config /etc/ld.so.preload /etc/ld.so.conf /etc/pam.conf /etc/nsswitch.conf /etc/hosts /etc/resolv.conf; do
            [[ -e "$cwf" && ! -L "$cwf" ]] || continue
            cwf_uid="$(stat -c '%u' "$cwf" 2>/dev/null || true)"
            if perm_has_any "$cwf" "0022" || [[ -n "$cwf_uid" && "$cwf_uid" != "0" ]]; then
                CRIT_WRITABLE+="${cwf},"
            fi
        done
        for cwd in /etc/sudoers.d /etc/ssh/sshd_config.d /etc/pam.d /etc/ld.so.conf.d /etc/sysctl.d /etc/modprobe.d /etc/apt/apt.conf.d /etc/yum.repos.d /etc/dnf; do
            [[ -d "$cwd" ]] || continue
            while IFS= read -r _cwf; do
                [[ -n "$_cwf" ]] || continue
                _cwf_uid="$(stat -c '%u' "$_cwf" 2>/dev/null || true)"
                if perm_has_any "$_cwf" "0022" || [[ -n "$_cwf_uid" && "$_cwf_uid" != "0" ]]; then
                    CRIT_WRITABLE+="${_cwf},"
                fi
            done < <(find "$cwd" -maxdepth 1 -type f 2>/dev/null || true)
        done
        if [[ -n "$CRIT_WRITABLE" ]]; then
            fail "Critical config file(s) writable by group/other or not owned by root: ${CRIT_WRITABLE%,}" "accounts.critical_config_writable" "config" "Restore root ownership and remove group/other write bits (chown root:root; chmod go-w)" "manual" "true"
        else
            pass "Critical config files are root-owned and not group/world-writable"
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
            for cred_rel in .aws/credentials .kube/config .docker/config.json .pgpass .my.cnf .netrc .git-credentials .config/gh/hosts.yml .config/gcloud/credentials.db .config/gcloud/application_default_credentials.json .azure/msal_token_cache.json .vault-token .cache/huggingface/token .claude.json .codex/auth.json; do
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

        # SUID/SGID GTFOBins-capable binaries and SUID in custom/user-writable paths
        GTFOBINS_SUID="bash sh dash zsh ksh csh tcsh fish python python2 python3 perl ruby php node nodejs lua vim vi nvim nano emacs ed ex find awk gawk sed env cp mv tar zip unzip less more tee nmap socat nc ncat netcat curl wget git docker podman systemctl journalctl xxd base64 strace ltrace gdb make gcc cc openssl sqlite3 man screen tmux script watch xargs rsync 7z"
        SUID_HITS=""
        SUID_USERPATH=""
        for sroot in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /opt /home /root /srv /var/www; do
            [[ -d "$sroot" ]] || continue
            while IFS= read -r _sf; do
                [[ -n "$_sf" ]] || continue
                _sbase="${_sf##*/}"
                if is_gtfobin_suid_name "$_sbase" "$GTFOBINS_SUID"; then
                    SUID_HITS+="${_sf},"
                fi
                case "$_sf" in
                    /home/*|/opt/*|/srv/*|/var/www/*|/usr/local/*) SUID_USERPATH+="${_sf}," ;;
                esac
            done < <(find "$sroot" -xdev -maxdepth 3 -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null || true)
        done
        if [[ -n "$SUID_HITS" ]]; then
            fail "SUID/SGID GTFOBins-capable binary(ies) found (direct privilege escalation): ${SUID_HITS%,}" "accounts.suid_gtfobins" "suid" "Remove SUID/SGID bit unless required (chmod u-s/g-s) or restrict execution" "manual" "true"
        fi
        if [[ -n "$SUID_USERPATH" ]]; then
            warn "SUID/SGID binary(ies) in user-writable or custom path(s): ${SUID_USERPATH%,}" "accounts.suid_user_path" "suid" "Verify custom SUID/SGID binaries and prefer root-owned 0755 executables" "manual" "true"
        fi

        # File capabilities LPE check (getcap)
        if command -v getcap >/dev/null 2>&1; then
            CAP_DIRS=()
            for croot in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /opt /srv /var/www; do
                [[ -d "$croot" ]] && CAP_DIRS+=("$croot")
            done
            if [[ "${#CAP_DIRS[@]}" -gt 0 ]]; then
                CAP_OUT="$(getcap -r "${CAP_DIRS[@]}" 2>/dev/null || true)"
                CAP_DANGEROUS=""
                CAP_CUSTOM=""
                if [[ -n "$CAP_OUT" ]]; then
                    while IFS= read -r _cline; do
                        [[ -n "$_cline" ]] || continue
                        if grep -qiE 'cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module)' <<< "$_cline"; then
                            _cpath="${_cline%% *}"
                            _cbase="${_cpath##*/}"
                            if is_gtfobin_suid_name "$_cbase" "$GTFOBINS_SUID"; then
                                CAP_DANGEROUS+="${_cpath},"
                            else
                                case "$_cpath" in
                                    /opt/*|/srv/*|/var/www/*|/usr/local/*) CAP_CUSTOM+="${_cpath}," ;;
                                esac
                            fi
                        fi
                    done <<< "$CAP_OUT"
                fi
                if [[ -n "$CAP_DANGEROUS" ]]; then
                    fail "GTFOBins-capable binary(ies) carry high-risk Linux file capabilities: ${CAP_DANGEROUS%,}" "accounts.dangerous_file_caps" "capabilities" "Remove unnecessary capabilities with setcap -r unless strictly required" "manual" "true"
                fi
                if [[ -n "$CAP_CUSTOM" ]]; then
                    warn "Custom-path binary(ies) carry high-risk Linux file capabilities: ${CAP_CUSTOM%,}" "accounts.custom_path_file_caps" "capabilities" "Review custom binary capabilities and reduce to least privilege" "manual" "true"
                fi
            fi
        fi

        # Systemd generators persistence check
        GEN_WRITABLE=""
        GEN_CUSTOM=""
        GEN_CUSTOM_CNT=0
        for gdir in /etc/systemd/system-generators /usr/local/lib/systemd/system-generators /run/systemd/system-generators; do
            [[ -d "$gdir" ]] || continue
            while IFS= read -r _gf; do
                [[ -n "$_gf" ]] || continue
                _gf_uid="$(stat -c '%u' "$_gf" 2>/dev/null || true)"
                if perm_has_any "$_gf" "0022" || [[ -n "$_gf_uid" && "$_gf_uid" != "0" ]]; then
                    GEN_WRITABLE+="${_gf},"
                fi
                if [[ "$gdir" == "/etc/systemd/system-generators" || "$gdir" == "/usr/local/lib/systemd/system-generators" ]]; then
                    GEN_CUSTOM_CNT=$((GEN_CUSTOM_CNT + 1))
                    if [[ "$GEN_CUSTOM_CNT" -le 10 ]]; then
                        GEN_CUSTOM+="${_gf},"
                    fi
                fi
            done < <(find "$gdir" -maxdepth 1 -type f -executable 2>/dev/null || true)
        done
        if [[ -n "$GEN_WRITABLE" ]]; then
            fail "Systemd generator(s) writable by group/other or not owned by root: ${GEN_WRITABLE%,}" "accounts.systemd_generator_writable" "systemd_generators" "Restore root ownership and remove group/other write bits (chown root:root; chmod go-w)" "manual" "true"
        fi
        if [[ -n "$GEN_CUSTOM" ]]; then
            info "Custom systemd generator(s) present (count=${GEN_CUSTOM_CNT}): ${GEN_CUSTOM%,}" "accounts.systemd_custom_generators" "systemd_generators"
        fi

        # Systemd user lingering (persistent user services surviving logout)
        if [[ -d /var/lib/systemd/linger ]]; then
            LINGER_USERS="$(find /var/lib/systemd/linger -maxdepth 1 -type f -printf '%f\n' 2>/dev/null | sort | head -n 20 | paste -sd, - || true)"
            if [[ -n "$LINGER_USERS" ]]; then
                info "Systemd user lingering enabled (persistent user services survive logout): ${LINGER_USERS}" "accounts.systemd_user_linger" "/var/lib/systemd/linger"
            fi
        fi

        # /etc/update-motd.d scripts run as root on SSH login (Debian/Ubuntu)
        if [[ -d /etc/update-motd.d ]]; then
            MOTD_BAD=""
            while IFS= read -r _mf; do
                [[ -n "$_mf" ]] || continue
                _mf_uid="$(stat -c '%u' "$_mf" 2>/dev/null || true)"
                if perm_has_any "$_mf" "0022" || [[ -n "$_mf_uid" && "$_mf_uid" != "0" ]]; then
                    MOTD_BAD+="${_mf},"
                fi
            done < <(find /etc/update-motd.d -maxdepth 1 -type f 2>/dev/null || true)
            if [[ -n "$MOTD_BAD" ]]; then
                fail "SSH login MOTD script(s) writable by group/other or not owned by root: ${MOTD_BAD%,}" "accounts.motd_script_writable" "/etc/update-motd.d" "Restore root ownership and remove group/other write permissions on /etc/update-motd.d scripts" "manual" "true"
            fi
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
