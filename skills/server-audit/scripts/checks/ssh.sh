openssh_version_advisory() {
    # Args: sshd -V / ssh -V output. Prints advisory lines for upstream version ranges.
    local ver_line="${1:-}" major minor patch
    if [[ "$ver_line" =~ OpenSSH_([0-9]+)\.([0-9]+)(p([0-9]+))? ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        patch="${BASH_REMATCH[4]:-0}"
    else
        return 0
    fi
    local num=$(( major * 1000000 + minor * 1000 + patch ))
    if (( (num >= 8005001 && num <= 9007001) || num < 4004001 )); then
        printf '%s\n' "CVE-2024-6387 (regreSSHion pre-auth RCE; verify distro backport)"
    fi
    if (( num >= 8009001 && num <= 9009001 )); then
        printf '%s\n' "CVE-2025-26465/26466 (VerifyHostKeyDNS MITM / pre-auth DoS; verify distro backport)"
    fi
    if (( num < 9006001 )); then
        printf '%s\n' "CVE-2023-48795 (Terrapin prefix truncation; verify distro backport)"
    fi
}

sshd_time_to_seconds() {
    local val="${1:-}" num unit
    if [[ "$val" =~ ^([0-9]+)([smhd]?)$ ]]; then
        num="${BASH_REMATCH[1]}"
        unit="${BASH_REMATCH[2]}"
        case "$unit" in
            m) printf '%s' $(( num * 60 )) ;;
            h) printf '%s' $(( num * 3600 )) ;;
            d) printf '%s' $(( num * 86400 )) ;;
            *) printf '%s' "$num" ;;
        esac
    else
        printf '%s' "0"
    fi
}

collect_mldsa_algs() {
    local supported_sigs="${1:-}" supported_keys="${2:-}"
    local seen="," alg out=""
    while IFS= read -r alg; do
        alg="$(tr -d '[:space:]' <<< "$alg")"
        [[ -z "$alg" ]] && continue
        if grep -qi 'mldsa' <<< "$alg"; then
            if [[ "$seen" != *",${alg},"* ]]; then
                seen+="${alg},"
                out+="${alg}"$'\n'
            fi
        fi
    done <<< "${supported_sigs}"$'\n'"${supported_keys}"
    printf '%s' "$out"
}

extract_ak_key_type() {
    local line="$1"
    # Strip optional leading options (may contain quoted spaces) to find the key type token.
    awk '
        {
            s = $0
            sub(/^[[:space:]]+/, "", s)
            if (s == "" || s ~ /^#/) exit
            while (length(s) > 0) {
                if (match(s, /^[^[:space:]]+/)) {
                    tok = substr(s, RSTART, RLENGTH)
                    if (tok ~ /^(ssh-|ecdsa-|sk-|mldsa)/) {
                        print tok
                        exit
                    }
                    # Walk past option token honoring double quotes
                    in_q = 0; esc = 0; i = 1; n = length(s)
                    while (i <= n) {
                        ch = substr(s, i, 1)
                        if (esc) { esc = 0; i++; continue }
                        if (ch == "\\") { esc = 1; i++; continue }
                        if (ch == "\"") { in_q = !in_q; i++; continue }
                        if (!in_q && (ch == " " || ch == "\t")) break
                        i++
                    }
                    s = substr(s, i + 1)
                    sub(/^[[:space:]]+/, "", s)
                } else {
                    break
                }
            }
        }
    ' <<< "$line"
}

append_unique_csv() {
    local cur="$1" item="$2"
    [[ -z "$item" ]] && { printf '%s' "$cur"; return 0; }
    if [[ ",${cur}," == *",${item},"* ]]; then
        printf '%s' "$cur"
    elif [[ -z "$cur" ]]; then
        printf '%s' "$item"
    else
        printf '%s,%s' "$cur" "$item"
    fi
}

build_sshd_hardening_conf() {
    # Args: supported_kex supported_keys supported_sigs host_key_dir ak_file...
    # Outputs sshd hardening config to stdout; sets FIX_SSHD_WARNINGS (newline-separated).
    local supported_kex="${1:-}"
    local supported_keys="${2:-}"
    local supported_sigs="${3:-}"
    local host_key_dir="${4:-/etc/ssh}"
    shift 4 2>/dev/null || true

    FIX_SSHD_WARNINGS=""
    local pq_kex=() alg
    for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
        if grep -qx "$alg" <<< "$supported_kex"; then
            pq_kex+=("$alg")
        fi
    done
    if [[ "${#pq_kex[@]}" -eq 0 ]]; then
        pq_kex=("curve25519-sha256")
    fi
    local kex_list
    kex_list="$(IFS=,; echo "${pq_kex[*]}")"

    local mldsa_algs
    mldsa_algs="$(collect_mldsa_algs "$supported_sigs" "$supported_keys")"

    local pubkey_algs="" hostkey_algs=""
    while IFS= read -r alg; do
        [[ -z "$alg" ]] && continue
        pubkey_algs="$(append_unique_csv "$pubkey_algs" "$alg")"
        hostkey_algs="$(append_unique_csv "$hostkey_algs" "$alg")"
    done <<< "$mldsa_algs"

    local fix_has_rsa="false" fix_has_ecdsa="false" fix_has_mldsa="false"
    local ak ak_fix_fp kline kbits ktype raw_line raw_kt
    for ak in "$@"; do
        [[ -f "$ak" && -r "$ak" ]] || continue
        # Direct key-type scan catches ML-DSA keys even if ssh-keygen -lf labels vary.
        while IFS= read -r raw_line; do
            [[ -z "$raw_line" ]] && continue
            raw_kt="$(extract_ak_key_type "$raw_line")"
            case "$raw_kt" in
                *mldsa*|*MLDSA*)
                    fix_has_mldsa="true"
                    pubkey_algs="$(append_unique_csv "$pubkey_algs" "$raw_kt")"
                    ;;
                ssh-rsa)
                    if ! command -v ssh-keygen >/dev/null 2>&1; then
                        fix_has_rsa="true"
                    fi
                    ;;
                ecdsa-sha2-*|sk-ecdsa-*)
                    fix_has_ecdsa="true"
                    ;;
            esac
        done < "$ak"
        if command -v ssh-keygen >/dev/null 2>&1; then
            ak_fix_fp="$(ssh-keygen -lf "$ak" 2>/dev/null || true)"
            while IFS= read -r kline; do
                [[ -z "$kline" ]] && continue
                kbits="$(awk '{print $1}' <<< "$kline")"
                ktype="$(grep -oE '\([A-Za-z0-9@._-]+\)$' <<< "$kline" | tr -d '()' || true)"
                case "$ktype" in
                    *MLDSA*|*mldsa*)
                        fix_has_mldsa="true"
                        ;;
                    RSA)
                        if [[ "$kbits" =~ ^[0-9]+$ && "$kbits" -ge 2048 ]]; then
                            fix_has_rsa="true"
                        fi
                        ;;
                    ECDSA|ECDSA-SK)
                        fix_has_ecdsa="true"
                        ;;
                esac
            done <<< "$ak_fix_fp"
        fi
    done

    for alg in ssh-ed25519 ssh-ed25519-cert-v01@openssh.com sk-ssh-ed25519@openssh.com sk-ssh-ed25519-cert-v01@openssh.com; do
        pubkey_algs="$(append_unique_csv "$pubkey_algs" "$alg")"
    done
    for alg in ssh-ed25519 ssh-ed25519-cert-v01@openssh.com; do
        hostkey_algs="$(append_unique_csv "$hostkey_algs" "$alg")"
    done

    if [[ "$fix_has_mldsa" == "true" && -z "$mldsa_algs" ]]; then
        FIX_SSHD_WARNINGS+="Preserved ML-DSA key algorithm(s) detected in authorized_keys inside PubkeyAcceptedAlgorithms"$'\n'
    fi
    if [[ "$fix_has_rsa" == "true" ]]; then
        pubkey_algs="$(append_unique_csv "$pubkey_algs" "rsa-sha2-512")"
        pubkey_algs="$(append_unique_csv "$pubkey_algs" "rsa-sha2-256")"
        FIX_SSHD_WARNINGS+="Kept rsa-sha2-512/256 in PubkeyAcceptedAlgorithms to avoid locking out existing RSA authorized_keys; migrate to Ed25519 and tighten"$'\n'
    fi
    if [[ "$fix_has_ecdsa" == "true" ]]; then
        for alg in ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 sk-ecdsa-sha2-nistp256@openssh.com; do
            pubkey_algs="$(append_unique_csv "$pubkey_algs" "$alg")"
        done
        FIX_SSHD_WARNINGS+="Kept ECDSA algorithms in PubkeyAcceptedAlgorithms to avoid locking out existing ECDSA authorized_keys; migrate to Ed25519 and tighten"$'\n'
    fi

    local hostkey_lines="" hk
    if [[ -d "$host_key_dir" ]]; then
        for hk in "${host_key_dir}"/ssh_host_*mldsa*_key; do
            [[ -f "$hk" && "$hk" != *.pub ]] && hostkey_lines+="HostKey ${hk}"$'\n'
        done
    fi
    hostkey_lines+="HostKey ${host_key_dir}/ssh_host_ed25519_key"$'\n'

    printf '%s\n' \
        "PermitRootLogin prohibit-password" \
        "PasswordAuthentication no" \
        "KbdInteractiveAuthentication no" \
        "AuthenticationMethods publickey" \
        "MaxAuthTries 3" \
        "MaxSessions 4" \
        "LoginGraceTime 20" \
        "ClientAliveInterval 120" \
        "ClientAliveCountMax 2" \
        "LogLevel VERBOSE" \
        "X11Forwarding no" \
        "AllowTcpForwarding no" \
        "AllowAgentForwarding no" \
        "AllowStreamLocalForwarding no" \
        "PermitTunnel no"
    printf '%s' "$hostkey_lines"
    printf '%s\n' \
        "HostKeyAlgorithms ${hostkey_algs}" \
        "PubkeyAcceptedAlgorithms ${pubkey_algs}" \
        "KexAlgorithms ${kex_list}" \
        "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com" \
        "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
}

run_ssh_checks() {
    # OpenSSH hardening, key strength, certificates, and post-quantum KEX/keys
    set_category "ssh"
    SA_SSH_META=""
    if command -v sshd >/dev/null 2>&1; then
        SSHD_VER="$(sshd -V 2>&1 | head -n 1 || true)"
        info "OpenSSH: ${SSHD_VER:-unknown}"
        SSH_VER_LINE="$SSHD_VER"
        if [[ "$SSH_VER_LINE" != *OpenSSH_* ]] && command -v ssh >/dev/null 2>&1; then
            SSH_VER_LINE="$(ssh -V 2>&1 | head -n 1 || true)"
        fi
        if [[ -n "$SSH_VER_LINE" ]]; then
            while IFS= read -r _ssh_adv; do
                [[ -n "$_ssh_adv" ]] || continue
                _ssh_cve="$(grep -oE 'CVE-[0-9]{4}-[0-9]+' <<< "$_ssh_adv" | head -n 1 || true)"
                _ssh_adv_id="ssh.version_advisory"
                [[ -n "$_ssh_cve" ]] && _ssh_adv_id="ssh.version_advisory.${_ssh_cve//-/_}"
                info "OpenSSH version ${SSH_VER_LINE%%[, ]*}: ${_ssh_adv}" "$_ssh_adv_id" "sshd"
            done < <(openssh_version_advisory "$SSH_VER_LINE")
        fi
        SUPPORTED_KEX="$(ssh -Q kex 2>/dev/null || true)"
        SUPPORTED_KEYS="$(ssh -Q key 2>/dev/null || true)"
        SUPPORTED_SIGS="$(ssh -Q sig 2>/dev/null || true)"
        HAS_SSH_PQ_KEYS="false"
        if grep -qi 'mldsa' <<< "${SUPPORTED_KEYS}"$'\n'"${SUPPORTED_SIGS}"; then
            HAS_SSH_PQ_KEYS="true"
        fi
        if [[ "$SSH_TAILSCALE_ONLY" == "true" ]]; then
            info "SSH appears Tailscale-only (default-drop firewall, no public port 22 rule)"
        fi

        if [[ "$IS_ROOT" != "true" ]]; then
            info "Skipping sshd -t and sshd -T (run as root to inspect effective sshd config)"
            record_skipped "sshd_effective_config" "requires root privileges"
            record_partial "ssh" "requires_root" "sshd installed but sshd -t, sshd -T, and authorized_keys checks require root"
            SA_SSH_META="ver=${SSHD_VER:-unknown};pq_keys=${HAS_SSH_PQ_KEYS};kex=unknown;pubkey_pq=unknown;hostkey_pq=unknown;ca=unknown"
        else
            SSHD_CONF="/etc/ssh/sshd_config.d/99-hardening.conf"
            if [[ ! -f "$SSHD_CONF" && "$DO_FIX" == "true" ]]; then
                mkdir -p /etc/ssh/sshd_config.d /run/sshd
                if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then
                    ssh-keygen -A
                fi
                AK_LIST=()
                [[ -f /root/.ssh/authorized_keys ]] && AK_LIST+=("/root/.ssh/authorized_keys")
                for ak in /home/*/.ssh/authorized_keys; do
                    [[ -f "$ak" ]] && AK_LIST+=("$ak")
                done
                if [[ "${#AK_LIST[@]}" -gt 0 ]]; then
                    SSHD_CONF_BODY="$(build_sshd_hardening_conf "$SUPPORTED_KEX" "$SUPPORTED_KEYS" "$SUPPORTED_SIGS" "/etc/ssh" "${AK_LIST[@]}")"
                else
                    SSHD_CONF_BODY="$(build_sshd_hardening_conf "$SUPPORTED_KEX" "$SUPPORTED_KEYS" "$SUPPORTED_SIGS" "/etc/ssh")"
                fi
                if [[ -n "${FIX_SSHD_WARNINGS:-}" ]]; then
                    while IFS= read -r _fw_msg; do
                        [[ -n "$_fw_msg" ]] && warn "$_fw_msg"
                    done <<< "$FIX_SSHD_WARNINGS"
                fi
                printf '%s\n' "$SSHD_CONF_BODY" > "$SSHD_CONF"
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
                elif [[ "$sev" == "info" ]]; then
                    info "sshd $label (got: ${line:-missing})"
                else
                    warn "sshd $label (got: ${line:-missing})"
                fi
            }
            PW_SEV="fail"
            [[ "$SSH_TAILSCALE_ONLY" == "true" ]] && PW_SEV="warn"
            check_sshd_val "permitrootlogin" "(prohibit-password|without-password|no)" "PermitRootLogin restricts passwords" "$PW_SEV"
            check_sshd_val "permitemptypasswords" "no" "PermitEmptyPasswords no" "fail"
            check_sshd_val "passwordauthentication" "no" "PasswordAuthentication no (use SSH keys)" "$PW_SEV"
            check_sshd_val "kbdinteractiveauthentication" "no" "KbdInteractiveAuthentication no" "$PW_SEV"
            check_sshd_val "allowtcpforwarding" "no" "AllowTcpForwarding no"
            check_sshd_val "allowagentforwarding" "no" "AllowAgentForwarding no"
            check_sshd_val "allowstreamlocalforwarding" "no" "AllowStreamLocalForwarding no"
            check_sshd_val "permittunnel" "no" "PermitTunnel no"
            check_sshd_val "x11forwarding" "no" "X11Forwarding no"
            check_sshd_val "x11uselocalhost" "yes" "X11UseLocalhost yes"
            check_sshd_val "gatewayports" "no" "GatewayPorts no"
            check_sshd_val "strictmodes" "yes" "StrictModes yes" "fail"
            check_sshd_val "usedns" "no" "UseDNS no" "info"
            check_sshd_val "gssapiauthentication" "no" "GSSAPIAuthentication no" "info"
            check_sshd_val "maxauthtries" "[1-4]" "MaxAuthTries <= 4"
            check_sshd_val "permituserenvironment" "no" "PermitUserEnvironment no" "fail"
            check_sshd_val "hostbasedauthentication" "no" "HostbasedAuthentication no" "fail"
            if grep -qiE '^hostkey .*/ssh_host_dsa_key' <<< "$SSHD_T"; then
                fail "sshd enables deprecated DSA host key (ssh_host_dsa_key)" "ssh.weak_dsa_host_key" "sshd" "Remove DSA HostKey from sshd config and regenerate Ed25519 host key" "manual" "true"
            fi

            # LoginGraceTime, MaxStartups, and ClientAlive tuning (pre-auth DoS / stale sessions)
            LGT_LINE="$(grep -iE '^logingracetime ' <<< "$SSHD_T" | head -n 1 || true)"
            LGT_VAL="$(awk '{print $2}' <<< "$LGT_LINE" || true)"
            if [[ -n "$LGT_VAL" ]]; then
                LGT_SECS="$(sshd_time_to_seconds "$LGT_VAL")"
                if [[ "$LGT_SECS" -eq 0 || "$LGT_SECS" -gt 60 ]]; then
                    warn "sshd LoginGraceTime is ${LGT_VAL} (recommend <= 60s; 0 means unlimited pre-auth connection hold)" "ssh.login_grace_time" "sshd" "Set LoginGraceTime 20 (or <= 60) in sshd config" "manual" "true"
                else
                    pass "sshd LoginGraceTime <= 60s (${LGT_VAL})"
                fi
            fi
            MS_LINE="$(grep -iE '^maxstartups ' <<< "$SSHD_T" | head -n 1 || true)"
            MS_VAL="$(awk '{print $2}' <<< "$MS_LINE" || true)"
            if [[ "$MS_VAL" == "10:30:100" ]]; then
                warn "sshd MaxStartups uses default 10:30:100 (pre-auth connection DoS exposure)" "ssh.max_startups_default" "sshd" "Lower MaxStartups (for example 10:30:60) and pair with LoginGraceTime <= 30s" "manual" "true"
            fi
            CAI_LINE="$(grep -iE '^clientaliveinterval ' <<< "$SSHD_T" | head -n 1 || true)"
            CAI_VAL="$(awk '{print $2}' <<< "$CAI_LINE" || true)"
            if [[ "$CAI_VAL" == "0" ]]; then
                warn "sshd ClientAliveInterval is 0 (idle sessions never time out)" "ssh.client_alive_disabled" "sshd" "Set ClientAliveInterval 120 and ClientAliveCountMax 2" "manual" "true"
            fi

            # Host key file strength (DSA / weak RSA)
            if command -v ssh-keygen >/dev/null 2>&1; then
                HK_WEAK=""
                HK_DSA=""
                for hkf in /etc/ssh/ssh_host_*_key; do
                    [[ -f "$hkf" && -r "$hkf" ]] || continue
                    _hk_fp="$(ssh-keygen -lf "$hkf" 2>/dev/null || true)"
                    [[ -z "$_hk_fp" ]] && continue
                    _hk_bits="$(awk '{print $1}' <<< "$_hk_fp")"
                    _hk_type="$(grep -oE '\([A-Za-z0-9@._-]+\)$' <<< "$_hk_fp" | tr -d '()' || true)"
                    case "$_hk_type" in
                        DSA) HK_DSA+="${hkf}," ;;
                        RSA)
                            if [[ "$_hk_bits" =~ ^[0-9]+$ && "$_hk_bits" -lt 2048 ]]; then
                                HK_WEAK+="${hkf}(${_hk_bits}bit),"
                            fi
                            ;;
                    esac
                done
                if [[ -n "$HK_DSA" ]]; then
                    warn "SSH DSA host key file present: ${HK_DSA%,}" "ssh.host_key_dsa_file" "/etc/ssh" "Remove deprecated DSA host key and use Ed25519 (ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key)" "manual" "true"
                fi
                if [[ -n "$HK_WEAK" ]]; then
                    fail "SSH RSA host key is weaker than 2048-bit: ${HK_WEAK%,}" "ssh.host_key_weak_rsa" "/etc/ssh" "Regenerate host key with >= 3072-bit RSA or Ed25519" "manual" "true"
                fi
            fi

            # Legacy host-based trust files with wildcard '+' entries
            RHOST_HITS=""
            for rhf in /etc/hosts.equiv /etc/ssh/shosts.equiv /root/.rhosts /home/*/.rhosts /root/.shosts /home/*/.shosts; do
                [[ -f "$rhf" && -r "$rhf" ]] || continue
                if grep -qE '^[[:space:]]*\+' "$rhf" 2>/dev/null; then
                    RHOST_HITS+="${rhf},"
                fi
            done
            if [[ -n "$RHOST_HITS" ]]; then
                fail "Host-based trust file(s) contain wildcard '+' entries: ${RHOST_HITS%,}" "ssh.rhosts_wildcard_trust" "rhosts" "Remove '+' entries from hosts.equiv/.rhosts or disable HostbasedAuthentication" "manual" "true"
            fi

            if [[ "$SSH_TAILSCALE_ONLY" == "false" ]] && command -v journalctl >/dev/null 2>&1; then
                RECENT_PW="$(journalctl -u ssh -u sshd --since "7 days ago" --no-pager 2>/dev/null | grep -E 'Accepted password|Accepted keyboard-interactive' | tail -n 1 || true)"
                if [[ -n "$RECENT_PW" ]]; then
                    fail "Recent password SSH login(s) detected on publicly reachable sshd; migrate to strong SSH keys"
                fi
            fi

            KEX_LINE="$(grep -iE '^kexalgorithms ' <<< "$SSHD_T" | head -n 1 || true)"
            META_KEX="classical"
            if grep -qi 'mlkem768x25519-sha256' <<< "$KEX_LINE"; then
                META_KEX="mlkem768x25519-sha256"
                pass "sshd post-quantum KEX enabled (mlkem768x25519-sha256)"
            elif grep -qi 'sntrup761x25519-sha512' <<< "$KEX_LINE"; then
                META_KEX="sntrup761x25519-sha512"
                pass "sshd post-quantum KEX enabled (sntrup761x25519-sha512)"
                if grep -qx 'mlkem768x25519-sha256' <<< "$SUPPORTED_KEX"; then
                    info "OpenSSH also supports mlkem768x25519-sha256 (FIPS 203 ML-KEM); consider enabling it first"
                fi
            elif grep -qE '^(mlkem768x25519-sha256|sntrup761x25519-sha512)' <<< "$SUPPORTED_KEX"; then
                warn "OpenSSH supports post-quantum KEX but sshd config disables it (${KEX_LINE:-missing})"
            else
                info "Installed OpenSSH lacks post-quantum KEX support (requires OpenSSH 9.0+)"
            fi

            # Weak/legacy ciphers, MACs, and KEX algorithms
            CIPHERS_LINE="$(grep -iE '^ciphers ' <<< "$SSHD_T" | head -n 1 || true)"
            if grep -qiE '(^|[ ,])(3des-cbc|arcfour|arcfour128|arcfour256|blowfish-cbc|cast128-cbc)([, ]|$)' <<< "$CIPHERS_LINE"; then
                fail "sshd effective Ciphers enables weak/legacy cipher(s) (3DES/RC4/Blowfish/Cast128)" "ssh.weak_ciphers" "sshd" "Restrict Ciphers to chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com" "manual" "true"
            fi
            MACS_LINE="$(grep -iE '^macs ' <<< "$SSHD_T" | head -n 1 || true)"
            if grep -qiE '(^|[ ,])(hmac-md5|hmac-md5-96)([, ]|$)' <<< "$MACS_LINE"; then
                fail "sshd effective MACs enables weak legacy MAC(s) (hmac-md5)" "ssh.weak_macs" "sshd" "Restrict MACs to hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com" "manual" "true"
            elif grep -qiE '(^|[ ,])umac-64(@openssh\.com)?([, ]|$)' <<< "$MACS_LINE"; then
                warn "sshd effective MACs enables 64-bit umac-64 MAC" "ssh.weak_mac_umac64" "sshd" "Prefer umac-128-etm@openssh.com and SHA-2 ETM MACs" "manual" "true"
            fi
            if grep -qiE '(^|[ ,])hmac-sha1([, ]|$)' <<< "$MACS_LINE"; then
                warn "sshd effective MACs enables legacy hmac-sha1" "ssh.legacy_mac_sha1" "sshd" "Remove hmac-sha1 from MACs" "manual" "true"
            fi
            if grep -qiE '(^|[ ,])(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|gss-group1-sha1-)([, ]|$)' <<< "$KEX_LINE"; then
                warn "sshd effective KexAlgorithms enables legacy SHA-1 DH group exchange" "ssh.legacy_kex_sha1" "sshd" "Remove diffie-hellman-group1-sha1/group14-sha1 from KexAlgorithms" "manual" "true"
            fi

            # Inspect effective PubkeyAcceptedAlgorithms and HostKeyAlgorithms
            PUBKEY_LINE="$(grep -iE '^pubkeyacceptedalgorithms ' <<< "$SSHD_T" | head -n 1 || true)"
            HOSTKEY_ALG_LINE="$(grep -iE '^hostkeyalgorithms ' <<< "$SSHD_T" | head -n 1 || true)"
            META_PUBKEY_PQ="false"
            META_HOSTKEY_PQ="false"
            if [[ -n "$PUBKEY_LINE" ]]; then
                if grep -qiE '(^|[ ,])ssh-dss(,|$)' <<< "$PUBKEY_LINE"; then
                    fail "sshd effective PubkeyAcceptedAlgorithms enables deprecated ssh-dss" "ssh.pubkey_algs_weak_dsa" "sshd" "Remove ssh-dss from PubkeyAcceptedAlgorithms" "manual" "true"
                fi
                if grep -qiE '(^|[ ,])ssh-rsa(,|$)' <<< "$PUBKEY_LINE"; then
                    warn "sshd effective PubkeyAcceptedAlgorithms enables legacy SHA-1 ssh-rsa" "ssh.pubkey_algs_legacy_sha1" "sshd" "Remove ssh-rsa and keep rsa-sha2-512/256 only if RSA keys are required" "manual" "true"
                fi
                if grep -qi 'mldsa' <<< "$PUBKEY_LINE"; then
                    META_PUBKEY_PQ="true"
                    pass "sshd effective PubkeyAcceptedAlgorithms enables ML-DSA PQ algorithm(s)" "ssh.pubkey_algs_pq_enabled" "sshd"
                elif [[ "$HAS_SSH_PQ_KEYS" == "true" ]]; then
                    warn "sshd effective PubkeyAcceptedAlgorithms omits ML-DSA PQ algorithms (blocks mldsa44-ed25519 keys)" "ssh.pubkey_algs_missing_pq" "sshd" "Add supported ML-DSA algorithm(s) from ssh -Q key/sig to PubkeyAcceptedAlgorithms" "manual" "true"
                fi
            fi
            if [[ -n "$HOSTKEY_ALG_LINE" ]]; then
                if grep -qiE '(^|[ ,])ssh-dss(,|$)' <<< "$HOSTKEY_ALG_LINE"; then
                    fail "sshd effective HostKeyAlgorithms enables deprecated ssh-dss" "ssh.hostkey_algs_weak_dsa" "sshd" "Remove ssh-dss from HostKeyAlgorithms" "manual" "true"
                fi
                if grep -qiE '(^|[ ,])ssh-rsa(,|$)' <<< "$HOSTKEY_ALG_LINE"; then
                    warn "sshd effective HostKeyAlgorithms enables legacy SHA-1 ssh-rsa" "ssh.hostkey_algs_legacy_sha1" "sshd" "Remove ssh-rsa from HostKeyAlgorithms" "manual" "true"
                fi
                if grep -qi 'mldsa' <<< "$HOSTKEY_ALG_LINE"; then
                    META_HOSTKEY_PQ="true"
                    pass "sshd effective HostKeyAlgorithms enables ML-DSA PQ algorithm(s)" "ssh.hostkey_algs_pq_enabled" "sshd"
                elif [[ "$HAS_SSH_PQ_KEYS" == "true" ]]; then
                    info "sshd effective HostKeyAlgorithms omits ML-DSA PQ algorithms" "ssh.hostkey_algs_missing_pq" "sshd"
                fi
            fi

            if grep -qiE '^hostkey .*/ssh_host_ed25519_key' <<< "$SSHD_T"; then
                pass "sshd Ed25519 host key configured"
            else
                warn "sshd Ed25519 host key not explicitly configured"
            fi

            # SSH certificates: TrustedUserCAKeys and HostCertificate
            META_CA="none"
            CA_LINE="$(grep -iE '^trustedusercakeys ' <<< "$SSHD_T" | head -n 1 || true)"
            CA_PATH="$(awk '{print $2}' <<< "$CA_LINE" || true)"
            if [[ -n "$CA_PATH" && "${CA_PATH,,}" != "none" ]]; then
                META_CA="configured"
                if [[ -f "$CA_PATH" ]] && perm_has_any "$CA_PATH" "0022"; then
                    warn "sshd TrustedUserCAKeys file is group/world-writable: ${CA_PATH}" "ssh.user_ca_writable" "$CA_PATH" "Restrict TrustedUserCAKeys to root ownership with mode 0644" "manual" "true"
                fi
                if [[ -r "$CA_PATH" ]] && command -v ssh-keygen >/dev/null 2>&1; then
                    CA_FP="$(ssh-keygen -lf "$CA_PATH" 2>/dev/null || true)"
                    if [[ -n "$CA_FP" ]]; then
                        CA_TYPES=""
                        CA_BAD="false"
                        CA_STRONG="false"
                        while IFS= read -r _cl; do
                            [[ -z "$_cl" ]] && continue
                            _cb="$(awk '{print $1}' <<< "$_cl")"
                            _ct="$(grep -oE '\([A-Za-z0-9@._-]+\)$' <<< "$_cl" | tr -d '()' || true)"
                            [[ -n "$_ct" ]] && CA_TYPES="$(append_unique_csv "$CA_TYPES" "$_ct")"
                            case "$_ct" in
                                *MLDSA*|*mldsa*|ED25519|ED25519-SK) CA_STRONG="true" ;;
                                DSA) CA_BAD="true" ;;
                                RSA)
                                    if [[ "$_cb" =~ ^[0-9]+$ && "$_cb" -lt 2048 ]]; then
                                        CA_BAD="true"
                                    fi
                                    ;;
                            esac
                        done <<< "$CA_FP"
                        META_CA="configured:${CA_TYPES:-unknown}"
                        if [[ "$CA_BAD" == "true" ]]; then
                            warn "sshd TrustedUserCAKeys contains weak CA key (DSA or RSA < 2048-bit): ${CA_PATH}" "ssh.user_ca_weak_key" "$CA_PATH" "Rotate SSH user CA to Ed25519 or ML-DSA hybrid" "manual" "true"
                        elif [[ "$CA_STRONG" == "true" ]]; then
                            pass "sshd TrustedUserCAKeys configured with strong CA key type(s): ${CA_TYPES}" "ssh.user_ca_strong" "$CA_PATH"
                        else
                            info "sshd TrustedUserCAKeys configured with CA key type(s): ${CA_TYPES:-unknown}" "ssh.user_ca_info" "$CA_PATH"
                        fi
                    else
                        info "sshd TrustedUserCAKeys configured at ${CA_PATH} (unable to parse key type)" "ssh.user_ca_unparsed" "$CA_PATH"
                    fi
                else
                    info "sshd TrustedUserCAKeys configured at ${CA_PATH}" "ssh.user_ca_configured" "$CA_PATH"
                fi
            fi

            HC_LINES="$(grep -iE '^hostcertificate ' <<< "$SSHD_T" || true)"
            if [[ -n "$HC_LINES" ]] && command -v ssh-keygen >/dev/null 2>&1; then
                NOW_EPOCH="$(date -u '+%s' 2>/dev/null || echo 0)"
                while IFS= read -r _hcl; do
                    [[ -z "$_hcl" ]] && continue
                    _hcp="$(awk '{print $2}' <<< "$_hcl" || true)"
                    [[ -z "$_hcp" || "${_hcp,,}" == "none" ]] && continue
                    if [[ ! -r "$_hcp" ]]; then
                        info "sshd HostCertificate ${_hcp} is not readable" "ssh.host_cert_unreadable" "$_hcp"
                        continue
                    fi
                    _hc_info="$(ssh-keygen -Lf "$_hcp" 2>/dev/null || true)"
                    _valid_line="$(grep -E '^[[:space:]]*Valid:' <<< "$_hc_info" | head -n 1 || true)"
                    if grep -qi 'Valid:[[:space:]]*forever' <<< "$_valid_line"; then
                        warn "sshd HostCertificate has no expiration (Valid: forever): ${_hcp}" "ssh.host_cert_no_expiry" "$_hcp" "Issue short-lived SSH host certificates with an explicit validity window" "manual" "true"
                    elif [[ "$_valid_line" =~ to[[:space:]]+([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}) ]]; then
                        _exp_ts="${BASH_REMATCH[1]}"
                        _exp_epoch="$(date -u -d "$_exp_ts" '+%s' 2>/dev/null || echo 0)"
                        if [[ "$NOW_EPOCH" -gt 0 && "$_exp_epoch" -gt 0 ]]; then
                            _rem_days=$(( (_exp_epoch - NOW_EPOCH) / 86400 ))
                            if [[ "$_rem_days" -lt 0 ]]; then
                                fail "sshd HostCertificate is expired (${_rem_days}d): ${_hcp}" "ssh.host_cert_expired" "$_hcp" "Renew SSH host certificate immediately" "manual" "true"
                            elif [[ "$_rem_days" -lt 14 ]]; then
                                warn "sshd HostCertificate expires in ${_rem_days} day(s): ${_hcp}" "ssh.host_cert_expiring_soon" "$_hcp" "Renew SSH host certificate before expiration" "manual" "true"
                            else
                                pass "sshd HostCertificate valid (${_rem_days}d remaining): ${_hcp}" "ssh.host_cert_valid" "$_hcp"
                            fi
                        else
                            info "sshd HostCertificate validity: ${_valid_line#*: }" "ssh.host_cert_info" "$_hcp"
                        fi
                    else
                        info "sshd HostCertificate present: ${_hcp}" "ssh.host_cert_present" "$_hcp"
                    fi
                done <<< "$HC_LINES"
            fi

            AKC_LINE="$(grep -iE '^authorizedkeyscommand ' <<< "$SSHD_T" | head -n 1 || true)"
            if [[ -n "$AKC_LINE" ]] && ! grep -qiE '^authorizedkeyscommand[[:space:]]+none$' <<< "$AKC_LINE"; then
                AKC_PATH="$(awk '{print $2}' <<< "$AKC_LINE" || true)"
                if [[ -n "$AKC_PATH" && "$AKC_PATH" != /* ]]; then
                    AKC_PATH="$(command -v "$AKC_PATH" 2>/dev/null || true)"
                fi
                if [[ -n "$AKC_PATH" && -f "$AKC_PATH" ]]; then
                    if perm_has_any "$AKC_PATH" "0022"; then
                        warn "sshd AuthorizedKeysCommand script is group/world-writable: ${AKC_PATH}" "ssh.authorized_keys_command_writable" "$AKC_PATH" "Restrict AuthorizedKeysCommand script to root ownership with mode 0755/0700" "manual" "true"
                    else
                        info "sshd AuthorizedKeysCommand is configured (${AKC_PATH}; verify script integrity)" "ssh.authorized_keys_command" "$AKC_PATH"
                    fi
                else
                    info "sshd AuthorizedKeysCommand is configured (verify script integrity)" "ssh.authorized_keys_command" "sshd"
                fi
            fi

            AK_FORCED_CMD=0
            AK_CA_COUNT=0
            AK_CA_NO_PRINC=0
            for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
                [[ -f "$ak" && -r "$ak" ]] || continue
                AK_RAW="$(grep -vE '^[[:space:]]*(#|$)' "$ak" 2>/dev/null || true)"
                if grep -qE '(^|[[:space:],])command=' <<< "$AK_RAW"; then
                    AK_FORCED_CMD=1
                fi
                while IFS= read -r _akl; do
                    [[ -z "$_akl" ]] && continue
                    if grep -qE '(^|[[:space:],])cert-authority([[:space:],]|$)' <<< "$_akl"; then
                        AK_CA_COUNT=$((AK_CA_COUNT + 1))
                        if ! grep -qE '(^|[[:space:],])principals=' <<< "$_akl"; then
                            AK_CA_NO_PRINC=$((AK_CA_NO_PRINC + 1))
                        fi
                    fi
                done <<< "$AK_RAW"
            done
            if [[ "$AK_FORCED_CMD" -eq 1 ]]; then
                info "SSH authorized_keys contains forced command= option(s); verify entries are intentional"
            fi
            if [[ "$AK_CA_COUNT" -gt 0 ]]; then
                if [[ "$AK_CA_NO_PRINC" -gt 0 ]]; then
                    warn "SSH authorized_keys has ${AK_CA_NO_PRINC}/${AK_CA_COUNT} cert-authority entry/entries without principals= restriction" "ssh.cert_authority_no_principals" "authorized_keys" "Restrict cert-authority entries with explicit principals= and expiry windows" "manual" "true"
                else
                    info "SSH authorized_keys has ${AK_CA_COUNT} cert-authority entry/entries with principals= restrictions" "ssh.cert_authority_restricted" "authorized_keys"
                fi
            fi

            # known_hosts hashing check (report file + count ONLY, never hostnames or IPs)
            for kh in /etc/ssh/ssh_known_hosts /root/.ssh/known_hosts /home/*/.ssh/known_hosts; do
                [[ -f "$kh" && -r "$kh" ]] || continue
                _kh_unhashed="$(awk '
                    /^[[:space:]]*(#|$)/ { next }
                    /^@(cert-authority|revoked)[[:space:]]/ { next }
                    /^\|1\|/ { next }
                    { c++ }
                    END { print c + 0 }
                ' "$kh" 2>/dev/null || echo 0)"
                if [[ "$_kh_unhashed" =~ ^[0-9]+$ && "$_kh_unhashed" -gt 0 ]]; then
                    info "SSH known_hosts file has ${_kh_unhashed} unhashed host entry/entries (consider HashKnownHosts yes): ${kh}" "ssh.known_hosts_unhashed" "$kh"
                fi
            done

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

            SA_SSH_META="ver=${SSHD_VER:-unknown};pq_keys=${HAS_SSH_PQ_KEYS};kex=${META_KEX};pubkey_pq=${META_PUBKEY_PQ};hostkey_pq=${META_HOSTKEY_PQ};ca=${META_CA}"
        fi
    else
        info "sshd not installed"
    fi
}
