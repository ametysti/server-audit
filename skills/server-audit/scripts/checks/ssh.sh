run_ssh_checks() {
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
            check_sshd_val "permitemptypasswords" "no" "PermitEmptyPasswords no" "fail"
            check_sshd_val "passwordauthentication" "no" "PasswordAuthentication no (use SSH keys)" "$PW_SEV"
            check_sshd_val "kbdinteractiveauthentication" "no" "KbdInteractiveAuthentication no" "$PW_SEV"
            check_sshd_val "allowtcpforwarding" "no" "AllowTcpForwarding no"
            check_sshd_val "allowagentforwarding" "no" "AllowAgentForwarding no"
            check_sshd_val "allowstreamlocalforwarding" "no" "AllowStreamLocalForwarding no"
            check_sshd_val "permittunnel" "no" "PermitTunnel no"
            check_sshd_val "x11forwarding" "no" "X11Forwarding no"
            check_sshd_val "maxauthtries" "[1-4]" "MaxAuthTries <= 4"
            check_sshd_val "permituserenvironment" "no" "PermitUserEnvironment no" "fail"
            check_sshd_val "hostbasedauthentication" "no" "HostbasedAuthentication no" "fail"
            if grep -qiE '^hostkey .*/ssh_host_dsa_key' <<< "$SSHD_T"; then
                fail "sshd enables deprecated DSA host key (ssh_host_dsa_key)" "ssh.weak_dsa_host_key" "sshd" "Remove DSA HostKey from sshd config and regenerate Ed25519 host key" "manual" "true"
            fi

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
}
