run_kernel_mac_checks() {
    # Mandatory Access Control (AppArmor / SELinux)
    set_category "mac"
    if [[ -r /sys/module/apparmor/parameters/enabled ]] && [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" == "Y" ]]; then
        pass "AppArmor enabled"
    elif command -v getenforce >/dev/null 2>&1; then
        SE_STATE="$(getenforce 2>/dev/null || echo unknown)"
        if [[ "$SE_STATE" == "Enforcing" ]]; then
            pass "SELinux enforcing"
        else
            warn "SELinux is $SE_STATE (expected Enforcing)"
        fi
    else
        info "Neither AppArmor nor SELinux active"
    fi

    # Kernel sysctl hardening
    set_category "sysctl"
    write_sysctl_hardening() {
        cat <<'EOF' > /etc/sysctl.d/99-hardening.conf
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.randomize_va_space = 2
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 1
fs.protected_regular = 1
kernel.yama.ptrace_scope = 1
net.core.bpf_jit_harden = 2

net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.ip_forward = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0

vm.swappiness = 10
vm.vfs_cache_pressure = 50
EOF
        chmod 0644 /etc/sysctl.d/99-hardening.conf
        sysctl --system >/dev/null 2>&1 || true
    }

    if [[ -f /etc/sysctl.d/99-hardening.conf ]]; then
        pass "/etc/sysctl.d/99-hardening.conf present"
    elif [[ "$DO_FIX" == "true" ]]; then
        write_sysctl_hardening
        pass "Created /etc/sysctl.d/99-hardening.conf and applied sysctl"
    else
        warn "/etc/sysctl.d/99-hardening.conf missing"
    fi

    if command -v sysctl >/dev/null 2>&1 || [[ -d /proc/sys ]]; then
        SYSCTL_BAD=0
        read_sysctl_val() {
            local key="$1" p="/proc/sys/${1//.//}" val=""
            if [[ -r "$p" ]]; then
                IFS= read -r val < "$p" || true
                printf '%s' "$val"
                return 0
            fi
            if [[ -e "$p" && "$IS_ROOT" != "true" ]]; then
                printf 'missing'
                return 0
            fi
            if command -v sysctl >/dev/null 2>&1; then
                sysctl -n "$key" 2>/dev/null || printf 'missing'
            else
                printf 'missing'
            fi
        }
        for kv in \
            "kernel.kptr_restrict=2" \
            "kernel.dmesg_restrict=1" \
            "kernel.randomize_va_space=2" \
            "fs.suid_dumpable=0" \
            "kernel.yama.ptrace_scope=1" \
            "net.core.bpf_jit_harden=2" \
            "net.ipv4.conf.all.rp_filter=1" \
            "net.ipv4.conf.all.accept_source_route=0" \
            "net.ipv6.conf.all.accept_redirects=0" \
            "net.ipv4.tcp_syncookies=1" \
            "fs.protected_hardlinks=1" \
            "fs.protected_symlinks=1"; do
            key="${kv%%=*}"
            expected="${kv#*=}"
            actual="$(read_sysctl_val "$key")"
            if [[ "$actual" == "missing" && "$IS_ROOT" != "true" && -e "/proc/sys/${key//.//}" && ! -r "/proc/sys/${key//.//}" ]]; then
                record_skipped "sysctl:${key}" "requires root privileges"
                record_partial "sysctl" "requires_root" "$key is not readable as non-root"
            elif [[ "$actual" != "$expected" ]]; then
                warn "sysctl $key=$actual (expected $expected)"
                SYSCTL_BAD=1
            fi
        done
        for kv_min in \
            "fs.protected_fifos=1" \
            "fs.protected_regular=1" \
            "kernel.unprivileged_bpf_disabled=1"; do
            key="${kv_min%%=*}"
            min_val="${kv_min#*=}"
            actual="$(read_sysctl_val "$key")"
            if [[ "$actual" == "missing" && "$IS_ROOT" != "true" && -e "/proc/sys/${key//.//}" && ! -r "/proc/sys/${key//.//}" ]]; then
                record_skipped "sysctl:${key}" "requires root privileges"
                record_partial "sysctl" "requires_root" "$key is not readable as non-root"
            elif [[ ! "$actual" =~ ^[0-9]+$ || "$actual" -lt "$min_val" ]]; then
                warn "sysctl $key=$actual (expected >= $min_val)"
                SYSCTL_BAD=1
            fi
        done
        if [[ "$SYSCTL_BAD" -eq 0 ]]; then
            pass "Live sysctl hardening values match baseline"
        fi
    fi

    # Mount hardening for temp/shared memory paths
    if [[ -r /proc/mounts ]]; then
        MOUNTS_TXT="$(cat /proc/mounts 2>/dev/null || true)"
        SHM_OPTS="$(awk '$2 == "/dev/shm" {print $4; exit}' <<< "$MOUNTS_TXT" || true)"
        if [[ -n "$SHM_OPTS" ]]; then
            if grep -qE '(^|,)nodev(,|$)' <<< "$SHM_OPTS" && grep -qE '(^|,)nosuid(,|$)' <<< "$SHM_OPTS" && grep -qE '(^|,)noexec(,|$)' <<< "$SHM_OPTS"; then
                pass "/dev/shm mounted with nodev,nosuid,noexec"
            else
                warn "/dev/shm mounted without full hardening options (expected nodev,nosuid,noexec; got: $SHM_OPTS)"
            fi
        fi
        for tmp_mp in /tmp /var/tmp; do
            TMP_OPTS="$(awk -v mp="$tmp_mp" '$2 == mp {print $4; exit}' <<< "$MOUNTS_TXT" || true)"
            if [[ -n "$TMP_OPTS" ]]; then
                if grep -qE '(^|,)nodev(,|$)' <<< "$TMP_OPTS" && grep -qE '(^|,)nosuid(,|$)' <<< "$TMP_OPTS"; then
                    pass "${tmp_mp} mounted with nodev,nosuid"
                else
                    warn "${tmp_mp} mounted without nodev,nosuid (got: $TMP_OPTS)"
                fi
            fi
        done
    fi
}
