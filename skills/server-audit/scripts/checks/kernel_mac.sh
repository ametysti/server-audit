detect_forwarding_roles() {
    local roles=""
    local add_role
    add_role() {
        local r="$1"
        if [[ ",${roles}," != *",${r},"* ]]; then
            roles="${roles:+${roles},}${r}"
        fi
    }

    local ifaces=""
    if [[ -d /sys/class/net ]]; then
        ifaces="$(ls /sys/class/net 2>/dev/null || true)"
    fi

    # Docker bridges or active daemon
    if grep -qE '^(docker[0-9]*|br-[0-9a-f]+)$' <<< "$ifaces"; then
        add_role "docker"
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
        add_role "docker"
    fi

    # Podman rootful bridge/CNI
    if grep -qE '^(podman[0-9]*|cni-podman[0-9]*)$' <<< "$ifaces"; then
        add_role "podman"
    elif ls /etc/cni/net.d/*.conflist >/dev/null 2>&1; then
        add_role "podman"
    fi

    # WireGuard gateways
    if grep -qE '^wg[0-9a-zA-Z_-]*$' <<< "$ifaces"; then
        add_role "wireguard"
    elif command -v wg >/dev/null 2>&1 && [[ -n "$(wg show interfaces 2>/dev/null || true)" ]]; then
        add_role "wireguard"
    elif ls /etc/wireguard/*.conf >/dev/null 2>&1; then
        add_role "wireguard"
    fi

    # Tailscale subnet router or exit node
    if command -v tailscale >/dev/null 2>&1; then
        local ts_prefs=""
        ts_prefs="$(tailscale debug prefs 2>/dev/null || true)"
        if grep -qE '"AdvertiseRoutes"[[:space:]]*:[[:space:]]*\[[[:space:]]*"' <<< "$ts_prefs"; then
            add_role "tailscale-router"
        elif grep -qE '"ExitNodeID"[[:space:]]*:[[:space:]]*"[^"]+"' <<< "$ts_prefs"; then
            add_role "tailscale-exit"
        elif grep -qE '^tailscale[0-9]*$' <<< "$ifaces"; then
            local ip4_fwd=""
            [[ -r /proc/sys/net/ipv4/ip_forward ]] && IFS= read -r ip4_fwd < /proc/sys/net/ipv4/ip_forward || true
            if [[ "$ip4_fwd" == "1" ]]; then
                add_role "tailscale-forwarding"
            fi
        fi
    fi

    # Generic bridge/tunnel/container/router host
    if grep -qE '^(virbr|lxdbr|incusbr|tun|tap|veth|flannel|cilium|calico)' <<< "$ifaces"; then
        local ip4f="" ip6f=""
        [[ -r /proc/sys/net/ipv4/ip_forward ]] && IFS= read -r ip4f < /proc/sys/net/ipv4/ip_forward || true
        [[ -r /proc/sys/net/ipv6/conf/all/forwarding ]] && IFS= read -r ip6f < /proc/sys/net/ipv6/conf/all/forwarding || true
        if [[ "$ip4f" == "1" || "$ip6f" == "1" ]]; then
            add_role "bridge-forwarding"
        fi
    fi

    printf '%s' "$roles"
}

build_sysctl_hardening_conf() {
    local fwd_roles="${1:-}"
    cat <<'EOF'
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
kernel.perf_event_paranoid = 2
vm.mmap_min_addr = 65536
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
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1

net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
    if [[ -z "$fwd_roles" ]]; then
        cat <<'EOF'
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
EOF
    else
        printf '# Forwarding preserved (detected role(s): %s)\n' "$fwd_roles"
    fi
}

run_boot_at_rest_checks() {
    set_category "boot_at_rest"
    local is_container="false"
    if [[ -f /.dockerenv || -f /run/.containerenv ]]; then
        is_container="true"
    elif command -v systemd-detect-virt >/dev/null 2>&1; then
        systemd-detect-virt --container --quiet 2>/dev/null && is_container="true"
    fi

    # Secure Boot (host only)
    if [[ "$is_container" != "true" ]]; then
        local sb_state="unknown" sb_var=""
        for sb_var in /sys/firmware/efi/efivars/SecureBoot-*; do
            [[ -r "$sb_var" ]] || continue
            local sb_byte=""
            sb_byte="$(od -An -j4 -N1 -tu1 "$sb_var" 2>/dev/null | tr -d '[:space:]' || true)"
            if [[ "$sb_byte" == "1" ]]; then
                sb_state="enabled"
            elif [[ "$sb_byte" == "0" ]]; then
                sb_state="disabled"
            fi
            break
        done
        if [[ "$sb_state" == "unknown" ]] && command -v mokutil >/dev/null 2>&1; then
            local mok_out=""
            mok_out="$(mokutil --sb-state 2>/dev/null || true)"
            if grep -qi 'SecureBoot enabled' <<< "$mok_out"; then
                sb_state="enabled"
            elif grep -qi 'SecureBoot disabled' <<< "$mok_out"; then
                sb_state="disabled"
            fi
        fi
        case "$sb_state" in
            enabled) pass "UEFI Secure Boot is enabled" "boot.secure_boot_enabled" "boot" ;;
            disabled) info "UEFI Secure Boot is disabled" "boot.secure_boot_disabled" "boot" ;;
            *) info "UEFI Secure Boot state unavailable (non-UEFI or unreadable efivars)" "boot.secure_boot_unknown" "boot" ;;
        esac
    fi

    # Kernel lockdown mode
    if [[ -r /sys/kernel/security/lockdown ]]; then
        local ld_raw=""
        ld_raw="$(cat /sys/kernel/security/lockdown 2>/dev/null || true)"
        if grep -qE '\[(integrity|confidentiality)\]' <<< "$ld_raw"; then
            pass "Kernel lockdown mode enabled (${ld_raw})" "boot.kernel_lockdown_enabled" "kernel"
        elif grep -q '\[none\]' <<< "$ld_raw"; then
            info "Kernel lockdown mode is disabled ([none])" "boot.kernel_lockdown_none" "kernel"
        fi
    fi

    # Kernel module signature enforcement and unsigned/out-of-tree modules
    local cmdline=""
    [[ -r /proc/cmdline ]] && cmdline="$(cat /proc/cmdline 2>/dev/null || true)"
    if [[ "$is_container" != "true" ]]; then
        local sig_enf=""
        [[ -r /sys/module/module/parameters/sig_enforce ]] && IFS= read -r sig_enf < /sys/module/module/parameters/sig_enforce || true
        if [[ "$sig_enf" == "Y" || "$cmdline" == *"module.sig_enforce=1"* ]]; then
            pass "Kernel module signature enforcement enabled (module.sig_enforce)" "boot.module_sig_enforce" "kernel"
        else
            info "Kernel module signature enforcement is not enabled (module.sig_enforce)" "boot.module_sig_unenforced" "kernel"
        fi

        if [[ -r /proc/modules ]]; then
            local oot_mods=""
            oot_mods="$(awk '$0 ~ /\([A-Z]*[OE][A-Z]*\)/ {print $1}' /proc/modules 2>/dev/null | head -n 10 | paste -sd, - || true)"
            if [[ -n "$oot_mods" ]]; then
                warn "Out-of-tree or unsigned kernel module(s) loaded: ${oot_mods}" "boot.unsigned_oot_modules" "kernel" "Verify out-of-tree/unsigned modules are expected and consider signing them" "manual" "true"
            fi
        fi
    fi

    # Kernel taint flags (skip in containers since /proc/sys/kernel/tainted reflects host)
    if [[ "$is_container" != "true" && -r /proc/sys/kernel/tainted ]]; then
        local taint=""
        IFS= read -r taint < /proc/sys/kernel/tainted || true
        if [[ "$taint" =~ ^[0-9]+$ ]]; then
            if [[ "$taint" -eq 0 ]]; then
                pass "Kernel is untainted (tainted=0)" "boot.kernel_untainted" "kernel"
            else
                local t_flags=""
                (( (taint & 1) != 0 )) && t_flags+="proprietary,"
                (( (taint & 2) != 0 )) && t_flags+="force_load,"
                (( (taint & 128) != 0 )) && t_flags+="oops_or_die,"
                (( (taint & 1024) != 0 )) && t_flags+="staging,"
                (( (taint & 4096) != 0 )) && t_flags+="out_of_tree,"
                (( (taint & 8192) != 0 )) && t_flags+="unsigned_mod,"
                t_flags="${t_flags%,}"
                if (( (taint & (2 | 128 | 1024 | 8192)) != 0 )); then
                    warn "Kernel taint flags set (tainted=${taint}: ${t_flags:-other})" "boot.kernel_tainted" "kernel" "Inspect dmesg/journalctl -k to verify why the kernel is tainted" "manual" "false"
                else
                    info "Kernel taint flags set (tainted=${taint}: ${t_flags:-other})" "boot.kernel_tainted_info" "kernel"
                fi
            fi
        fi
    fi

    # LUKS root/data volume and swap encryption (host only)
    if [[ "$is_container" != "true" ]] && command -v lsblk >/dev/null 2>&1; then
        local lsblk_out="" root_crypt="false" data_crypt="false"
        lsblk_out="$(lsblk -rn -o NAME,TYPE,MOUNTPOINT 2>/dev/null || true)"
        if grep -qE '[[:space:]]crypt[[:space:]]+/$' <<< "$lsblk_out"; then
            root_crypt="true"
        fi
        if grep -qE '[[:space:]]crypt([[:space:]]|$)' <<< "$lsblk_out"; then
            data_crypt="true"
        fi
        if [[ "$root_crypt" == "true" ]]; then
            pass "Root filesystem is backed by encrypted dm-crypt/LUKS volume" "boot.luks_root_enabled" "storage"
        elif [[ "$data_crypt" == "true" ]]; then
            info "Encrypted dm-crypt/LUKS data volume detected; root filesystem is not dm-crypt (verify provider disk encryption)" "boot.luks_partial" "storage"
        else
            info "No dm-crypt/LUKS volumes detected via lsblk (verify whether cloud provider volume encryption is enabled)" "boot.luks_not_detected" "storage"
        fi
    fi

    if [[ "$is_container" != "true" && -r /proc/swaps ]]; then
        local swap_dev="" swap_unenc="false" swap_enc="false" crypttab_txt=""
        [[ -r /etc/crypttab ]] && crypttab_txt="$(grep -vE '^[[:space:]]*(#|$)' /etc/crypttab 2>/dev/null || true)"
        while read -r swap_dev _rest; do
            [[ -z "$swap_dev" || "$swap_dev" == "Filename" ]] && continue
            [[ "$swap_dev" == /dev/zram* ]] && continue
            if [[ "$swap_dev" == /dev/mapper/* ]]; then
                local dm_name="${swap_dev##*/}"
                if [[ -n "$crypttab_txt" ]] && grep -qE "^${dm_name}[[:space:]]" <<< "$crypttab_txt"; then
                    swap_enc="true"
                    continue
                fi
                if command -v cryptsetup >/dev/null 2>&1 && [[ "$IS_ROOT" == "true" ]] && cryptsetup status "$dm_name" >/dev/null 2>&1; then
                    swap_enc="true"
                    continue
                fi
            fi
            swap_unenc="true"
        done < /proc/swaps
        if [[ "$swap_unenc" == "true" ]]; then
            info "Unencrypted disk swap detected (encrypt swap or use zram if host stores sensitive memory)" "boot.swap_unencrypted" "storage"
        elif [[ "$swap_enc" == "true" ]]; then
            pass "Active disk swap is encrypted" "boot.swap_encrypted" "storage"
        fi
    fi

    # systemd TPM-sealed credentials
    if [[ -e /dev/tpmrm0 || -d /etc/systemd/system ]]; then
        local has_tpm="false" has_sealed="false"
        [[ -e /dev/tpmrm0 ]] && has_tpm="true"
        if [[ -d /etc/systemd/system ]]; then
            local sealed_hit=""
            sealed_hit="$(grep -rlE '^[[:space:]]*LoadCredentialEncrypted=' /etc/systemd/system 2>/dev/null | head -n 1 || true)"
            [[ -n "$sealed_hit" ]] && has_sealed="true"
        fi
        if [[ "$has_sealed" == "true" ]]; then
            pass "systemd uses TPM/host-sealed credentials (LoadCredentialEncrypted)" "boot.systemd_sealed_creds" "systemd"
        elif [[ "$has_tpm" == "true" ]]; then
            info "TPM device (/dev/tpmrm0) present; consider LoadCredentialEncrypted= for sensitive systemd service secrets" "boot.tpm_available_unused" "systemd"
        fi
    fi

    # Core dump handling (core_pattern, systemd-coredump storage, LimitCORE)
    if [[ -r /proc/sys/kernel/core_pattern ]]; then
        local cp_val=""
        IFS= read -r cp_val < /proc/sys/kernel/core_pattern || true
        if [[ "$cp_val" == *"systemd-coredump"* ]]; then
            local cd_storage="" cd_max=""
            for _cdf in /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf; do
                [[ -r "$_cdf" ]] || continue
                local _s _m
                _s="$(grep -hiE '^[[:space:]]*Storage=' "$_cdf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' || true)"
                _m="$(grep -hiE '^[[:space:]]*ProcessSizeMax=' "$_cdf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '[:space:]' || true)"
                [[ -n "$_s" ]] && cd_storage="$_s"
                [[ -n "$_m" ]] && cd_max="$_m"
            done
            if [[ "$cd_storage" == "none" || "$cd_max" == "0" ]]; then
                pass "systemd-coredump storage is disabled" "boot.coredump_disabled" "kernel"
            else
                local suid_dump=""
                [[ -r /proc/sys/fs/suid_dumpable ]] && IFS= read -r suid_dump < /proc/sys/fs/suid_dumpable || true
                if [[ "$suid_dump" == "0" && -z "$cd_storage" ]]; then
                    info "systemd-coredump uses default storage while fs.suid_dumpable=0 is active" "boot.coredump_default_storage" "/etc/systemd/coredump.conf"
                else
                    warn "systemd-coredump stores core dumps on disk (Storage=${cd_storage:-external}); sensitive memory may be persisted" "boot.coredump_storage_enabled" "/etc/systemd/coredump.conf" "Set Storage=none and ProcessSizeMax=0 in /etc/systemd/coredump.conf.d/ unless crash dumps are required" "manual" "true"
                fi
            fi
        elif [[ "$cp_val" == "|/bin/false" || "$cp_val" == "|/bin/true" ]]; then
            pass "Kernel core dumps are suppressed (core_pattern=${cp_val})" "boot.coredump_suppressed" "kernel"
        else
            local core_lim_zero="false"
            for _lf in /etc/security/limits.conf /etc/security/limits.d/*.conf; do
                [[ -r "$_lf" ]] || continue
                local _lhit=""
                _lhit="$(grep -E '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0([[:space:]]|$)' "$_lf" 2>/dev/null | head -n 1 || true)"
                [[ -n "$_lhit" ]] && core_lim_zero="true"
            done
            for _sf in /etc/systemd/system.conf /etc/systemd/system.conf.d/*.conf; do
                [[ -r "$_sf" ]] || continue
                local _shit=""
                _shit="$(grep -E '^[[:space:]]*DefaultLimitCORE=0([[:space:]]|$)' "$_sf" 2>/dev/null | head -n 1 || true)"
                [[ -n "$_shit" ]] && core_lim_zero="true"
            done
            if [[ "$core_lim_zero" == "true" ]]; then
                pass "Core dumps restricted via limits/DefaultLimitCORE=0" "boot.coredump_limit_zero" "kernel"
            else
                info "Core dumps may be enabled (core_pattern=${cp_val}; no global hard core 0 or DefaultLimitCORE=0 found)" "boot.coredump_not_restricted" "kernel"
            fi
        fi
    fi

    # CPU vulnerability mitigations and microcode
    if [[ -n "$cmdline" ]]; then
        if grep -qE '(^|[[:space:]])(mitigations=off|nospectre_v1|nospectre_v2|nopti|noibrs|noibpb|mds=off|l1tf=off|tsx_async_abort=off|retbleed=off)([[:space:]]|$)' <<< "$cmdline"; then
            fail "Kernel command line disables CPU vulnerability mitigations" "boot.cpu_mitigations_disabled" "/proc/cmdline" "Remove mitigations=off and related disabling flags from bootloader configuration" "manual" "true"
        fi
    fi
    if [[ -d /sys/devices/system/cpu/vulnerabilities ]]; then
        local vuln_names="" vf vtxt vbase
        for vf in /sys/devices/system/cpu/vulnerabilities/*; do
            [[ -r "$vf" ]] || continue
            IFS= read -r vtxt < "$vf" || true
            if [[ "$vtxt" == Vulnerable* ]]; then
                vbase="${vf##*/}"
                vuln_names+="${vbase},"
            fi
        done
        vuln_names="${vuln_names%,}"
        if [[ -n "$vuln_names" ]]; then
            warn "Unmitigated CPU vulnerability status reported: ${vuln_names}" "boot.cpu_vulnerabilities_unmitigated" "cpu" "Apply kernel/microcode updates and review /sys/devices/system/cpu/vulnerabilities/" "manual" "true"
        else
            pass "No unmitigated CPU vulnerabilities reported under /sys/devices/system/cpu/vulnerabilities" "boot.cpu_vulnerabilities_mitigated" "cpu"
        fi
    fi
    if [[ "$is_container" != "true" && ( "$ARCH_VAL" == "x86_64" || "$ARCH_VAL" == "i686" ) && -r /proc/cpuinfo ]]; then
        local cpu_vendor=""
        cpu_vendor="$(awk -F: '/^vendor_id/ {gsub(/[ \t]/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || true)"
        if [[ "$cpu_vendor" == "GenuineIntel" || "$cpu_vendor" == "AuthenticAMD" ]]; then
            local mc_ok="false"
            if command -v dpkg >/dev/null 2>&1; then
                if dpkg -s intel-microcode >/dev/null 2>&1 || dpkg -s amd64-microcode >/dev/null 2>&1; then
                    mc_ok="true"
                fi
            elif command -v rpm >/dev/null 2>&1; then
                if rpm -q microcode_ctl >/dev/null 2>&1 || rpm -q linux-firmware >/dev/null 2>&1; then
                    mc_ok="true"
                fi
            elif command -v apk >/dev/null 2>&1; then
                if apk info -e intel-ucode >/dev/null 2>&1 || apk info -e amd-ucode >/dev/null 2>&1; then
                    mc_ok="true"
                fi
            fi
            if [[ "$mc_ok" == "true" ]]; then
                pass "CPU microcode package installed (${cpu_vendor})" "boot.microcode_present" "cpu"
            else
                info "No CPU microcode package detected (${cpu_vendor}; hypervisor may manage microcode on VMs)" "boot.microcode_missing" "cpu"
            fi
        fi
    fi
}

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
        local fwd_roles="$1"
        build_sysctl_hardening_conf "$fwd_roles" > /etc/sysctl.d/99-hardening.conf
        chmod 0644 /etc/sysctl.d/99-hardening.conf
        sysctl --system >/dev/null 2>&1 || true
    }

    if [[ -f /etc/sysctl.d/99-hardening.conf ]]; then
        pass "/etc/sysctl.d/99-hardening.conf present"
    elif [[ "$DO_FIX" == "true" ]]; then
        FWD_ROLES="$(detect_forwarding_roles)"
        write_sysctl_hardening "$FWD_ROLES"
        if [[ -n "$FWD_ROLES" ]]; then
            warn "Skipped disabling ip_forward/IPv6 forwarding in /etc/sysctl.d/99-hardening.conf (forwarding role(s) detected: ${FWD_ROLES})" "sysctl.forwarding_preserved" "/etc/sysctl.d/99-hardening.conf"
            pass "Created /etc/sysctl.d/99-hardening.conf (forwarding preserved) and applied sysctl"
        else
            pass "Created /etc/sysctl.d/99-hardening.conf and applied sysctl"
        fi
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
            "net.ipv4.conf.all.accept_redirects=0" \
            "net.ipv4.conf.all.send_redirects=0" \
            "net.ipv4.conf.all.log_martians=1" \
            "net.ipv4.tcp_rfc1337=1" \
            "net.ipv4.icmp_echo_ignore_broadcasts=1" \
            "net.ipv6.conf.all.accept_redirects=0" \
            "net.ipv6.conf.all.accept_source_route=0" \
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
            "kernel.unprivileged_bpf_disabled=1" \
            "kernel.perf_event_paranoid=2" \
            "vm.mmap_min_addr=65536"; do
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
        if [[ -r /proc/sys/kernel/io_uring_disabled ]]; then
            iouring_val="$(read_sysctl_val "kernel.io_uring_disabled")"
            if [[ "$iouring_val" == "0" ]]; then
                info "sysctl kernel.io_uring_disabled=0 (io_uring enabled for all processes; frequent Linux kernel LPE surface, consider setting kernel.io_uring_disabled=2 unless workloads require io_uring)" "sysctl.io_uring_enabled" "/proc/sys/kernel/io_uring_disabled"
            fi
        fi
        has_userns_knob="false"
        if [[ -r /proc/sys/kernel/unprivileged_userns_clone ]]; then
            has_userns_knob="true"
            userns_val="$(read_sysctl_val "kernel.unprivileged_userns_clone")"
            if [[ "$userns_val" == "1" ]]; then
                info "sysctl kernel.unprivileged_userns_clone=1 (unprivileged user namespaces enabled; common local privesc surface, required by rootless containers)" "sysctl.unprivileged_userns_enabled" "/proc/sys/kernel/unprivileged_userns_clone"
            fi
        fi
        if [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]]; then
            has_userns_knob="true"
            aa_userns_val="$(read_sysctl_val "kernel.apparmor_restrict_unprivileged_userns")"
            if [[ "$aa_userns_val" == "1" ]]; then
                pass "sysctl kernel.apparmor_restrict_unprivileged_userns=1 (AppArmor restricts unprivileged user namespaces)" "sysctl.apparmor_userns_restricted" "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
            elif [[ "$aa_userns_val" == "0" ]]; then
                info "sysctl kernel.apparmor_restrict_unprivileged_userns=0 (unprivileged user namespaces unrestricted by AppArmor)" "sysctl.apparmor_userns_unrestricted" "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
            fi
        fi
        if [[ "$has_userns_knob" != "true" && -r /proc/sys/user/max_user_namespaces ]]; then
            max_userns_val="$(read_sysctl_val "user.max_user_namespaces")"
            if [[ "$max_userns_val" =~ ^[0-9]+$ && "$max_userns_val" -gt 0 ]]; then
                info "sysctl user.max_user_namespaces=${max_userns_val} (unprivileged user namespaces enabled; common local privesc surface, required by rootless containers)" "sysctl.user_max_user_namespaces_enabled" "/proc/sys/user/max_user_namespaces"
            fi
        fi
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

    run_boot_at_rest_checks
}
