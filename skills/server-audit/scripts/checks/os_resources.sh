run_os_resources_checks() {
        set_category "os"
        if [[ -f /etc/os-release ]]; then
            info "OS: ${OS_PRETTY} | kernel: ${KERNEL_VER} | arch: ${ARCH_VAL}"
        else
            warn "/etc/os-release missing" "os.release_missing" "/etc/os-release"
        fi

    set_category "crypto"
    if [[ -n "$OPENSSL_VER" ]]; then
        info "OpenSSL: $OPENSSL_VER"
        if [[ "$HAS_OSSL_PQ" == "true" ]]; then
            pass "Host OpenSSL supports hybrid PQ KEM (X25519MLKEM768)"
        else
            info "Host OpenSSL lacks X25519MLKEM768 (requires OpenSSL 3.5+)"
        fi
    fi

    if command -v update-crypto-policies >/dev/null 2>&1; then
        CPOL="$(update-crypto-policies --show 2>/dev/null || true)"
        case "$CPOL" in
            LEGACY*) fail "System crypto policy is $CPOL" ;;
            *:PQ*|*:TEST-PQ*|FUTURE*) pass "System crypto policy: $CPOL" ;;
            *) info "System crypto policy: ${CPOL:-unknown}" ;;
        esac
    fi

    # Pending updates (offline cache check across package managers)
    set_category "updates"
    if command -v apt >/dev/null 2>&1; then
        APT_OUT="$(apt list --upgradable 2>/dev/null || true)"
        UPG_COUNT="$(sed '1d' <<< "$APT_OUT" | grep -c . || true)"
        if [[ "$UPG_COUNT" -eq 0 ]]; then
            pass "apt packages up to date (0 upgradable)"
        else
            warn "$UPG_COUNT upgradable apt package(s) pending"
        fi
    elif command -v dnf >/dev/null 2>&1; then
        DNF_RC=0
        dnf -q check-update --cacheonly >/dev/null 2>&1 || DNF_RC=$?
        if [[ "$DNF_RC" -eq 0 ]]; then
            pass "dnf packages up to date (cached metadata)"
        elif [[ "$DNF_RC" -eq 100 ]]; then
            warn "dnf updates available (run 'dnf check-update' to review)"
        else
            info "dnf offline cache check returned $DNF_RC"
        fi
    elif command -v apk >/dev/null 2>&1; then
        APK_OUT="$(apk version -l '<' 2>/dev/null || true)"
        UPG_COUNT="$(sed '1d' <<< "$APK_OUT" | grep -c . || true)"
        if [[ "$UPG_COUNT" -eq 0 ]]; then
            pass "apk packages up to date (cached index)"
        else
            warn "$UPG_COUNT upgradable apk package(s) pending"
        fi
    fi

    if [[ -f /var/run/reboot-required ]]; then
        warn "System reboot required (/var/run/reboot-required exists)"
    elif command -v needs-restarting >/dev/null 2>&1; then
        NR_RC=0
        needs-restarting -r >/dev/null 2>&1 || NR_RC=$?
        if [[ "$NR_RC" -eq 1 ]]; then
            warn "System reboot required (needs-restarting -r)"
        else
            pass "No reboot required"
        fi
    elif command -v dnf >/dev/null 2>&1; then
        NR_RC=0
        dnf -q needs-restarting -r >/dev/null 2>&1 || NR_RC=$?
        if [[ "$NR_RC" -eq 1 ]]; then
            warn "System reboot required (dnf needs-restarting -r)"
        elif [[ "$NR_RC" -eq 0 ]]; then
            pass "No reboot required"
        elif [[ -d /lib/modules && ! -d "/lib/modules/${KERNEL_VER}" ]]; then
            warn "Running kernel ${KERNEL_VER} modules directory missing under /lib/modules; reboot required"
        else
            pass "No reboot required"
        fi
    elif [[ -d /lib/modules && ! -d "/lib/modules/${KERNEL_VER}" ]]; then
        warn "Running kernel ${KERNEL_VER} modules directory missing under /lib/modules; reboot required"
    else
        pass "No reboot required"
    fi

    # Disk and RAM headroom
    set_category "resources"
    DISK_PCT=""
    DF_ALL_OUT="$(df -PT 2>/dev/null || df -P 2>/dev/null || true)"
    if [[ -n "$DF_ALL_OUT" ]]; then
        DF_HAS_TYPE="false"
        read -r DF_HDR < <(printf '%s\n' "$DF_ALL_OUT") || true
        [[ "$DF_HDR" == *Type* ]] && DF_HAS_TYPE="true"
        _df_first="true"
        while read -r _df_c1 _df_c2 _df_c3 _df_c4 _df_c5 _df_c6 _df_c7; do
            if [[ "$_df_first" == "true" ]]; then
                _df_first="false"
                continue
            fi
            [[ -n "$_df_c1" ]] || continue
            if [[ "$DF_HAS_TYPE" == "true" ]]; then
                _df_type="$_df_c2"
                _df_pct="${_df_c6%\%}"
                _df_mp="$_df_c7"
                if [[ "$_df_mp" == "/" ]]; then
                    DISK_PCT="$_df_pct"
                    continue
                fi
                case "$_df_type" in
                    tmpfs|devtmpfs|squashfs|overlay|proc|sysfs|efivarfs|iso9660|fuse.lxcfs|tracefs|cgroup|cgroup2|autofs|nsfs|debugfs|securityfs|pstore) continue ;;
                esac
            else
                _df_pct="${_df_c5%\%}"
                _df_mp="$_df_c6"
                if [[ "$_df_mp" == "/" ]]; then
                    DISK_PCT="$_df_pct"
                    continue
                fi
            fi
            case "$_df_mp" in
                /snap/*|/var/lib/docker/*|/var/lib/containers/*|/run/*|/dev|/dev/*|/sys/*|/proc/*) continue ;;
            esac
            [[ "$_df_pct" =~ ^[0-9]+$ ]] || continue
            if [[ "$_df_pct" -ge 90 ]]; then
                fail "Filesystem ${_df_mp} at ${_df_pct}% disk usage" "resources.disk_usage_critical" "$_df_mp" "Free disk space or expand ${_df_mp} before services fail" "manual" "true"
            elif [[ "$_df_pct" -ge 80 ]]; then
                warn "Filesystem ${_df_mp} at ${_df_pct}% disk usage" "resources.disk_usage_high" "$_df_mp" "Review disk usage on ${_df_mp} and clean up old logs or artifacts" "manual" "true"
            fi
        done <<< "$DF_ALL_OUT"
    fi
    if [[ "$DISK_PCT" =~ ^[0-9]+$ ]]; then
        if [[ "$DISK_PCT" -ge 90 ]]; then
            fail "Root filesystem at ${DISK_PCT}%"
        elif [[ "$DISK_PCT" -ge 80 ]]; then
            warn "Root filesystem at ${DISK_PCT}%"
        else
            pass "Root filesystem usage healthy (${DISK_PCT}%)"
        fi
    fi

    # Inode usage across local filesystems
    DF_INODE_OUT="$(df -PiT 2>/dev/null || df -Pi 2>/dev/null || true)"
    if [[ -n "$DF_INODE_OUT" ]]; then
        DF_INODE_HAS_TYPE="false"
        read -r DF_INODE_HDR < <(printf '%s\n' "$DF_INODE_OUT") || true
        [[ "$DF_INODE_HDR" == *Type* ]] && DF_INODE_HAS_TYPE="true"
        INODE_BAD=0
        _di_first="true"
        while read -r _di_c1 _di_c2 _di_c3 _di_c4 _di_c5 _di_c6 _di_c7; do
            if [[ "$_di_first" == "true" ]]; then
                _di_first="false"
                continue
            fi
            [[ -n "$_di_c1" ]] || continue
            if [[ "$DF_INODE_HAS_TYPE" == "true" ]]; then
                _di_type="$_di_c2"
                _di_pct="${_di_c6%\%}"
                _di_mp="$_di_c7"
                case "$_di_type" in
                    tmpfs|devtmpfs|squashfs|overlay|proc|sysfs|efivarfs|iso9660|fuse.*|9p|drvfs|nfs|nfs4|cifs|smb3|tracefs|cgroup|cgroup2|autofs|nsfs|debugfs|securityfs|pstore) continue ;;
                esac
            else
                _di_pct="${_di_c5%\%}"
                _di_mp="$_di_c6"
            fi
            case "$_di_mp" in
                /snap/*|/var/lib/docker/*|/var/lib/containers/*|/run/*|/dev|/dev/*|/sys/*|/proc/*) continue ;;
            esac
            [[ "$_di_pct" =~ ^[0-9]+$ && "$_di_pct" -le 100 ]] || continue
            if [[ "$_di_pct" -ge 95 ]]; then
                fail "Filesystem ${_di_mp} at ${_di_pct}% inode usage" "resources.inode_usage_critical" "$_di_mp" "Remove stale small files (sessions/cache/spool) on ${_di_mp}" "manual" "true"
                INODE_BAD=1
            elif [[ "$_di_pct" -ge 85 ]]; then
                warn "Filesystem ${_di_mp} at ${_di_pct}% inode usage" "resources.inode_usage_high" "$_di_mp" "Investigate high small-file count on ${_di_mp}" "manual" "true"
                INODE_BAD=1
            fi
        done <<< "$DF_INODE_OUT"
        if [[ "$INODE_BAD" -eq 0 ]]; then
            pass "Filesystem inode usage healthy across checked mounts" "resources.inode_usage_ok" "filesystems"
        fi
    fi

    RAM_MB=""
    RAM_TOTAL_KB=""
    SWAP_TOTAL_KB=""
    if [[ -r /proc/meminfo ]]; then
        while read -r _mk _mv _mu; do
            case "$_mk" in
                MemTotal:) RAM_TOTAL_KB="$_mv" ;;
                MemAvailable:) RAM_MB="$((_mv / 1024))" ;;
                SwapTotal:) SWAP_TOTAL_KB="$_mv" ;;
            esac
            [[ -n "$RAM_TOTAL_KB" && -n "$RAM_MB" && -n "$SWAP_TOTAL_KB" ]] && break
        done < /proc/meminfo
    fi
    if [[ "$RAM_MB" =~ ^[0-9]+$ ]]; then
        if [[ "$RAM_MB" -lt 128 ]]; then
            warn "Low available RAM (${RAM_MB} MB)"
        else
            pass "Available RAM healthy (${RAM_MB} MB)"
        fi
    fi

    if [[ "$RAM_TOTAL_KB" =~ ^[0-9]+$ && "$SWAP_TOTAL_KB" =~ ^[0-9]+$ ]]; then
        if [[ "$RAM_TOTAL_KB" -le 4194304 && "$SWAP_TOTAL_KB" -eq 0 ]]; then
            RAM_TOTAL_MB=$((RAM_TOTAL_KB / 1024))
            warn "No swap configured on host with <= 4 GiB RAM (${RAM_TOTAL_MB} MB); risk of sudden OOM kills during spikes or package upgrades" "resources.no_swap_low_ram" "memory" "Configure a small swapfile or zram swap to prevent sudden OOM kills" "manual" "true"
        fi
    fi

    # Recent kernel OOM kills
    KLOG_OOM=""
    if command -v journalctl >/dev/null 2>&1; then
        KLOG_OOM="$(journalctl -k --since "7 days ago" --no-pager -g 'Out of memory: Killed process|oom-kill:' 2>/dev/null || true)"
        if [[ -z "$KLOG_OOM" ]] && [[ "$IS_ROOT" == "true" ]] && ! journalctl -k --since "7 days ago" --no-pager -n 1 >/dev/null 2>&1 && command -v dmesg >/dev/null 2>&1; then
            KLOG_OOM="$(dmesg 2>/dev/null | grep -E 'Out of memory: Killed process|oom-kill:' || true)"
        fi
    elif [[ "$IS_ROOT" == "true" ]] && command -v dmesg >/dev/null 2>&1; then
        KLOG_OOM="$(dmesg 2>/dev/null | grep -E 'Out of memory: Killed process|oom-kill:' || true)"
    fi
    if [[ -n "$KLOG_OOM" ]]; then
        OOM_CNT="$(grep -cE 'Out of memory: Killed process|oom-kill:' <<< "$KLOG_OOM" || true)"
        if [[ "$OOM_CNT" =~ ^[0-9]+$ && "$OOM_CNT" -gt 0 ]]; then
            warn "Kernel OOM killer terminated process(es) recently (events=${OOM_CNT}); inspect memory usage, limits, and swap" "resources.recent_oom_kills" "memory" "Review dmesg/journalctl -k for killed services and adjust RAM, swap, or container/service memory limits" "manual" "false"
        fi
    fi

    # Failed systemd units
    set_category "systemd"
    if command -v systemctl >/dev/null 2>&1; then
        FAILED_UNITS="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, - || true)"
        if [[ -z "$FAILED_UNITS" ]]; then
            pass "No failed systemd units"
        else
            fail "Failed systemd units: $FAILED_UNITS"
        fi
    fi
}
