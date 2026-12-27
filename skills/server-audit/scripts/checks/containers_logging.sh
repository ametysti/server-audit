run_containers_logging_checks() {
    # Vinyl Cache / legacy Varnish
    set_category "cache"
    VINYL_VER=""
    if command -v vinyld >/dev/null 2>&1; then
        VINYL_LINE="$(/usr/sbin/vinyld -V 2>&1 | head -n 1 || vinyld -V 2>&1 | head -n 1 || true)"
        VINYL_VER="$(grep -oE '9\.[0-9]+\.[0-9]+' <<< "$VINYL_LINE" | head -n 1 || true)"
        info "Vinyl Cache: ${VINYL_LINE:-unknown}"
        if systemctl is-active --quiet vinyl-cache 2>/dev/null; then
            pass "vinyl-cache service is active"
        else
            warn "vinyl-cache service is not active"
        fi
    fi
    if command -v varnishd >/dev/null 2>&1; then
        warn "Legacy varnishd installed; consider migrating to Vinyl Cache 9 (https://vinyl-cache.org/)"
    fi

    # Containers (Docker and Podman)
    set_category "containers"
    if command -v docker >/dev/null 2>&1 && systemctl is-active --quiet docker 2>/dev/null; then
        info "Docker daemon is active"
        if [[ -f /etc/docker/daemon.json ]] && grep -qE 'tcp://0\.0\.0\.0:2375|tcp://:2375' /etc/docker/daemon.json; then
            fail "Docker daemon exposes unencrypted TCP API (:2375)"
        fi
        if [[ -S /var/run/docker.sock ]]; then
            DK_SOCK_PERM="$(stat -c '%a' /var/run/docker.sock 2>/dev/null || true)"
            if [[ -n "$DK_SOCK_PERM" ]] && [[ "$((8#${DK_SOCK_PERM} & 6))" -ne 0 ]]; then
                fail "/var/run/docker.sock is world-accessible ($DK_SOCK_PERM)"
            fi
        fi
        if [[ -r /etc/group ]]; then
            DOCKER_USERS="$(awk -F: '$1 == "docker" && $4 != "" {print $4}' /etc/group 2>/dev/null | tr ',' '\n' | grep -vx 'root' | paste -sd, - || true)"
            if [[ -n "$DOCKER_USERS" ]]; then
                warn "Non-root user(s) in docker group (equivalent to root access): $DOCKER_USERS"
            fi
        fi
        if command -v ufw >/dev/null 2>&1 && systemctl is-active --quiet ufw 2>/dev/null; then
            warn "Docker and ufw both active; published container ports bypass ufw rules unless bound to 127.0.0.1 or restricted via DOCKER-USER"
        fi
        DK_LOGROT_OK="false"
        if [[ -f /etc/docker/daemon.json && -r /etc/docker/daemon.json ]]; then
            if [[ "$HAS_PYTHON3" == "true" ]]; then
                DK_LOGROT_RES="$(python3 -c '
    import json, sys
    try:
        cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
    except Exception:
        print("false")
        sys.exit(0)
    drv = str(cfg.get("log-driver") or "json-file").lower()
    opts = cfg.get("log-opts") or {}
    if drv != "json-file" or (isinstance(opts, dict) and opts.get("max-size")):
        print("true")
    else:
        print("false")
    ' /etc/docker/daemon.json 2>/dev/null || echo false)"
                [[ "$DK_LOGROT_RES" == "true" ]] && DK_LOGROT_OK="true"
            else
                if grep -q '"max-size"' /etc/docker/daemon.json 2>/dev/null || (grep -q '"log-driver"' /etc/docker/daemon.json 2>/dev/null && ! grep -q '"json-file"' /etc/docker/daemon.json 2>/dev/null); then
                    DK_LOGROT_OK="true"
                fi
            fi
        fi
        if [[ "$DK_LOGROT_OK" != "true" ]]; then
            warn "Docker daemon has no json-file log rotation (max-size) configured in /etc/docker/daemon.json; runaway container logs can fill disk" "containers.docker.no_log_rotation" "/etc/docker/daemon.json" "Configure log-opts max-size and max-file (or switch log-driver to local/journald) in /etc/docker/daemon.json" "manual" "true"
        fi
        DK_NNP_OK="false"
        DK_USERNS_OK="false"
        if [[ -f /etc/docker/daemon.json && -r /etc/docker/daemon.json ]]; then
            if [[ "$HAS_PYTHON3" == "true" ]]; then
                DK_HARDEN_RES="$(python3 -c '
import json, sys
try:
    cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    print("false\tfalse")
    sys.exit(0)
nnp = cfg.get("no-new-privileges") is True
userns = bool(str(cfg.get("userns-remap") or "").strip())
print(("true" if nnp else "false") + "\t" + ("true" if userns else "false"))
' /etc/docker/daemon.json 2>/dev/null || printf 'false\tfalse')"
                IFS=$'\t' read -r DK_NNP_OK DK_USERNS_OK <<< "$DK_HARDEN_RES"
            else
                grep -qE '"no-new-privileges"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json 2>/dev/null && DK_NNP_OK="true"
                grep -qE '"userns-remap"[[:space:]]*:[[:space:]]*"[^"]+"' /etc/docker/daemon.json 2>/dev/null && DK_USERNS_OK="true"
            fi
        fi
        if [[ "$DK_NNP_OK" != "true" ]]; then
            info "Docker daemon does not set no-new-privileges: true in /etc/docker/daemon.json" "containers.docker.no_new_privileges_unset" "/etc/docker/daemon.json"
        fi
        if [[ "$DK_USERNS_OK" != "true" ]]; then
            info "Docker daemon does not set userns-remap in /etc/docker/daemon.json (containers share host UID namespace unless rootless)" "containers.docker.no_userns_remap" "/etc/docker/daemon.json"
        fi
    fi

    if command -v podman >/dev/null 2>&1; then
        info "Podman: $(podman --version 2>/dev/null | head -n 1 || echo unknown)"
        if [[ -f /etc/systemd/system/timers.target.wants/podman-auto-update.timer || -f /usr/lib/systemd/system/podman-auto-update.timer ]]; then
            if systemctl is-enabled --quiet podman-auto-update.timer 2>/dev/null; then
                pass "podman-auto-update.timer enabled"
            fi
        fi
        PM_LOG_LIMIT="false"
        for _pmc in /etc/containers/containers.conf /etc/containers/containers.conf.d/*.conf; do
            [[ -f "$_pmc" && -r "$_pmc" ]] || continue
            if grep -qE '^[[:space:]]*log_size_max[[:space:]]*=' "$_pmc" 2>/dev/null; then
                PM_LOG_LIMIT="true"
            fi
        done
        if [[ "$PM_LOG_LIMIT" != "true" ]]; then
            info "Podman containers.conf does not set log_size_max (consider configuring to bound container log growth)" "containers.podman.no_log_size_limit" "/etc/containers/containers.conf"
        fi
    fi

    # Prometheus node_exporter
    set_category "monitoring"
    NODE_EXP_VER=""
    NODE_EXP_BIN=""
    for _ne_cand in /usr/local/bin/node_exporter /usr/bin/prometheus-node-exporter /usr/bin/node_exporter; do
        if [[ -x "$_ne_cand" ]]; then
            NODE_EXP_BIN="$_ne_cand"
            break
        fi
    done
    if [[ -z "$NODE_EXP_BIN" ]]; then
        NODE_EXP_BIN="$(command -v node_exporter 2>/dev/null || command -v prometheus-node-exporter 2>/dev/null || true)"
    fi
    if [[ -n "$NODE_EXP_BIN" && -x "$NODE_EXP_BIN" ]]; then
        NODE_EXP_LINE="$("$NODE_EXP_BIN" --version 2>&1 | head -n 1 || true)"
        NODE_EXP_VER="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<< "$NODE_EXP_LINE" | head -n 1 || true)"
        info "node_exporter: ${NODE_EXP_VER:-unknown} (${NODE_EXP_BIN})"
        NE_SVC=""
        for _ne_svc_cand in node_exporter prometheus-node-exporter; do
            if [[ -f "/etc/systemd/system/${_ne_svc_cand}.service" || -f "/usr/lib/systemd/system/${_ne_svc_cand}.service" || -f "/lib/systemd/system/${_ne_svc_cand}.service" ]]; then
                NE_SVC="$_ne_svc_cand"
                break
            fi
        done
        if [[ -n "$NE_SVC" ]]; then
            if systemctl is-active --quiet "$NE_SVC" 2>/dev/null; then
                pass "${NE_SVC} service is active"
            else
                warn "${NE_SVC} service is not active"
            fi
            NE_UNIT=""
            for _ne_u in "/etc/systemd/system/${NE_SVC}.service" "/usr/lib/systemd/system/${NE_SVC}.service" "/lib/systemd/system/${NE_SVC}.service"; do
                if [[ -f "$_ne_u" ]]; then
                    NE_UNIT="$_ne_u"
                    break
                fi
            done
            if [[ -n "$NE_UNIT" ]]; then
                NE_UNIT_TXT="$(cat "$NE_UNIT" "/etc/systemd/system/${NE_SVC}.service.d"/*.conf 2>/dev/null || true)"
                if grep -qE '^DynamicUser=true' <<< "$NE_UNIT_TXT" && grep -qE '^ProtectSystem=strict' <<< "$NE_UNIT_TXT"; then
                    pass "${NE_SVC} systemd sandboxing enabled"
                else
                    warn "${NE_SVC} unit missing DynamicUser=true or ProtectSystem=strict"
                fi
            fi
        fi
    fi

    # Automatic security updates and optional timers
    if [[ "$OS_ID" == "debian" || "$OS_ID" == "ubuntu" ]] || command -v apt >/dev/null 2>&1; then
        if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] && dpkg -s unattended-upgrades >/dev/null 2>&1; then
            if grep -qiE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"[1-9][0-9]*"' /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/5*unattended-upgrades* 2>/dev/null; then
                pass "unattended-upgrades installed and enabled"
            else
                warn "unattended-upgrades installed, but APT::Periodic::Unattended-Upgrade is disabled or missing in 20auto-upgrades" "updates.unattended_upgrades_disabled" "/etc/apt/apt.conf.d/20auto-upgrades" "Enable APT::Periodic::Unattended-Upgrade \"1\"; in /etc/apt/apt.conf.d/20auto-upgrades" "manual" "true"
            fi
        else
            warn "unattended-upgrades missing or 20auto-upgrades not configured"
        fi
    elif command -v dnf >/dev/null 2>&1; then
        if systemctl is-enabled --quiet dnf-automatic-install.timer 2>/dev/null || systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
            pass "dnf-automatic timer enabled"
        else
            warn "dnf-automatic timer not enabled"
        fi
    fi

    # Logging, auditd, FIM, time sync, and backup readiness
    set_category "logging_readiness"
    if [[ "$HAS_PYTHON3" == "true" ]]; then
        run_audit_fim_log_check
    else
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then
            if [[ "$IS_ROOT" == "true" ]] && command -v auditctl >/dev/null 2>&1; then
                AUDIT_RULES="$(auditctl -l 2>/dev/null || true)"
                if [[ -z "$AUDIT_RULES" ]] || grep -qi 'No rules' <<< "$AUDIT_RULES"; then
                    warn "auditd is active but has no audit rules loaded"
                else
                    pass "auditd is active with audit rules loaded"
                fi
            else
                pass "auditd is active"
            fi
        else
            info "auditd is not active (kernel audit trail not enabled)"
        fi

        if [[ -f /etc/systemd/journald.conf || -d /etc/systemd/journald.conf.d ]]; then
            J_FILES=()
            [[ -r /etc/systemd/journald.conf ]] && J_FILES+=("/etc/systemd/journald.conf")
            for jf in /etc/systemd/journald.conf.d/*.conf; do
                [[ -r "$jf" ]] && J_FILES+=("$jf")
            done
            J_STORAGE=""
            if [[ "${#J_FILES[@]}" -gt 0 ]]; then
                J_STORAGE="$(grep -hiE '^[[:space:]]*Storage=' "${J_FILES[@]}" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' || true)"
            fi
            if [[ "$J_STORAGE" == "volatile" ]]; then
                warn "systemd-journald Storage=volatile (logs lost on reboot)"
            elif [[ "$J_STORAGE" == "persistent" || -d /var/log/journal ]]; then
                pass "systemd-journald persistent log storage enabled"
            else
                warn "systemd-journald persistent storage not enabled (/var/log/journal missing)"
            fi
        fi

        FIM_FOUND=()
        for fim_tool in aide wazuh-agent ossec-hids tripwire samhain; do
            if command -v "$fim_tool" >/dev/null 2>&1 || (command -v systemctl >/dev/null 2>&1 && (systemctl is-active --quiet "$fim_tool" 2>/dev/null || systemctl is-enabled --quiet "${fim_tool}.timer" 2>/dev/null || systemctl is-enabled --quiet "dailyaidecheck.timer" 2>/dev/null)); then
                FIM_FOUND+=("$fim_tool")
            fi
        done
        if [[ "${#FIM_FOUND[@]}" -gt 0 ]]; then
            pass "FIM tool detected: ${FIM_FOUND[*]}"
        else
            info "No file integrity monitoring tool detected (aide/wazuh/tripwire)"
        fi
    fi

    LOG_SHIPPERS=()
    if command -v systemctl >/dev/null 2>&1; then
        for ls_svc in rsyslog vector promtail alloy fluent-bit; do
            if systemctl is-active --quiet "$ls_svc" 2>/dev/null; then
                LOG_SHIPPERS+=("$ls_svc")
            fi
        done
    fi
    if [[ "${#LOG_SHIPPERS[@]}" -gt 0 ]]; then
        info "Active log forwarder/shipper(s): ${LOG_SHIPPERS[*]}"
    fi

    NTP_OK="false"
    if command -v timedatectl >/dev/null 2>&1; then
        NTP_VAL="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
        if [[ "$NTP_VAL" == "yes" ]]; then
            NTP_OK="true"
            pass "System clock NTP synchronized"
        fi
    fi
    if [[ "$NTP_OK" == "false" ]] && command -v systemctl >/dev/null 2>&1; then
        for ntp_svc in chronyd chrony systemd-timesyncd ntpd; do
            if systemctl is-active --quiet "$ntp_svc" 2>/dev/null; then
                NTP_OK="true"
                pass "Time synchronization daemon is active ($ntp_svc)"
                break
            fi
        done
    fi
    if [[ "$NTP_OK" == "false" ]]; then
        warn "No active NTP time synchronization detected (breaks TLS validation and forensic timestamps)"
    fi

    BACKUP_TOOLS=()
    for bt in restic borg kopia barman wal-g duplicity; do
        command -v "$bt" >/dev/null 2>&1 && BACKUP_TOOLS+=("$bt")
    done
    BACKUP_TIMERS=""
    BACKUP_FAILED=""
    if command -v systemctl >/dev/null 2>&1; then
        BACKUP_TIMERS="$(systemctl list-unit-files --type=timer --state=enabled --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia|barman|wal-g)' | paste -sd, - || true)"
        BACKUP_FAILED="$(systemctl --failed --type=service --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia|barman|wal-g)' | paste -sd, - || true)"
    fi
    if [[ -n "$BACKUP_FAILED" ]]; then
        fail "Backup service unit is in failed state: $BACKUP_FAILED"
    elif [[ -n "$BACKUP_TIMERS" ]]; then
        pass "Backup timer(s) enabled: $BACKUP_TIMERS"
    elif [[ "${#BACKUP_TOOLS[@]}" -gt 0 ]]; then
        info "Backup tool(s) installed (verify schedule and restore tests): ${BACKUP_TOOLS[*]}"
    else
        info "No local backup agent or timer detected (backup status unknown)"
    fi

    # Oversized non-journal log files (uses allocated 512-byte blocks to ignore sparse files like lastlog)
    if [[ -d /var/log ]]; then
        BIG_LOGS=""
        BIG_LOG_COUNT=0
        while IFS= read -r _lf; do
            [[ -f "$_lf" ]] || continue
            _blks="$(stat -c '%b' "$_lf" 2>/dev/null || echo 0)"
            [[ "$_blks" =~ ^[0-9]+$ ]] || continue
            if [[ "$_blks" -ge 1024000 ]]; then
                BIG_LOG_COUNT=$((BIG_LOG_COUNT + 1))
                if [[ "$BIG_LOG_COUNT" -le 5 ]]; then
                    _mib=$(( (_blks * 512) / 1048576 ))
                    BIG_LOGS+="${_lf}(${_mib}MiB), "
                fi
            fi
        done < <(find /var/log -xdev -path '/var/log/journal' -prune -o -type f -size +499M -print 2>/dev/null || true)
        if [[ "$BIG_LOG_COUNT" -gt 0 ]]; then
            BIG_LOGS="${BIG_LOGS%, }"
            warn "Oversized log file(s) (>=500 MiB allocated) in /var/log (count=${BIG_LOG_COUNT}): ${BIG_LOGS}" "logging_readiness.oversized_log_files" "/var/log" "Configure logrotate and rotate or truncate oversized log files safely" "manual" "true"
        fi

        HAS_LOGROTATE="false"
        if command -v logrotate >/dev/null 2>&1 || [[ -f /etc/cron.daily/logrotate ]]; then
            HAS_LOGROTATE="true"
        elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet logrotate.timer 2>/dev/null; then
            HAS_LOGROTATE="true"
        fi
        if [[ "$HAS_LOGROTATE" != "true" ]]; then
            warn "logrotate is not installed or scheduled; unmanaged logs under /var/log may fill disk" "logging_readiness.no_logrotate" "/var/log" "Install and enable logrotate or manage log rotation via journald/shipping" "manual" "true"
        fi
    fi

    # Databases and data stores
    if [[ "$SKIP_DB" != "true" ]]; then
        run_db_audits
    fi

    # Container and structured service discovery
    discover_service_inventory

    # Backup evidence, rollback readiness, and operational recoverability (P2, P4, P11)
    if [[ "$HAS_PYTHON3" == "true" ]]; then
        run_backup_rollback_check
    fi

    # Optional CVE check via OSV (IPv6-native, distro-aware, context-joined)
    if [[ "$CHECK_CVES" == "true" ]]; then
        set_category "cve"
        if [[ "$HAS_PYTHON3" == "true" ]]; then
            run_cve_audit
        else
            warn "python3 required for --check-cves" "cve.missing_python3" "cve"
            record_partial "cve" "missing_tool" "python3 not installed"
        fi
    fi

    # Optional upstream version checks (official origins only)
    if [[ "$CHECK_UPSTREAM" == "true" ]]; then
        set_category "upstream"
        if [[ "$HAS_PYTHON3" == "true" ]]; then
            run_upstream_audit
        elif ! command -v curl >/dev/null 2>&1; then
            warn "curl missing; cannot run --check-upstream" "upstream.missing_curl" "upstream"
            record_skipped "upstream_checks" "curl not installed"
            record_partial "upstream" "missing_tool" "curl not installed"
        else
            if [[ -n "$HAPROXY_VER" ]]; then
                HAP_BRANCH="${HAPROXY_VER%.*}"
                HAP_HTML="$(curl -fsSL --max-time 15 "https://www.haproxy.org/" 2>/dev/null | sed 's/<[^>]*>/ /g' | tr -s '[:space:]' ' ' || true)"
                if [[ -n "$HAP_HTML" ]]; then
                    HAP_LATEST_IN_BRANCH="$(grep -oE "${HAP_BRANCH} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{4}-Q[1-4] \\((LTS|stable)\\) ${HAP_BRANCH}\\.[0-9]+" <<< "$HAP_HTML" | awk '{print $NF}' | head -n 1 || true)"
                    if [[ -n "$HAP_LATEST_IN_BRANCH" ]]; then
                        if [[ "$HAPROXY_VER" == "$HAP_LATEST_IN_BRANCH" ]]; then
                            pass "HAProxy $HAPROXY_VER is the latest patch in branch $HAP_BRANCH" "upstream.haproxy_current" "haproxy"
                        else
                            warn "HAProxy $HAPROXY_VER behind latest $HAP_BRANCH patch ($HAP_LATEST_IN_BRANCH)" "upstream.haproxy_outdated" "haproxy"
                        fi
                    else
                        info "Could not determine latest patch for HAProxy branch $HAP_BRANCH" "upstream.haproxy_unknown" "haproxy"
                        record_partial "upstream" "parse_failed" "could not parse latest patch for HAProxy branch $HAP_BRANCH"
                    fi
                    HAP_NEWEST_LTS="$(grep -oE '[0-9]+\.[0-9]+ [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{4}-Q[1-4] \(LTS\) [0-9]+\.[0-9]+\.[0-9]+' <<< "$HAP_HTML" | awk '{print $NF}' | sort -V | tail -n 1 || true)"
                    if [[ -n "$HAP_NEWEST_LTS" && "${HAP_NEWEST_LTS%.*}" != "$HAP_BRANCH" ]]; then
                        info "Newer HAProxy LTS branch available upstream: $HAP_NEWEST_LTS (branch upgrade is manual)" "upstream.haproxy_new_lts" "haproxy"
                    fi
                else
                    warn "Failed to fetch https://www.haproxy.org/ (may time out on IPv6-only hosts)" "upstream.haproxy_fetch_failed" "haproxy"
                    record_partial "upstream" "fetch_failed" "https://www.haproxy.org/"
                fi
            fi

            if [[ -n "$VINYL_VER" ]]; then
                VINYL_LATEST="$(curl -fsSL --max-time 15 "https://vinyl-cache.org/releases/index.html" 2>/dev/null | grep -oE 'vinyl-cache-9\.[0-9]+\.[0-9]+\.tgz' | sed -E 's/^vinyl-cache-|\.tgz$//g' | sort -V | tail -n 1 || true)"
                if [[ -n "$VINYL_LATEST" ]]; then
                    if [[ "$VINYL_VER" == "$VINYL_LATEST" ]]; then
                        pass "Vinyl Cache $VINYL_VER is the latest stable 9.x release" "upstream.vinyl_current" "vinyl-cache"
                    else
                        warn "Vinyl Cache $VINYL_VER behind latest stable ($VINYL_LATEST)" "upstream.vinyl_outdated" "vinyl-cache"
                    fi
                else
                    warn "Failed to fetch https://vinyl-cache.org/releases/index.html" "upstream.vinyl_fetch_failed" "vinyl-cache"
                    record_partial "upstream" "fetch_failed" "https://vinyl-cache.org/releases/index.html"
                fi
            fi

            if [[ -n "$NODE_EXP_VER" ]]; then
                NE_LATEST="$(curl -fsSL --max-time 15 "https://api.github.com/repos/prometheus/node_exporter/releases/latest" 2>/dev/null | grep -oE '"tag_name": *"v?[0-9]+\.[0-9]+\.[0-9]+"' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
                if [[ -n "$NE_LATEST" ]]; then
                    if [[ "$NODE_EXP_VER" == "$NE_LATEST" ]]; then
                        pass "node_exporter $NODE_EXP_VER is up to date" "upstream.node_exporter_current" "node_exporter"
                    else
                        warn "node_exporter $NODE_EXP_VER behind latest ($NE_LATEST)" "upstream.node_exporter_outdated" "node_exporter"
                    fi
                else
                    warn "Failed to fetch latest node_exporter release" "upstream.node_exporter_fetch_failed" "node_exporter"
                    record_partial "upstream" "fetch_failed" "https://api.github.com/repos/prometheus/node_exporter/releases/latest"
                fi
            fi
        fi
    fi
}
