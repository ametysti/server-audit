import argparse
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

AUDIT_RULE_AREAS = [
    ("identity_files", ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow")),
    ("sudoers", ("/etc/sudoers", "/etc/sudoers.d")),
    ("ssh_config_keys", ("/etc/ssh", "authorized_keys")),
    ("systemd_units", ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")),
    ("cron_timers", ("/etc/cron", "/var/spool/cron")),
    ("proxy_firewall", ("/etc/nftables", "/etc/ufw", "/etc/firewalld", "/etc/haproxy", "/etc/nginx", "/etc/caddy", "/etc/traefik", "/etc/apache2", "/etc/httpd")),
    ("sysctl", ("/etc/sysctl",)),
    ("vpn_overlay", ("/etc/tailscale", "/etc/wireguard", "/var/lib/tailscale", "/etc/default/tailscaled")),
    ("deploy_defs", ("/etc/containers/systemd", "/srv", "/opt", "docker-compose", "compose.y")),
    ("custom_binaries", ("/usr/local/bin", "/usr/local/sbin")),
    ("backup_audit_config", ("/etc/audit", "/etc/aide", "/etc/restic", "/etc/borg")),
    ("audit_script", ("audit.sh",)),
]

FIM_REQUIRED_AREAS = [
    ("identity_files", ("/etc/passwd", "/etc/shadow", "/etc/group")),
    ("sudoers", ("/etc/sudoers",)),
    ("ssh_config", ("/etc/ssh",)),
    ("systemd_units", ("/etc/systemd/system",)),
    ("cron_files", ("/etc/cron",)),
    ("proxy_firewall", ("/etc/nftables", "/etc/haproxy", "/etc/nginx", "/etc/caddy")),
    ("custom_binaries", ("/usr/local/bin", "/usr/local/sbin")),
    ("backup_audit_config", ("/etc/audit", "/etc/aide")),
    ("audit_script", ("audit.sh",)),
]


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def rpath(root, abs_path):
    return os.path.join(root, abs_path.lstrip("/"))


def run_cmd(cmd, timeout=8):
    try:
        r = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
        return r.returncode, r.stdout or ""
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return 127, ""


def parse_kv_conf(text):
    cfg = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip().lower()] = v.strip().lower()
    return cfg


def check_auditd(root, mock_cmds, is_root, add_finding, add_partial):
    audit_conf_path = rpath(root, "/etc/audit/auditd.conf")
    rules_text = ""
    rules_source = "none"

    active = None
    installed = False
    status_text = ""
    rules_live = ""

    if mock_cmds is not None:
        active = bool(mock_cmds.get("auditd_active", False))
        installed = bool(mock_cmds.get("auditd_installed", active))
        status_text = str(mock_cmds.get("auditctl_s", ""))
        rules_live = str(mock_cmds.get("auditctl_l", ""))
    elif root == "/":
        installed = shutil.which("auditd") is not None or shutil.which("auditctl") is not None or os.path.isfile(audit_conf_path)
        if shutil.which("systemctl"):
            rc, _ = run_cmd(["systemctl", "is-active", "--quiet", "auditd"])
            active = (rc == 0)
        elif shutil.which("rc-service"):
            rc, out = run_cmd(["rc-service", "auditd", "status"])
            active = (rc == 0 and bool(re.search(r"\b(started|running)\b", out, re.I)))
        if is_root and shutil.which("auditctl"):
            rc_s, out_s = run_cmd(["auditctl", "-s"])
            if rc_s == 0:
                status_text = out_s
            rc_l, out_l = run_cmd(["auditctl", "-l"])
            if rc_l == 0:
                rules_live = out_l
    else:
        installed = os.path.isfile(audit_conf_path) or os.path.isdir(rpath(root, "/etc/audit/rules.d"))
        active = installed

    if rules_live and "no rules" not in rules_live.lower():
        rules_text = rules_live
        rules_source = "live_auditctl"
    else:
        parts = []
        rd = rpath(root, "/etc/audit/rules.d")
        if os.path.isdir(rd) and os.access(rd, os.R_OK):
            for fn in sorted(os.listdir(rd)):
                if fn.endswith(".rules"):
                    parts.append(read_text(os.path.join(rd, fn), 65536))
        ar = rpath(root, "/etc/audit/audit.rules")
        if os.path.isfile(ar) and os.access(ar, os.R_OK):
            parts.append(read_text(ar, 65536))
        if parts:
            rules_text = "\n".join(parts)
            rules_source = "rules_files"

    meta = {
        "installed": installed,
        "active": bool(active),
        "rules_source": rules_source,
        "missing_rule_areas": [],
        "lost_events": None,
        "backlog": None,
        "backlog_limit": None,
        "immutable_mode": False,
    }

    if not installed and not active:
        add_finding(
            "INFO",
            "logging.auditd.inactive",
            "auditd",
            "auditd is not installed or active (kernel audit trail not enabled)",
            recommendation="Consider installing and configuring auditd with targeted rules for sensitive paths and privileged commands",
            approval_required=False,
        )
        return "unverified", meta

    if not active:
        add_finding(
            "WARN",
            "logging.auditd.inactive",
            "auditd",
            "auditd is installed but not active",
            recommendation="Verify auditd service status and enable/start after reviewing audit rules and disk limits",
        )

    # Parse auditctl -s
    enabled_val = None
    if status_text:
        for line in status_text.splitlines():
            parts = line.strip().split()
            if len(parts) == 2:
                k, v = parts[0].lower(), parts[1]
                if v.isdigit():
                    if k == "enabled":
                        enabled_val = int(v)
                    elif k == "lost":
                        meta["lost_events"] = int(v)
                    elif k == "backlog":
                        meta["backlog"] = int(v)
                    elif k == "backlog_limit":
                        meta["backlog_limit"] = int(v)
        if meta["lost_events"] is not None and meta["lost_events"] > 0:
            add_finding(
                "WARN",
                "logging.auditd.lost_events",
                "auditd",
                f"auditd reports lost kernel audit events (lost={meta['lost_events']})",
                evidence=f"lost={meta['lost_events']}",
                recommendation="Increase auditd backlog buffer (-b) and review noisy rules",
            )
        if meta["backlog"] is not None and meta["backlog_limit"] and meta["backlog_limit"] > 0:
            pct = (meta["backlog"] * 100) // meta["backlog_limit"]
            if pct >= 80:
                add_finding(
                    "WARN",
                    "logging.auditd.high_backlog",
                    "auditd",
                    f"auditd backlog is high ({meta['backlog']}/{meta['backlog_limit']}, {pct}%)",
                    evidence=f"backlog={meta['backlog']},backlog_limit={meta['backlog_limit']}",
                    recommendation="Increase backlog_limit and investigate event volume spikes",
                )
        if enabled_val == 2:
            meta["immutable_mode"] = True

    if re.search(r"^\s*-e\s+2\b", rules_text, re.M):
        meta["immutable_mode"] = True

    add_finding(
        "INFO",
        "logging.auditd.immutable_mode_status",
        "auditd",
        f"auditd immutable mode (-e 2) is {'enabled' if meta['immutable_mode'] else 'not enabled'} (operator decision; enabling requires a reboot for future rule changes)",
        approval_required=False,
    )

    if not rules_text.strip() or "no rules" in rules_text.lower():
        if active:
            add_finding(
                "WARN",
                "logging.auditd.no_rules",
                "auditd",
                "auditd is active but has no audit rules loaded or readable",
                recommendation="Configure audit rules covering identity, sudoers, SSH, systemd, cron, firewall/proxy, and privileged exec",
            )
        else:
            add_partial("auditd", "no_rules_readable", "No audit rules loaded or readable")
    else:
        non_comment = "\n".join(
            ln for ln in rules_text.splitlines() if ln.strip() and not ln.strip().startswith("#")
        )
        missing_areas = []
        for area, tokens in AUDIT_RULE_AREAS:
            if not any(tok in non_comment for tok in tokens):
                missing_areas.append(area)
        meta["missing_rule_areas"] = missing_areas
        if missing_areas:
            add_finding(
                "WARN" if active else "INFO",
                "logging.auditd.missing_rule_coverage",
                "auditd",
                f"auditd rules omit {len(missing_areas)} recommended coverage area(s): {', '.join(missing_areas)}",
                evidence="missing=" + ",".join(missing_areas),
                recommendation="Review and add targeted watch/syscall rules for missing areas (avoid overly noisy rules)",
            )
        has_priv_exec = bool(
            re.search(r"execve", non_comment)
            and re.search(r"(auid>=1000|auid!=4294967295|auid!=-1|euid=0)", non_comment)
        )
        if not has_priv_exec:
            add_finding(
                "WARN" if active else "INFO",
                "logging.auditd.no_priv_exec_tracking",
                "auditd",
                "auditd rules do not appear to record privileged command execution with original user (auid)",
                recommendation="Add execve rules matching euid=0 and auid>=1000 (excluding unset auid) where platform supports it",
            )

    # auditd.conf disk/rotation/failure safety
    if os.path.isfile(audit_conf_path) and os.access(audit_conf_path, os.R_OK):
        acfg = parse_kv_conf(read_text(audit_conf_path))
        meta["disk_full_action"] = acfg.get("disk_full_action", "unknown")
        meta["disk_error_action"] = acfg.get("disk_error_action", "unknown")
        meta["max_log_file"] = acfg.get("max_log_file", "unknown")
        meta["num_logs"] = acfg.get("num_logs", "unknown")
        halts = []
        silent = []
        for key in ("space_left_action", "admin_space_left_action", "disk_full_action", "disk_error_action"):
            val = acfg.get(key, "")
            if val in ("halt", "single"):
                halts.append(f"{key}={val}")
            elif val == "ignore":
                silent.append(f"{key}={val}")
        if halts:
            add_finding(
                "WARN",
                "logging.auditd.disk_full_halts_host",
                "/etc/audit/auditd.conf",
                f"auditd.conf can halt or drop host to single-user mode on disk/error events ({', '.join(halts)})",
                recommendation="Verify this availability tradeoff is intentional; consider rotate/syslog/email actions with monitoring",
            )
        if silent:
            add_finding(
                "WARN",
                "logging.auditd.silent_event_loss",
                "/etc/audit/auditd.conf",
                f"auditd.conf silently ignores disk/error events ({', '.join(silent)})",
                recommendation="Replace ignore with rotate/suspend/syslog + alerting so audit loss is visible",
            )
    elif installed:
        add_partial("auditd", "config_unreadable", "/etc/audit/auditd.conf is unreadable")

    # Audit log readability and volume
    audit_log_dir = rpath(root, "/var/log/audit")
    audit_log = os.path.join(audit_log_dir, "audit.log")
    if os.path.isdir(audit_log_dir):
        if not os.access(audit_log_dir, os.R_OK | os.X_OK):
            add_finding(
                "WARN",
                "logging.auditd.unreadable_log",
                "/var/log/audit",
                "Audit log directory /var/log/audit is unreadable in current context",
                recommendation="Run as root to inspect audit log readability and volume",
            )
            add_partial("auditd", "requires_root", "/var/log/audit unreadable")
        else:
            total_bytes = 0
            for fn in os.listdir(audit_log_dir):
                fp = os.path.join(audit_log_dir, fn)
                if os.path.isfile(fp):
                    try:
                        total_bytes += os.stat(fp).st_size
                    except OSError:
                        pass
            if os.path.isfile(audit_log) and not os.access(audit_log, os.R_OK):
                add_finding(
                    "WARN",
                    "logging.auditd.unreadable_log",
                    "/var/log/audit/audit.log",
                    "audit.log is unreadable in current context",
                )
            total_mib = total_bytes // (1024 * 1024)
            meta["audit_log_volume_mib"] = total_mib
            if total_mib >= 500:
                add_finding(
                    "WARN",
                    "logging.auditd.excessive_volume",
                    "/var/log/audit",
                    f"Audit log volume is high ({total_mib} MiB in /var/log/audit)",
                    evidence=f"volume_mib={total_mib}",
                    recommendation="Check max_log_file/num_logs rotation settings and tune overly noisy audit rules",
                )

    cov_status = "verified" if (active and rules_source != "none" and not meta["missing_rule_areas"]) else "partial"
    return cov_status, meta


def check_fim(root, mock_cmds, is_root, add_finding, add_partial):
    fim_tools = []
    if mock_cmds is not None:
        fim_tools = list(mock_cmds.get("fim_tools") or [])
    else:
        for t in ("aide", "wazuh-agent", "ossec-hids", "tripwire", "samhain"):
            if shutil.which(t):
                fim_tools.append(t)
        if os.path.isfile(rpath(root, "/etc/aide/aide.conf")) or os.path.isfile(rpath(root, "/etc/aide.conf")):
            if "aide" not in fim_tools:
                fim_tools.append("aide")

    meta = {
        "tools": sorted(set(fim_tools)),
        "watched_entries_count": 0,
        "missing_watched_areas": [],
        "baseline_path": "unknown",
        "baseline_age_days": None,
        "mismatches": None,
    }

    if not fim_tools:
        add_finding(
            "INFO",
            "fim.not_installed",
            "fim",
            "No file integrity monitoring tool detected (aide/wazuh-agent/tripwire/samhain)",
            recommendation="Consider deploying AIDE or Wazuh with a protected off-host or read-only baseline",
            approval_required=False,
        )
        return "unverified", meta

    # Collect FIM config text
    cfg_parts = []
    for rel in ("/etc/aide/aide.conf", "/etc/aide.conf", "/var/ossec/etc/ossec.conf", "/etc/tripwire/twpol.txt"):
        fp = rpath(root, rel)
        if os.path.isfile(fp) and os.access(fp, os.R_OK):
            cfg_parts.append(read_text(fp, 131072))
    aide_d = rpath(root, "/etc/aide/aide.conf.d")
    if os.path.isdir(aide_d) and os.access(aide_d, os.R_OK):
        for fn in sorted(os.listdir(aide_d)):
            fp = os.path.join(aide_d, fn)
            if os.path.isfile(fp) and os.access(fp, os.R_OK):
                cfg_parts.append(read_text(fp, 32768))
    cfg_txt = "\n".join(cfg_parts)
    if cfg_txt:
        watched_lines = [
            ln.strip() for ln in cfg_txt.splitlines()
            if ln.strip() and not ln.strip().startswith(("#", "@@", "!", "database", "gzip_dbout"))
            and (ln.strip().startswith("/") or "<directories" in ln.strip())
        ]
        meta["watched_entries_count"] = len(watched_lines)
        missing = []
        for area, tokens in FIM_REQUIRED_AREAS:
            if not any(tok in cfg_txt for tok in tokens):
                missing.append(area)
        meta["missing_watched_areas"] = missing
        if missing:
            add_finding(
                "WARN",
                "fim.missing_watched_paths",
                "fim",
                f"FIM configuration appears to omit {len(missing)} important path area(s): {', '.join(missing)}",
                evidence="missing=" + ",".join(missing),
                recommendation="Include missing sensitive config, unit, binary, and audit.sh paths in FIM policy",
            )
    else:
        add_partial("fim", "config_unreadable", "FIM tool detected but policy config is unreadable")

    # Inspect baseline file age and permissions
    baseline_cands = [
        "/var/lib/aide/aide.db",
        "/var/lib/aide/aide.db.gz",
        "/var/lib/aide/aide.db.new",
    ]
    tw_dir = rpath(root, "/var/lib/tripwire")
    if os.path.isdir(tw_dir) and os.access(tw_dir, os.R_OK):
        for fn in sorted(os.listdir(tw_dir)):
            if fn.endswith(".twd"):
                baseline_cands.append(f"/var/lib/tripwire/{fn}")

    baseline_found = None
    for rel in baseline_cands:
        fp = rpath(root, rel)
        if os.path.isfile(fp):
            baseline_found = (rel, fp)
            break

    if not baseline_found:
        if "aide" in fim_tools or "tripwire" in fim_tools:
            add_finding(
                "WARN",
                "fim.baseline_missing",
                "fim",
                "FIM tool is installed but no baseline database was found",
                recommendation="Initialize the FIM baseline after verifying host integrity; never overwrite mismatches blindly",
            )
    else:
        rel, fp = baseline_found
        meta["baseline_path"] = rel
        try:
            st = os.stat(fp)
            age_days = max(0, int((time.time() - st.st_mtime) // 86400))
            meta["baseline_age_days"] = age_days
            mode = stat.S_IMODE(st.st_mode)
            owner_ok = (root != "/" or st.st_uid == 0)
            if not owner_ok and st.st_uid < 1000:
                try:
                    owner_name = pwd.getpwuid(st.st_uid).pw_name
                    if owner_name in ("_aide", "aide", "ossec", "wazuh"):
                        owner_ok = True
                except KeyError:
                    pass
            if (not owner_ok) or (mode & 0o027) != 0:
                add_finding(
                    "FAIL" if (mode & 0o002) != 0 else "WARN",
                    "fim.baseline_weak_perms",
                    rel,
                    f"FIM baseline {rel} has overly permissive mode ({oct(mode)}) or non-root owner; ordinary users could read or tamper with baseline",
                    evidence=f"mode={oct(mode)}",
                    recommendation="Restrict baseline ownership to root or dedicated FIM system user (_aide/aide/wazuh) and mode 0600 (or store off-host/read-only)",
                )
            if age_days > 90:
                add_finding(
                    "WARN",
                    "fim.baseline_stale",
                    rel,
                    f"FIM baseline {rel} is {age_days} days old (>90 days)",
                    evidence=f"age_days={age_days}",
                    recommendation="Review unexplained changes and update baseline only with operator approval and a recorded reason",
                )
        except OSError:
            add_partial("fim", "baseline_stat_failed", f"Could not stat {rel}")

    # Parse latest AIDE log summary if present and readable (never dump raw logs)
    aide_log = rpath(root, "/var/log/aide/aide.log")
    if os.path.isfile(aide_log) and os.access(aide_log, os.R_OK):
        ltxt = read_text(aide_log, 131072)
        added = removed = changed = 0
        m_a = re.search(r"Added entries:\s*(\d+)", ltxt)
        m_r = re.search(r"Removed entries:\s*(\d+)", ltxt)
        m_c = re.search(r"Changed entries:\s*(\d+)", ltxt)
        if m_a:
            added = int(m_a.group(1))
        if m_r:
            removed = int(m_r.group(1))
        if m_c:
            changed = int(m_c.group(1))
        perm_chg = len(re.findall(r"(?i)\b(perm|uid|gid|owner|mode)\b.*:", ltxt))
        hash_chg = len(re.findall(r"(?i)\b(sha256|sha512|md5|hash)\b.*:", ltxt))
        if added or removed or changed:
            meta["mismatches"] = {
                "added": added,
                "removed": removed,
                "changed": changed,
                "perm_owner_indicators": perm_chg,
                "hash_indicators": hash_chg,
            }
            corr_note = ""
            if root == "/" and is_root and shutil.which("ausearch"):
                rc_au, _ = run_cmd(["ausearch", "-ts", "today", "-m", "PATH"], timeout=5)
                if rc_au == 0:
                    corr_note = " (auditd events available for metadata correlation via ausearch; never auto-updating baseline)"
            add_finding(
                "WARN",
                "fim.mismatches_detected",
                "/var/log/aide/aide.log",
                f"FIM log reports mismatches: added={added}, removed={removed}, changed={changed}, perm_owner={perm_chg}, hash={hash_chg}{corr_note}",
                recommendation="Distinguish approved changes from unexplained mismatches; never auto-update the baseline",
            )

    cov_status = "verified" if (baseline_found and not meta["missing_watched_areas"] and meta["mismatches"] is None) else "partial"
    return cov_status, meta


def check_journald_and_alerting(root, add_finding):
    j_files = []
    jf_main = rpath(root, "/etc/systemd/journald.conf")
    if os.path.isfile(jf_main) and os.access(jf_main, os.R_OK):
        j_files.append(jf_main)
    jd_dir = rpath(root, "/etc/systemd/journald.conf.d")
    if os.path.isdir(jd_dir) and os.access(jd_dir, os.R_OK):
        for fn in sorted(os.listdir(jd_dir)):
            if fn.endswith(".conf"):
                fp = os.path.join(jd_dir, fn)
                if os.path.isfile(fp) and os.access(fp, os.R_OK):
                    j_files.append(fp)

    j_cfg = {}
    for fp in j_files:
        j_cfg.update(parse_kv_conf(read_text(fp, 32768)))

    if j_files:
        storage = j_cfg.get("storage", "")
        max_use = j_cfg.get("systemmaxuse", "")
        max_ret = j_cfg.get("maxretentionsec", "")
        seal = j_cfg.get("seal", "")
        fwd_syslog = j_cfg.get("forwardtosyslog", "")
        if storage == "volatile":
            add_finding(
                "WARN",
                "logging.journald.volatile_storage",
                "/etc/systemd/journald.conf",
                "systemd-journald Storage=volatile (logs lost on reboot)",
                recommendation="Set Storage=persistent and configure SystemMaxUse/MaxRetentionSec",
            )
        if not max_use and not max_ret:
            add_finding(
                "WARN",
                "logging.journald.no_size_retention_limit",
                "/etc/systemd/journald.conf",
                "systemd-journald sets neither SystemMaxUse nor MaxRetentionSec",
                recommendation="Set explicit SystemMaxUse (for example 500M) and MaxRetentionSec in journald.conf.d",
            )
        if seal == "yes":
            add_finding(
                "INFO",
                "logging.journald.fss_enabled",
                "/etc/systemd/journald.conf",
                "systemd-journald Forward Secure Sealing (Seal=yes) is enabled",
                approval_required=False,
            )
        if fwd_syslog == "yes":
            add_finding(
                "INFO",
                "logging.journald.forward_syslog",
                "/etc/systemd/journald.conf",
                "systemd-journald ForwardToSyslog=yes is enabled",
                approval_required=False,
            )

    # Alert delivery indicators (metadata only, never claiming rootkit absence)
    alert_indicators = []
    if root == "/":
        for bin_cand in ("alertmanager", "monit", "sendmail", "postfix", "msmtp"):
            if shutil.which(bin_cand):
                alert_indicators.append(bin_cand)
    unit_dir = rpath(root, "/etc/systemd/system")
    if os.path.isdir(unit_dir) and os.access(unit_dir, os.R_OK):
        for fn in sorted(os.listdir(unit_dir)):
            if fn.endswith(".service"):
                txt = read_text(os.path.join(unit_dir, fn), 16384)
                if re.search(r"^\s*OnFailure\s*=", txt, re.M):
                    alert_indicators.append(f"OnFailure:{fn}")
                    if len(alert_indicators) >= 8:
                        break
    if not alert_indicators:
        add_finding(
            "INFO",
            "logging.alert_path_unverified",
            "alerting",
            "No operator-visible alert path verified for auth failures, sudo use, service crashes, backup failures, scheduler failures, or FIM mismatches (lightweight indicators never prove absence of a rootkit)",
            recommendation="Configure and test alert delivery (mail/webhook/alertmanager/OnFailure units) and verify alerts arrive",
            approval_required=False,
        )
    return {
        "journald_max_use": j_cfg.get("systemmaxuse", "unset"),
        "journald_max_retention": j_cfg.get("maxretentionsec", "unset"),
        "alert_indicators": alert_indicators[:8],
    }


def main():
    parser = argparse.ArgumentParser(description="auditd, FIM, journald, and alerting readiness audit.")
    parser.add_argument("--root", default="/", help="Root filesystem prefix (for fixture testing).")
    parser.add_argument("--mock-cmd-json", default="", help="Optional JSON file mocking auditctl/fim state for tests.")
    args = parser.parse_args()
    root = args.root or "/"
    is_root = os.environ.get("SA_IS_ROOT", "false") == "true" or (hasattr(os, "geteuid") and os.geteuid() == 0)

    mock_cmds = None
    if args.mock_cmd_json:
        with open(args.mock_cmd_json, "r", encoding="utf-8") as f:
            mock_cmds = json.load(f)

    findings = []
    partial_coverage = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=True):
        findings.append({
            "level": level,
            "id": fid,
            "category": "logging_readiness",
            "target": target,
            "message": message,
            "evidence": evidence,
            "risk": risk,
            "recommendation": recommendation,
            "fixability": fixability,
            "approval_required": bool(approval_required),
        })

    def add_partial(area, reason, detail=""):
        partial_coverage.append({"area": area, "reason": reason, "detail": detail})

    auditd_cov, auditd_meta = check_auditd(root, mock_cmds, is_root, add_finding, add_partial)
    fim_cov, fim_meta = check_fim(root, mock_cmds, is_root, add_finding, add_partial)
    journal_meta = check_journald_and_alerting(root, add_finding)

    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {
            "auditd": auditd_cov,
            "fim": fim_cov,
        },
        "meta": {
            "auditd": auditd_meta,
            "fim": fim_meta,
            "journald_alerting": journal_meta,
        },
    }))


if __name__ == "__main__":
    main()
