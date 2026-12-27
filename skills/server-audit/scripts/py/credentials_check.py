import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time

DANGEROUS_SUDO_FAIL = {
    "sh", "bash", "dash", "zsh", "csh", "ksh", "fish", "su", "sudo", "pkexec",
    "env", "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs",
    "find", "vim", "vi", "nvim", "emacs", "docker", "podman", "lxc", "systemctl",
    "journalctl", "apt", "apt-get", "dnf", "yum", "apk", "pip", "pip3",
}
DANGEROUS_SUDO_WARN = {
    "awk", "gawk", "sed", "tar", "zip", "unzip", "nano", "less", "more", "tee",
    "chmod", "chown", "git", "rsync", "ssh", "scp", "mount", "umount", "dd",
    "crontab", "at", "nc", "ncat", "socat", "curl", "wget",
}
DANGEROUS_ENV_KEEP = {
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PERL5LIB",
    "NODE_OPTIONS", "BASH_ENV", "ENV", "RUBYOPT",
}
ADMIN_GROUPS = {"sudo", "wheel", "admin", "docker", "lxd", "libvirt"}
NO_LOGIN_SHELLS = ("/nologin", "/false", "/bin/sync", "/sbin/halt", "/sbin/shutdown", "/bin/true")
PLACEHOLDER_VALUES = {
    "changeme", "change_me", "change-me", "password", "passwd", "admin", "root",
    "123456", "12345678", "example", "replace_me", "replaceme", "secret",
    "test1234", "default", "your_secret_here", "your_password_here", "todo",
}
SECRET_KEY_RE = re.compile(
    r"(secret|token|passw|passwd|pwd|api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|client[_-]?secret|webhook[_-]?secret|session[_-]?secret)",
    re.I,
)
DEBUG_BOOL_TRUE = {"true", "1", "yes", "on"}
DEBUG_FLAG_RULES = {
    "APP_DEBUG": DEBUG_BOOL_TRUE,
    "DEBUG": DEBUG_BOOL_TRUE,
    "FLASK_DEBUG": DEBUG_BOOL_TRUE,
    "NODE_ENV": {"development", "dev"},
    "APP_ENV": {"local", "dev", "development"},
    "RAILS_ENV": {"development"},
}


def clean_env_flag_val(raw):
    raw = raw.strip()
    if not raw:
        return ""
    if raw[0] in ("\"", "'"):
        q = raw[0]
        end = raw.find(q, 1)
        return raw[1:end].strip() if end != -1 else raw[1:].strip()
    if "#" in raw:
        raw = raw.split("#", 1)[0]
    return raw.strip()
CRED_REL_PATHS = (
    ".aws/credentials",
    ".kube/config",
    ".docker/config.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".config/gcloud/application_default_credentials.json",
    ".vault-token",
    ".cache/huggingface/token",
    ".claude.json",
    ".codex/auth.json",
)


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def rpath(root, abs_path):
    rel = abs_path.lstrip("/")
    return os.path.join(root, rel)


def parse_passwd(root):
    users = {}
    p = rpath(root, "/etc/passwd")
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        return users
    for raw in read_text(p).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        try:
            uid = int(parts[2])
            gid = int(parts[3])
        except ValueError:
            continue
        users[parts[0]] = {
            "name": parts[0],
            "uid": uid,
            "gid": gid,
            "home": parts[5],
            "shell": parts[6],
        }
    return users


def parse_groups(root):
    groups = {}
    p = rpath(root, "/etc/group")
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        return groups
    for raw in read_text(p).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        members = [m.strip() for m in parts[3].split(",") if m.strip()]
        groups[parts[0]] = members
    return groups


def parse_shadow_meta(root):
    # Returns metadata only; NEVER retains or emits password hashes.
    meta = {}
    p = rpath(root, "/etc/shadow")
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        return None
    for raw in read_text(p).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 8:
            continue
        user = parts[0]
        pw_field = parts[1]
        is_locked_or_no_pw = (
            pw_field == ""
            or pw_field in ("x", "*", "!", "!!", "!*")
            or pw_field.startswith("!")
            or pw_field.startswith("*")
        )
        has_empty = pw_field == ""
        has_active_hash = (not is_locked_or_no_pw) and (not has_empty)
        max_days = None
        expire_day = None
        try:
            if parts[4].strip() != "":
                max_days = int(parts[4].strip())
        except ValueError:
            max_days = None
        try:
            if parts[7].strip() != "":
                expire_day = int(parts[7].strip())
        except ValueError:
            expire_day = None
        meta[user] = {
            "has_active_hash": has_active_hash,
            "has_empty": has_empty,
            "max_days": max_days,
            "expire_day": expire_day,
        }
    return meta


def parse_login_defs(root):
    defs = {}
    p = rpath(root, "/etc/login.defs")
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        return defs
    for raw in read_text(p).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_MIN_LEN", "PASS_WARN_AGE"):
            try:
                defs[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return defs


def check_pam_policy(root, add_finding, add_partial):
    pam_candidates = [
        "/etc/pam.d/common-password",
        "/etc/pam.d/system-auth",
        "/etc/pam.d/password-auth",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/sshd",
        "/etc/pam.d/login",
    ]
    pw_files_found = 0
    auth_files_found = 0
    has_pwquality = False
    has_lockout = False
    has_nullok = False
    pam_minlen = None

    for rel in pam_candidates:
        fp = rpath(root, rel)
        if not os.path.isfile(fp) or not os.access(fp, os.R_OK):
            continue
        txt = read_text(fp)
        is_pw_file = rel.endswith(("common-password", "system-auth", "password-auth"))
        is_auth_file = rel.endswith(("common-auth", "system-auth", "password-auth", "sshd", "login"))
        if is_pw_file:
            pw_files_found += 1
        if is_auth_file:
            auth_files_found += 1
        for raw in txt.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if any(m in low for m in ("pam_pwquality.so", "pam_cracklib.so", "pam_passwdqc.so")):
                has_pwquality = True
                m = re.search(r"\bminlen\s*=\s*(\d+)", low)
                if m:
                    val = int(m.group(1))
                    if pam_minlen is None or val < pam_minlen:
                        pam_minlen = val
            if any(m in low for m in ("pam_faillock.so", "pam_tally2.so")):
                has_lockout = True
            if "pam_unix.so" in low and re.search(r"\bnullok\b", low):
                has_nullok = True

    pwq_main_minlen = None
    pwq_conf = rpath(root, "/etc/security/pwquality.conf")
    if os.path.isfile(pwq_conf) and os.access(pwq_conf, os.R_OK):
        for raw in read_text(pwq_conf).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^minlen\s*=\s*(\d+)", line, re.I)
            if m:
                pwq_main_minlen = int(m.group(1))

    pwq_dropin_minlen = None
    pwq_d = rpath(root, "/etc/security/pwquality.conf.d")
    if os.path.isdir(pwq_d) and os.access(pwq_d, os.R_OK):
        for fn in sorted(os.listdir(pwq_d)):
            if not fn.endswith(".conf"):
                continue
            fp = os.path.join(pwq_d, fn)
            if not os.path.isfile(fp) or not os.access(fp, os.R_OK):
                continue
            for raw in read_text(fp).splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^minlen\s*=\s*(\d+)", line, re.I)
                if m:
                    pwq_dropin_minlen = int(m.group(1))

    effective_pwq_minlen = pwq_dropin_minlen if pwq_dropin_minlen is not None else pwq_main_minlen
    if effective_pwq_minlen is not None:
        if pam_minlen is None or effective_pwq_minlen < pam_minlen:
            pam_minlen = effective_pwq_minlen

    faillock_conf = rpath(root, "/etc/security/faillock.conf")
    has_faillock_conf = os.path.isfile(faillock_conf) and os.access(faillock_conf, os.R_OK)

    if pw_files_found == 0 and auth_files_found == 0:
        add_partial("credentials", "pam_unavailable", "No readable PAM policy files found")
        return False

    if pw_files_found > 0 and not has_pwquality:
        add_finding(
            "WARN",
            "accounts.pam.no_pwquality",
            "/etc/pam.d",
            "No PAM password quality module (pam_pwquality/pam_cracklib/pam_passwdqc) configured",
            risk="Weak passwords may be accepted for local accounts",
            recommendation="Install and enable pam_pwquality with minlen >= 12 (verify distro PAM stack before editing)",
            fixability="manual",
            approval_required=True,
        )
    if pam_minlen is not None and pam_minlen < 12:
        add_finding(
            "WARN",
            "accounts.pam.weak_minlen",
            "/etc/security/pwquality.conf",
            f"PAM password minimum length is weak (minlen={pam_minlen}, recommended >= 12)",
            evidence=f"minlen={pam_minlen}",
            recommendation="Increase minlen to at least 12 in pwquality.conf or PAM config",
            fixability="manual",
            approval_required=True,
        )
    if auth_files_found > 0 and not has_lockout and not has_faillock_conf:
        add_finding(
            "WARN",
            "accounts.pam.no_lockout",
            "/etc/pam.d",
            "No PAM failure lockout module (pam_faillock/pam_tally2) configured",
            risk="Interactive logins lack brute-force lockout protection at PAM layer",
            recommendation="Configure pam_faillock (with care to avoid locking out operators or break-glass accounts)",
            fixability="manual",
            approval_required=True,
        )
    if has_nullok:
        add_finding(
            "WARN",
            "accounts.pam.nullok",
            "/etc/pam.d",
            "PAM pam_unix.so enables nullok (empty-password accounts can authenticate)",
            risk="Accounts with empty password fields may be allowed to log in",
            recommendation="Remove nullok from the PAM auth stack after verifying no account relies on empty passwords",
            fixability="manual",
            approval_required=True,
        )
    return True


def check_sudoers(root, add_finding, add_partial):
    paths = []
    main_sf = rpath(root, "/etc/sudoers")
    if os.path.isfile(main_sf):
        paths.append(main_sf)
    sd_dir = rpath(root, "/etc/sudoers.d")
    if os.path.isdir(sd_dir) and os.access(sd_dir, os.R_OK):
        for fn in sorted(os.listdir(sd_dir)):
            if fn == "README" or ".dpkg-" in fn or fn.endswith("~"):
                continue
            fp = os.path.join(sd_dir, fn)
            if os.path.isfile(fp):
                paths.append(fp)

    if not paths:
        add_partial("credentials", "sudoers_unavailable", "No sudoers files found or readable")
        return False

    readable = 0
    dangerous_fail_hits = []
    dangerous_warn_hits = []
    wildcard_hits = []
    weak_defaults = []
    env_keep_hits = []

    for sp in paths:
        if not os.access(sp, os.R_OK):
            continue
        readable += 1
        disp = "/" + os.path.relpath(sp, root).replace(os.sep, "/") if root != "/" else sp
        for raw in read_text(sp).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"^Defaults\b", line):
                if re.search(r"!authenticate\b", line):
                    weak_defaults.append(f"{disp}:!authenticate")
                if re.search(r"timestamp_timeout\s*=\s*-1\b", line):
                    weak_defaults.append(f"{disp}:timestamp_timeout=-1")
                m_ek = re.search(r"env_keep\s*\+?=\s*['\"]?([^'\"]+)", line)
                if m_ek:
                    for tok in m_ek.group(1).split():
                        if tok.upper() in DANGEROUS_ENV_KEEP:
                            env_keep_hits.append(f"{disp}:{tok}")
                continue

            if "SETENV:" in line:
                env_keep_hits.append(f"{disp}:SETENV")

            # Parse rule lines with '=' (host = (runas) [tags:] cmds)
            if "=" not in line:
                continue
            rhs = line.split("=", 1)[1].strip()
            is_nopw = "NOPASSWD:" in rhs
            # Strip runas spec
            rhs_cmds = re.sub(r"^\([^)]*\)\s*", "", rhs)
            cmd_part = re.sub(r"\b(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT):", " ", rhs_cmds)
            for entry in cmd_part.split(","):
                c_str = entry.strip()
                if not c_str or c_str == "ALL":
                    continue
                if re.search(r"(^|[\s/])\*($|\s)", c_str) or c_str.endswith("*"):
                    wildcard_hits.append(f"{disp}:{c_str[:48]}")
                first_tok = c_str.split()[0]
                if first_tok.startswith("!"):
                    continue
                bn = os.path.basename(first_tok).lower()
                if is_nopw and bn in DANGEROUS_SUDO_FAIL:
                    dangerous_fail_hits.append(f"{disp}:{bn}")
                elif is_nopw and bn in DANGEROUS_SUDO_WARN:
                    dangerous_warn_hits.append(f"{disp}:{bn}")

    if readable == 0:
        add_partial("credentials", "requires_root", "sudoers files exist but are unreadable (run as root)")
        return False

    if env_keep_hits:
        add_finding(
            "FAIL",
            "accounts.sudo.dangerous_env_keep",
            "/etc/sudoers",
            f"sudoers allows dangerous environment preservation (SETENV/env_keep): {', '.join(sorted(set(env_keep_hits))[:8])}",
            risk="Allows privilege escalation via dynamic linker or interpreter environment variables",
            recommendation="Remove SETENV and dangerous env_keep entries from sudoers",
            fixability="manual",
            approval_required=True,
        )
    if dangerous_fail_hits:
        add_finding(
            "FAIL",
            "accounts.sudo.dangerous_nopasswd_cmd",
            "/etc/sudoers",
            f"sudoers grants NOPASSWD access to shell/escape-capable command(s): {', '.join(sorted(set(dangerous_fail_hits))[:10])}",
            risk="Effectively equivalent to unrestricted passwordless root access",
            recommendation="Replace broad NOPASSWD command grants with minimal dedicated wrapper scripts",
            fixability="manual",
            approval_required=True,
        )
    elif dangerous_warn_hits:
        add_finding(
            "WARN",
            "accounts.sudo.dangerous_nopasswd_cmd",
            "/etc/sudoers",
            f"sudoers grants NOPASSWD access to elevated utility command(s): {', '.join(sorted(set(dangerous_warn_hits))[:10])}",
            risk="Utilities may allow arbitrary file overwrite or command execution as root",
            recommendation="Restrict command arguments tightly or require password authentication",
            fixability="manual",
            approval_required=True,
        )
    if wildcard_hits:
        add_finding(
            "WARN",
            "accounts.sudo.wildcard_command",
            "/etc/sudoers",
            f"sudoers rule(s) use wildcard arguments (*): {', '.join(sorted(set(wildcard_hits))[:8])}",
            risk="Wildcards in sudo rules allow argument injection or path traversal",
            recommendation="Pin exact safe arguments or use a validated wrapper script",
            fixability="manual",
            approval_required=True,
        )
    if weak_defaults:
        add_finding(
            "WARN",
            "accounts.sudo.weak_defaults",
            "/etc/sudoers",
            f"sudoers weakens authentication defaults: {', '.join(sorted(set(weak_defaults))[:6])}",
            recommendation="Remove !authenticate and avoid infinite timestamp_timeout=-1",
            fixability="manual",
            approval_required=True,
        )
    return True


def check_lastlog_inactive(root, admin_users, add_finding):
    if not admin_users:
        return
    txt = ""
    stale = []
    fixture_ll = rpath(root, "/var/log/lastlog.txt")
    fixture_ll2 = rpath(root, "/var/log/lastlog2.txt")
    if root != "/" and os.path.isfile(fixture_ll) and os.access(fixture_ll, os.R_OK):
        txt = read_text(fixture_ll)
    elif root == "/" and shutil.which("lastlog"):
        try:
            r = subprocess.run(
                ["lastlog", "-b", "180"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=8,
                check=False,
            )
            if r.returncode == 0:
                txt = r.stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            txt = ""

    if txt:
        for line in txt.splitlines()[1:]:
            parts = line.split()
            if not parts:
                continue
            uname = parts[0]
            if uname in admin_users and uname != "root":
                if "Never logged in" not in line:
                    stale.append(uname)
    else:
        ll2_txt = ""
        if root != "/" and os.path.isfile(fixture_ll2) and os.access(fixture_ll2, os.R_OK):
            ll2_txt = read_text(fixture_ll2)
        elif root == "/" and shutil.which("lastlog2"):
            try:
                r = subprocess.run(
                    ["lastlog2"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=8,
                    check=False,
                )
                if r.returncode == 0:
                    ll2_txt = r.stdout or ""
            except (OSError, subprocess.TimeoutExpired):
                ll2_txt = ""
        if ll2_txt:
            cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=180)
            for line in ll2_txt.splitlines()[1:]:
                s = line.strip()
                if not s or "**Never logged in**" in s:
                    continue
                parts = s.split()
                if len(parts) < 3:
                    continue
                uname = parts[0]
                if uname not in admin_users or uname == "root":
                    continue
                # Extract trailing date/timestamp (common format: "... Mon Jan  5 12:34:56 +0000 2026")
                dt_match = re.search(r"([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?\s+\d{4})$", s)
                if dt_match:
                    raw_dt = re.sub(r"\s+", " ", dt_match.group(1))
                    parsed = None
                    for fmt in ("%a %b %d %H:%M:%S %z %Y", "%a %b %d %H:%M:%S %Y"):
                        try:
                            parsed = datetime.datetime.strptime(raw_dt, fmt)
                            if parsed.tzinfo is None:
                                parsed = parsed.replace(tzinfo=datetime.timezone.utc)
                            break
                        except ValueError:
                            continue
                    if parsed is not None and parsed < cutoff:
                        stale.append(uname)

    if stale:
        add_finding(
            "INFO",
            "accounts.inactive_admin_user",
            "accounts",
            f"Privileged/admin account(s) show no login in >180 days: {', '.join(sorted(set(stale)))}",
            recommendation="Verify whether inactive admin accounts can be revoked or locked with operator approval",
            fixability="manual",
            approval_required=True,
        )


def check_env_and_cred_metadata(root, add_finding):
    # Scan only metadata, placeholder values, and in-memory SHA-256 reuse counts.
    # NEVER store, log, or emit secret values or digests.
    secret_digests = {}  # sha256_bytes -> list of (display_path, key_name)
    placeholder_hits = []
    stale_files = []
    static_aws = []
    static_kube = []
    now = time.time()
    stale_secs = 365 * 86400

    env_roots = [rpath(root, d) for d in ("/var/www", "/srv", "/opt")]
    env_files = []
    for er in env_roots:
        if not os.path.isdir(er):
            continue
        base_d = os.path.normpath(er).count(os.sep)
        for cur, dirs, files in os.walk(er):
            if cur.count(os.sep) - base_d >= 3:
                dirs[:] = []
            else:
                dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", "vendor", "venv", ".venv")]
            for fn in sorted(files):
                if (fn == ".env" or fn.startswith(".env.")) and not fn.endswith((".example", ".sample", ".template", ".dist", ".test", ".testing")):
                    env_files.append(os.path.join(cur, fn))
                    if len(env_files) >= 60:
                        break
            if len(env_files) >= 60:
                break

    for ef in env_files:
        if not os.access(ef, os.R_OK):
            continue
        disp = "/" + os.path.relpath(ef, root).replace(os.sep, "/") if root != "/" else ef
        debug_hits = []
        debug_seen = set()
        for raw in read_text(ef, 65536).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            k, raw_v = line.split("=", 1)
            k = k.strip()
            if not k:
                continue
            if k in DEBUG_FLAG_RULES and k not in debug_seen:
                nval = clean_env_flag_val(raw_v).lower()
                if nval in DEBUG_FLAG_RULES[k]:
                    debug_seen.add(k)
                    debug_hits.append(f"{k}={nval}")
                continue
            v = raw_v.strip().strip("\"'").strip()
            if not v or not SECRET_KEY_RE.search(k):
                continue
            if v.startswith(("$", "<")) or v.lower() in ("null", "none", "true", "false"):
                continue
            if v.lower() in PLACEHOLDER_VALUES:
                placeholder_hits.append(f"{disp}:{k}")
            elif len(v) >= 6:
                dg = hashlib.sha256(v.encode("utf-8", "ignore")).digest()
                secret_digests.setdefault(dg, []).append(f"{disp}:{k}")
        if debug_hits:
            add_finding(
                "WARN",
                "apps.env_debug_or_dev_mode",
                disp,
                f"Debug or development mode flag enabled in {disp} ({','.join(debug_hits)})",
                recommendation="Disable debug/development flags in production environment files",
                fixability="manual",
                approval_required=True,
                category="apps",
            )

    homes = []
    rh = rpath(root, "/root")
    if os.path.isdir(rh):
        homes.append(rh)
    hd = rpath(root, "/home")
    if os.path.isdir(hd):
        for name in sorted(os.listdir(hd)):
            hp = os.path.join(hd, name)
            if os.path.isdir(hp):
                homes.append(hp)

    for hp in homes[:40]:
        for rel in CRED_REL_PATHS:
            cp = os.path.join(hp, rel)
            if not os.path.isfile(cp):
                continue
            disp = "/" + os.path.relpath(cp, root).replace(os.sep, "/") if root != "/" else cp
            try:
                st = os.stat(cp)
                if now - st.st_mtime > stale_secs:
                    stale_files.append(disp)
            except OSError:
                continue
            if not os.access(cp, os.R_OK):
                continue
            if rel == ".aws/credentials":
                txt = read_text(cp, 32768)
                has_id = bool(re.search(r"^\s*aws_access_key_id\s*=", txt, re.M | re.I))
                has_tok = bool(re.search(r"^\s*aws_session_token\s*=", txt, re.M | re.I))
                if has_id and not has_tok:
                    static_aws.append(disp)
            elif rel == ".kube/config":
                txt = read_text(cp, 65536)
                if re.search(r"^\s*token\s*:\s*\S+", txt, re.M):
                    static_kube.append(disp)

    if placeholder_hits:
        add_finding(
            "WARN",
            "accounts.cred.placeholder_value",
            "env_files",
            f"Secret-like key(s) appear to use default/placeholder values (keys only, values omitted): {', '.join(sorted(set(placeholder_hits))[:10])}",
            risk="Default or placeholder credentials allow trivial compromise",
            recommendation="Replace placeholder values with unique generated secrets using operator-approved rotation",
            fixability="manual",
            approval_required=True,
        )

    reused_groups = [sorted(set(locs)) for locs in secret_digests.values() if len(set(locs)) > 1]
    if reused_groups:
        sample = "; ".join(" == ".join(g[:3]) for g in reused_groups[:5])
        add_finding(
            "WARN",
            "accounts.cred.reused_secret_metadata",
            "env_files",
            f"Reused secret value(s) detected across {len(reused_groups)} key pair(s)/file(s) (metadata only, values omitted): {sample}",
            risk="Compromise of one service exposes other services sharing the same credential",
            recommendation="Rotate shared credentials so each service uses a unique secret",
            fixability="manual",
            approval_required=True,
        )

    if static_aws:
        add_finding(
            "INFO",
            "accounts.cred.static_aws_key",
            "credentials",
            f"Long-lived static AWS access key metadata found without session token (values omitted): {', '.join(static_aws[:8])}",
            recommendation="Verify expiry/rotation schedule or prefer short-lived IAM roles/SSO tokens",
            fixability="manual",
            approval_required=True,
        )
    if static_kube:
        add_finding(
            "INFO",
            "accounts.cred.static_kube_token",
            "credentials",
            f"Static Kubernetes bearer token field present in kubeconfig (values omitted): {', '.join(static_kube[:8])}",
            recommendation="Prefer short-lived OIDC/exec-plugin tokens with rotation",
            fixability="manual",
            approval_required=True,
        )
    if stale_files:
        add_finding(
            "INFO",
            "accounts.cred.stale_credential_file",
            "credentials",
            f"Credential file(s) not modified in >365 days (verify rotation status): {', '.join(sorted(set(stale_files))[:10])}",
            recommendation="Confirm whether tokens/keys inside these files are still needed and rotated",
            fixability="manual",
            approval_required=True,
        )


def main():
    parser = argparse.ArgumentParser(description="Metadata-only credential, PAM, sudo, and account policy audit.")
    parser.add_argument("--root", default="/", help="Root filesystem prefix (for fixture testing).")
    args = parser.parse_args()
    root = args.root or "/"

    findings = []
    partial_coverage = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=True, category="accounts"):
        findings.append({
            "level": level,
            "id": fid,
            "category": category,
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

    # Always note password strength limitation
    add_finding(
        "INFO",
        "accounts.password_strength_unknown",
        "accounts",
        "Actual password strength is unknown from modern salted hashes alone; evaluated policy metadata only (never cracked or sent externally)",
        approval_required=False,
    )

    pam_ok = check_pam_policy(root, add_finding, add_partial)
    sudo_ok = check_sudoers(root, add_finding, add_partial)

    users = parse_passwd(root)
    groups = parse_groups(root)
    shadow = parse_shadow_meta(root)
    login_defs = parse_login_defs(root)

    if login_defs:
        pmax = login_defs.get("PASS_MAX_DAYS")
        if pmax is not None and pmax > 365:
            add_finding(
                "WARN",
                "accounts.login_defs.weak_pass_max_days",
                "/etc/login.defs",
                f"Default PASS_MAX_DAYS is high ({pmax} days; recommended <= 365 for password-authenticated accounts)",
                evidence=f"PASS_MAX_DAYS={pmax}",
                recommendation="Review password aging policy in /etc/login.defs (key-only accounts are unaffected)",
            )
        pmin = login_defs.get("PASS_MIN_LEN")
        if pmin is not None and pmin < 12:
            add_finding(
                "INFO",
                "accounts.login_defs.short_pass_min_len",
                "/etc/login.defs",
                f"Legacy PASS_MIN_LEN in /etc/login.defs is {pmin} (recommended >= 12 alongside PAM pwquality)",
                evidence=f"PASS_MIN_LEN={pmin}",
            )

    today_days = int(datetime.datetime.now(datetime.timezone.utc).timestamp() // 86400)
    never_expiring = []
    expired_unlocked = []
    expired_admin = []
    sys_admin_members = []

    admin_users = set()
    for gname in sorted(ADMIN_GROUPS):
        for member in groups.get(gname, []):
            admin_users.add(member)
            uinfo = users.get(member)
            if uinfo and 0 < uinfo["uid"] < 1000 and gname in ("sudo", "wheel", "docker", "admin"):
                sys_admin_members.append(f"{member}({gname})")

    if shadow is None:
        add_partial("credentials", "requires_root", "/etc/shadow unreadable; password expiry checks skipped")
    else:
        for uname, sm in sorted(shadow.items()):
            uinfo = users.get(uname)
            if not uinfo:
                continue
            is_interactive = (uinfo["uid"] == 0 or uinfo["uid"] >= 1000) and not any(
                uinfo["shell"].endswith(sfx) for sfx in NO_LOGIN_SHELLS
            )
            exp_day = sm["expire_day"]
            if exp_day is not None and exp_day > 0 and exp_day < today_days:
                if uname in admin_users:
                    expired_admin.append(uname)
                if sm["has_active_hash"]:
                    expired_unlocked.append(uname)
            if is_interactive and sm["has_active_hash"]:
                md = sm["max_days"]
                if md is None or md <= 0 or md >= 99999:
                    never_expiring.append(uname)

    if never_expiring:
        add_finding(
            "WARN",
            "accounts.password_never_expires",
            "/etc/shadow",
            f"Password-authenticated interactive account(s) have no password expiration (usernames only): {', '.join(sorted(set(never_expiring))[:12])}",
            recommendation="Confirm whether accounts use SSH keys/MFA only or set appropriate password aging with operator approval",
        )
    if expired_unlocked:
        add_finding(
            "WARN",
            "accounts.password_expired",
            "/etc/shadow",
            f"Expired account(s) still retain an active password hash (usernames only): {', '.join(sorted(set(expired_unlocked))[:12])}",
            recommendation="Lock or remove expired accounts after operator review",
        )
    if expired_admin:
        add_finding(
            "WARN",
            "accounts.expired_admin_user",
            "/etc/group",
            f"Expired account(s) remain in privileged group(s): {', '.join(sorted(set(expired_admin))[:12])}",
            recommendation="Remove expired users from sudo/wheel/docker/admin groups after operator approval",
        )
    if sys_admin_members:
        add_finding(
            "WARN",
            "accounts.unexpected_admin_group_member",
            "/etc/group",
            f"System account(s) (UID < 1000) belong to privileged group(s): {', '.join(sorted(set(sys_admin_members))[:12])}",
            risk="Service accounts with sudo/docker/wheel membership can escalate to host root",
            recommendation="Remove unnecessary privileged group memberships after checking service requirements",
        )

    check_lastlog_inactive(root, admin_users, add_finding)
    check_env_and_cred_metadata(root, add_finding)

    cred_cov = "verified" if (pam_ok and sudo_ok and shadow is not None) else "partial"
    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"credentials": cred_cov},
        "meta": {
            "pam_policy_checked": pam_ok,
            "sudoers_checked": sudo_ok,
            "shadow_checked": shadow is not None,
            "admin_users_count": len(admin_users),
        },
    }))


if __name__ == "__main__":
    main()
