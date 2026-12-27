import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse

OFFICIAL_APT_HOSTS = {
    "deb.debian.org", "security.debian.org", "ftp.debian.org", "cdn-fastly.deb.debian.org",
    "archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com",
}

HISTORY_SECRET_PATTERNS = [
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    re.compile(r"Authorization:\s*Bearer\s+(?!\$|\$\{|<)[A-Za-z0-9._~+/=-]{10,}", re.I),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@$]+:[^/\s@$]+@"),
    re.compile(r"--(?:password|passwd|token|secret|api[-_]?key)[= ]['\"]?(?!\$|\$\{|<)[^\s'\"]{4,}", re.I),
    re.compile(r"\bexport\s+[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)\s*=\s*['\"]?(?!\$|\$\{|<)[^\s'\"]{4,}", re.I),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
]

CMDLINE_SECRET_PATTERNS = [
    ("token_prefix", re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})\b")),
    ("url_creds", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@$]+:[^/\s@$]+@")),
    ("secret_flag", re.compile(r"--(?:password|passwd|secret|api[-_]?key|auth[-_]?token|access[-_]?token)[= ]['\"]?(?!\$|\$\{|<)[^\s'\x00]{4,}", re.I)),
]


def rpath(root, abs_path):
    return os.path.join(root, abs_path.lstrip("/"))


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def strip_url_creds(url_str):
    try:
        p = urllib.parse.urlparse(url_str)
        if p.username or p.password:
            host = p.hostname or ""
            if p.port:
                host = f"{host}:{p.port}"
            return urllib.parse.urlunparse((p.scheme, host, p.path, "", "", ""))
    except Exception:
        pass
    return url_str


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


def check_supply_chain(root, add_finding):
    # APT repos & signing
    apt_files = []
    sl = rpath(root, "/etc/apt/sources.list")
    if os.path.isfile(sl):
        apt_files.append(sl)
    apt_files.extend(sorted(glob.glob(rpath(root, "/etc/apt/sources.list.d/*.list"))))
    apt_files.extend(sorted(glob.glob(rpath(root, "/etc/apt/sources.list.d/*.sources"))))

    insecure_apt = []
    unsigned_apt = []
    third_party_hosts = set()
    for af in apt_files:
        if not os.access(af, os.R_OK):
            continue
        disp = "/" + os.path.relpath(af, root).replace(os.sep, "/") if root != "/" else af
        txt = read_text(af, 65536)
        if af.endswith(".sources"):
            for block in re.split(r"\n\s*\n", txt):
                if not block.strip():
                    continue
                if re.search(r"^\s*(Trusted|Allow-Insecure)\s*:\s*yes\b", block, re.M | re.I):
                    insecure_apt.append(disp)
                m_uri = re.search(r"^\s*URIs\s*:\s*(\S+)", block, re.M | re.I)
                if m_uri:
                    host = (urllib.parse.urlparse(m_uri.group(1)).hostname or "").lower()
                    if host and host not in OFFICIAL_APT_HOSTS and not host.endswith((".debian.org", ".ubuntu.com")):
                        third_party_hosts.add(host)
                        if not re.search(r"^\s*Signed-By\s*:", block, re.M | re.I):
                            unsigned_apt.append(f"{disp}({host})")
        else:
            for raw in txt.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if re.search(r"trusted\s*=\s*yes|allow-insecure\s*=\s*yes", line, re.I):
                    insecure_apt.append(disp)
                m_u = re.search(r"https?://([^\s/]+)", line)
                if m_u:
                    host = m_u.group(1).lower()
                    if host not in OFFICIAL_APT_HOSTS and not host.endswith((".debian.org", ".ubuntu.com")):
                        third_party_hosts.add(host)
                        if "signed-by=" not in line.lower():
                            unsigned_apt.append(f"{disp}({host})")

    for acf in sorted(glob.glob(rpath(root, "/etc/apt/apt.conf.d/*"))):
        if not os.path.isfile(acf) or not os.access(acf, os.R_OK):
            continue
        disp = "/" + os.path.relpath(acf, root).replace(os.sep, "/") if root != "/" else acf
        actxt = read_text(acf, 32768)
        if re.search(r'AllowInsecureRepositories\s+"?true"?|AllowUnauthenticated\s+"?true"?', actxt, re.I):
            insecure_apt.append(disp)

    if insecure_apt:
        add_finding("FAIL", "supply_chain.apt.insecure_repo", "apt",
                    f"APT allows unsigned/untrusted repositories in: {', '.join(sorted(set(insecure_apt))[:8])}",
                    recommendation="Remove trusted=yes / AllowInsecureRepositories and pin explicit Signed-By keyrings")

    trusted_gpg = rpath(root, "/etc/apt/trusted.gpg")
    if os.path.isfile(trusted_gpg) and os.path.getsize(trusted_gpg) > 0:
        add_finding("WARN", "supply_chain.apt.global_trusted_gpg", "/etc/apt/trusted.gpg",
                    "Deprecated global /etc/apt/trusted.gpg keyring is non-empty (keys apply to all repos)",
                    recommendation="Migrate repo keys to /etc/apt/keyrings/ and scope them with Signed-By=")
    elif unsigned_apt:
        add_finding("WARN", "supply_chain.apt.third_party_no_signed_by", "apt",
                    f"Third-party APT repo(s) lack explicit Signed-By scoping: {', '.join(sorted(set(unsigned_apt))[:8])}",
                    recommendation="Scope third-party APT keys using Signed-By=/etc/apt/keyrings/<repo>.gpg")

    # DNF/YUM gpgcheck=0
    rpm_insecure = []
    for rf in [rpath(root, "/etc/dnf/dnf.conf"), rpath(root, "/etc/yum.conf")] + sorted(glob.glob(rpath(root, "/etc/yum.repos.d/*.repo"))):
        if not os.path.isfile(rf) or not os.access(rf, os.R_OK):
            continue
        disp = "/" + os.path.relpath(rf, root).replace(os.sep, "/") if root != "/" else rf
        rtxt = read_text(rf, 65536)
        if re.search(r"^\s*(?:repo_)?gpgcheck\s*=\s*0\b", rtxt, re.M | re.I):
            rpm_insecure.append(disp)
    if rpm_insecure:
        add_finding("FAIL", "supply_chain.rpm.gpgcheck_disabled", "rpm",
                    f"DNF/YUM disables package signature checking (gpgcheck=0) in: {', '.join(sorted(set(rpm_insecure))[:8])}",
                    recommendation="Set gpgcheck=1 and repo_gpgcheck=1 where supported")

    # APK repositories
    apk_repos = rpath(root, "/etc/apk/repositories")
    if os.path.isfile(apk_repos) and os.access(apk_repos, os.R_OK):
        plain_apk = 0
        for raw in read_text(apk_repos, 32768).splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("http://"):
                plain_apk += 1
        if plain_apk > 0:
            add_finding("INFO", "supply_chain.apk.http_repo", "/etc/apk/repositories",
                        f"APK uses {plain_apk} plaintext http:// repository URL(s) (signatures still verified by apk keys; HTTPS preferred)",
                        approval_required=False)

    if third_party_hosts:
        add_finding("INFO", "supply_chain.third_party_repos", "packages",
                    f"Third-party package repository host(s) configured: {', '.join(sorted(third_party_hosts)[:10])}",
                    approval_required=False)

    # Custom global CA trust anchors
    ca_anchors = []
    for cad in ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/ca-certificates/trust-source/anchors"):
        dp = rpath(root, cad)
        if not os.path.isdir(dp):
            continue
        for cur, _, files in os.walk(dp):
            for fn in sorted(files):
                if fn.endswith((".crt", ".pem", ".cer")):
                    ca_anchors.append(fn)
    if ca_anchors:
        add_finding("INFO", "supply_chain.custom_ca_anchors", "ca_trust",
                    f"Custom system CA trust anchor(s) installed (count={len(ca_anchors)}): {', '.join(sorted(set(ca_anchors))[:8])}",
                    approval_required=False)

    # System pip / npm registry overrides
    for pf in ("/etc/pip.conf", "/etc/xdg/pip/pip.conf"):
        fp = rpath(root, pf)
        if os.path.isfile(fp) and os.access(fp, os.R_OK):
            txt = read_text(fp, 16384)
            if re.search(r"^\s*trusted-host\s*=", txt, re.M | re.I):
                add_finding("WARN", "supply_chain.pip_trusted_host", pf,
                            f"System pip config {pf} sets trusted-host (bypasses TLS verification)",
                            recommendation="Remove trusted-host and use proper HTTPS CA trust")
            m_idx = re.search(r"^\s*(?:extra-)?index-url\s*=\s*(\S+)", txt, re.M | re.I)
            if m_idx:
                add_finding("INFO", "supply_chain.custom_pkg_registry", pf,
                            f"System pip config overrides index URL: {strip_url_creds(m_idx.group(1))}",
                            approval_required=False)
    for nf in ("/etc/npmrc", "/usr/etc/npmrc"):
        fp = rpath(root, nf)
        if os.path.isfile(fp) and os.access(fp, os.R_OK):
            txt = read_text(fp, 16384)
            m_reg = re.search(r"^\s*registry\s*=\s*(\S+)", txt, re.M | re.I)
            if m_reg:
                add_finding("INFO", "supply_chain.custom_pkg_registry", nf,
                            f"System npm config overrides registry: {strip_url_creds(m_reg.group(1))}",
                            approval_required=False)

    # Container registries
    dk_cfg = rpath(root, "/etc/docker/daemon.json")
    if os.path.isfile(dk_cfg) and os.access(dk_cfg, os.R_OK):
        try:
            doc = json.loads(read_text(dk_cfg, 65536))
            insec = doc.get("insecure-registries") or []
            if isinstance(insec, list) and insec:
                add_finding("FAIL", "supply_chain.docker.insecure_registries", "/etc/docker/daemon.json",
                            f"Docker daemon configures insecure-registries (count={len(insec)})",
                            recommendation="Remove insecure-registries and serve registries over verified TLS")
        except ValueError:
            pass

    reg_files = [rpath(root, "/etc/containers/registries.conf")] + sorted(glob.glob(rpath(root, "/etc/containers/registries.conf.d/*.conf")))
    for rf in reg_files:
        if not os.path.isfile(rf) or not os.access(rf, os.R_OK):
            continue
        disp = "/" + os.path.relpath(rf, root).replace(os.sep, "/") if root != "/" else rf
        txt = read_text(rf, 65536)
        if re.search(r"^\s*insecure\s*=\s*true\b", txt, re.M | re.I):
            add_finding("FAIL", "supply_chain.podman.insecure_registry", disp,
                        f"Container registry config enables insecure = true in {disp}",
                        recommendation="Disable insecure = true and use verified HTTPS registries")
        is_short_name_weak = bool(re.search(r'^\s*short-name-mode\s*=\s*"?(permissive|disabled)"?', txt, re.M | re.I))
        m_unq = re.search(r"^\s*unqualified-search-registries\s*=\s*\[([^\]]+)\]", txt, re.M)
        if m_unq:
            regs = [x.strip().strip("\"'") for x in m_unq.group(1).split(",") if x.strip()]
            if len(regs) > 1:
                add_finding("WARN" if is_short_name_weak else "INFO", "supply_chain.podman.unqualified_registries", disp,
                            f"Multiple unqualified-search-registries configured ({', '.join(regs[:5])}); use fully-qualified image names to avoid short-name confusion",
                            recommendation="Use fully-qualified image names and keep short-name-mode=enforcing",
                            approval_required=is_short_name_weak)
        if is_short_name_weak:
            add_finding("WARN", "supply_chain.podman.short_name_permissive", disp,
                        f"Container short-name-mode is permissive/disabled in {disp}",
                        recommendation="Set short-name-mode = \"enforcing\"")


def check_mail_servers(root, add_finding):
    # Postfix
    pf_main = rpath(root, "/etc/postfix/main.cf")
    pf_txt = ""
    if root == "/" and shutil.which("postconf"):
        rc, out = run_cmd(["postconf", "-n"], timeout=5)
        if rc == 0 and out.strip():
            pf_txt = out
    if not pf_txt and os.path.isfile(pf_main) and os.access(pf_main, os.R_OK):
        pf_txt = read_text(pf_main, 131072)
    if pf_txt.strip():
        kv = {}
        for raw in pf_txt.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = v.strip()
        mynet = kv.get("mynetworks", "")
        if re.search(r"(^|[\s,])(0\.0\.0\.0/0|::/0)([\s,]|$)", mynet):
            add_finding("FAIL", "mail.postfix.open_relay_mynetworks", "/etc/postfix/main.cf",
                        "Postfix mynetworks includes 0.0.0.0/0 or ::/0 (open relay risk)",
                        recommendation="Restrict mynetworks strictly to loopback and trusted internal subnets")
        relay_r = kv.get("smtpd_relay_restrictions", "") + " " + kv.get("smtpd_recipient_restrictions", "")
        if relay_r.strip() and not re.search(r"(reject_unauth_destination|defer_unauth_destination)", relay_r):
            add_finding("FAIL", "mail.postfix.open_relay_restrictions", "/etc/postfix/main.cf",
                        "Postfix smtpd_relay/recipient_restrictions omits reject_unauth_destination (open relay risk)",
                        recommendation="Include reject_unauth_destination in smtpd_relay_restrictions")
        if kv.get("smtpd_sasl_auth_enable", "").lower() == "yes" and kv.get("smtpd_tls_auth_only", "").lower() != "yes":
            add_finding("FAIL", "mail.postfix.plaintext_sasl_auth", "/etc/postfix/main.cf",
                        "Postfix enables SASL auth without smtpd_tls_auth_only = yes",
                        recommendation="Set smtpd_tls_auth_only = yes to prevent plaintext credential submission")
        smtpd_tls = kv.get("smtpd_tls_security_level", "none").lower()
        if smtpd_tls == "none":
            add_finding("WARN", "mail.postfix.no_smtpd_tls", "/etc/postfix/main.cf",
                        "Postfix smtpd_tls_security_level is none/unset",
                        recommendation="Set smtpd_tls_security_level = may (or encrypt on submission ports)")
        else:
            add_finding("PASS", "mail.postfix.smtpd_tls_enabled", "/etc/postfix/main.cf",
                        f"Postfix smtpd_tls_security_level = {smtpd_tls}", approval_required=False)
        smtp_tls = kv.get("smtp_tls_security_level", "none").lower()
        if smtp_tls == "none":
            add_finding("WARN", "mail.postfix.no_smtp_tls", "/etc/postfix/main.cf",
                        "Postfix outbound smtp_tls_security_level is none/unset",
                        recommendation="Set smtp_tls_security_level = may (or dane/verify where configured)")

    # Dovecot
    dc_txt = ""
    if root == "/" and shutil.which("doveconf"):
        rc, out = run_cmd(["doveconf", "-n"], timeout=5)
        if rc == 0 and out.strip():
            dc_txt = out
    if not dc_txt:
        for df in [rpath(root, "/etc/dovecot/dovecot.conf")] + sorted(glob.glob(rpath(root, "/etc/dovecot/conf.d/*.conf"))):
            if os.path.isfile(df) and os.access(df, os.R_OK):
                dc_txt += "\n" + read_text(df, 65536)
    if dc_txt.strip():
        m_ssl = re.search(r"^\s*ssl\s*=\s*(\S+)", dc_txt, re.M | re.I)
        if m_ssl:
            sv = m_ssl.group(1).lower()
            if sv == "no":
                add_finding("FAIL", "mail.dovecot.ssl_disabled", "/etc/dovecot", "Dovecot has ssl = no")
            elif sv == "required":
                add_finding("PASS", "mail.dovecot.ssl_required", "/etc/dovecot", "Dovecot enforces ssl = required", approval_required=False)
            elif sv == "yes":
                add_finding("WARN", "mail.dovecot.ssl_not_required", "/etc/dovecot", "Dovecot sets ssl = yes instead of ssl = required")
        if re.search(r"^\s*disable_plaintext_auth\s*=\s*no\b", dc_txt, re.M | re.I):
            add_finding("FAIL", "mail.dovecot.plaintext_auth_allowed", "/etc/dovecot",
                        "Dovecot allows plaintext authentication (disable_plaintext_auth = no)")

    # Exim
    for ef in (rpath(root, "/etc/exim4/update-exim4.conf.conf"), rpath(root, "/etc/exim/exim.conf")):
        if os.path.isfile(ef) and os.access(ef, os.R_OK):
            etxt = read_text(ef, 65536)
            if re.search(r"(dc_relay_nets|relay_from_hosts)\s*=\s*['\"]?[^'\"]*(0\.0\.0\.0/0|(?<!\S)\*(?!\S))", etxt):
                add_finding("FAIL", "mail.exim.open_relay", ef,
                            f"Exim relay configuration appears open to wildcard/0.0.0.0/0 in {ef}",
                            recommendation="Restrict relay_from_hosts / dc_relay_nets strictly to trusted hosts")


def check_dns_and_time(root, add_finding):
    # systemd-resolved DNSSEC / DoT
    res_files = [rpath(root, "/etc/systemd/resolved.conf")] + sorted(glob.glob(rpath(root, "/etc/systemd/resolved.conf.d/*.conf")))
    res_txt = ""
    for rf in res_files:
        if os.path.isfile(rf) and os.access(rf, os.R_OK):
            res_txt += "\n" + read_text(rf, 32768)
    if res_txt.strip():
        m_sec = re.findall(r"^\s*DNSSEC\s*=\s*(\S+)", res_txt, re.M | re.I)
        dnssec = m_sec[-1].lower() if m_sec else "unset"
        if dnssec == "yes":
            add_finding("PASS", "network.dns.dnssec_enabled", "systemd-resolved", "systemd-resolved enforces DNSSEC=yes", approval_required=False)
        elif dnssec == "allow-downgrade":
            add_finding("INFO", "network.dns.dnssec_downgrade", "systemd-resolved", "systemd-resolved uses DNSSEC=allow-downgrade", approval_required=False)
        else:
            add_finding("INFO", "network.dns.dnssec_disabled", "systemd-resolved", f"systemd-resolved DNSSEC validation is {dnssec}", approval_required=False)

        m_dot = re.findall(r"^\s*DNSOverTLS\s*=\s*(\S+)", res_txt, re.M | re.I)
        dot = m_dot[-1].lower() if m_dot else "unset"
        if dot == "yes":
            add_finding("PASS", "network.dns.dot_enabled", "systemd-resolved", "systemd-resolved enforces DNSOverTLS=yes", approval_required=False)
        elif dot == "opportunistic":
            add_finding("INFO", "network.dns.dot_opportunistic", "systemd-resolved", "systemd-resolved uses DNSOverTLS=opportunistic", approval_required=False)
        else:
            add_finding("INFO", "network.dns.dot_disabled", "systemd-resolved", f"systemd-resolved DNSOverTLS is {dot}", approval_required=False)

    # Chrony NTS / NTP source auth
    chrony_files = (
        [rpath(root, "/etc/chrony/chrony.conf"), rpath(root, "/etc/chrony.conf")]
        + sorted(glob.glob(rpath(root, "/etc/chrony/sources.d/*.sources")))
        + sorted(glob.glob(rpath(root, "/etc/chrony/conf.d/*.conf")))
    )
    chrony_txt = ""
    for cf in chrony_files:
        if os.path.isfile(cf) and os.access(cf, os.R_OK):
            chrony_txt += "\n" + read_text(cf, 32768)
    if chrony_txt.strip():
        active_lines = [ln.strip() for ln in chrony_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        body = "\n".join(active_lines)
        if re.search(r"\b(server|pool)\s+\S+.*\bnts\b", body, re.I):
            add_finding("PASS", "time.chrony_nts_enabled", "chrony", "Chrony configures NTS (Network Time Security) authenticated NTP source(s)", approval_required=False)
        elif re.search(r"\b(server|pool)\s+\S+.*\bkey\s+\d+", body, re.I):
            add_finding("PASS", "time.chrony_symkey_enabled", "chrony", "Chrony configures symmetric-key authenticated NTP source(s)", approval_required=False)
        else:
            add_finding("INFO", "time.chrony_plain_ntp", "chrony", "Chrony uses unauthenticated plain NTP (consider NTS sources for integrity)", approval_required=False)
    else:
        for nf in (rpath(root, "/etc/ntp.conf"), rpath(root, "/etc/ntpsec/ntp.conf")):
            if os.path.isfile(nf) and os.access(nf, os.R_OK):
                ntxt = "\n".join(ln.strip() for ln in read_text(nf, 32768).splitlines() if ln.strip() and not ln.strip().startswith("#"))
                if re.search(r"\b(nts|key\s+\d+)\b", ntxt, re.I):
                    add_finding("PASS", "time.ntp_auth_enabled", nf, "NTP config enables authenticated sources (NTS/key)", approval_required=False)
                else:
                    add_finding("INFO", "time.ntp_unauthenticated", nf, "NTP config uses unauthenticated plain NTP sources", approval_required=False)
                break
        else:
            if root == "/" and shutil.which("systemctl"):
                rc, out = run_cmd(["systemctl", "is-active", "systemd-timesyncd"], timeout=4)
                if rc == 0 and out.strip() == "active":
                    add_finding("INFO", "time.timesyncd_plain_ntp", "systemd-timesyncd",
                                "systemd-timesyncd uses unauthenticated plain NTP (consider chrony with NTS for authenticated time)",
                                approval_required=False)


def parse_version_tuple(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:p(\d+))?", text or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0), int(m.group(4) or 0))


def privesc_version_advisories(sudo_ver="", pkexec_ver="", glibc_ver=""):
    advisories = []
    sv = parse_version_tuple(sudo_ver)
    if sv:
        if (1, 8, 2, 0) <= sv <= (1, 8, 31, 2) or (1, 9, 0, 0) <= sv <= (1, 9, 5, 1):
            advisories.append("sudo CVE-2021-3156 (Baron Samedit heap overflow; verify distro backport)")
        if sv == (1, 9, 12, 1):
            advisories.append("sudo CVE-2023-22809 (sudoedit arbitrary file write; verify distro backport)")
        if (1, 9, 14, 0) <= sv <= (1, 9, 17, 0):
            advisories.append("sudo CVE-2025-32463/32462 (chroot/host option privesc; verify distro backport)")
    pv = parse_version_tuple(pkexec_ver)
    if pv and pv < (0, 120, 0, 0):
        advisories.append("polkit pkexec CVE-2021-4034 (PwnKit local privesc; verify distro backport)")
    gv = parse_version_tuple(glibc_ver)
    if gv and (2, 34, 0, 0) <= gv <= (2, 38, 0, 0):
        advisories.append("glibc CVE-2023-4911 (Looney Tunables ld.so buffer overflow; verify distro backport)")
    return advisories


def check_local_privesc_versions(root, add_finding):
    if root != "/":
        return
    sudo_ver = pkexec_ver = glibc_ver = ""
    if shutil.which("sudo"):
        rc, out = run_cmd(["sudo", "-V"], timeout=5)
        if rc == 0 and out:
            sudo_ver = out.splitlines()[0] if out.splitlines() else ""
    if shutil.which("pkexec"):
        rc, out = run_cmd(["pkexec", "--version"], timeout=5)
        if rc == 0:
            pkexec_ver = out
    if shutil.which("ldd"):
        rc, out = run_cmd(["ldd", "--version"], timeout=5)
        if rc == 0:
            glibc_ver = out
    advs = privesc_version_advisories(sudo_ver, pkexec_ver, glibc_ver)
    if advs:
        add_finding("INFO", "host.privesc.version_advisory", "local_privesc",
                    "Local privilege-escalation version advisory (verify distro patch level): " + "; ".join(advs),
                    recommendation="Confirm patched package versions (apt changelog / rpm -q --changelog) and upgrade sudo/polkit/glibc")


def check_history_cmdline_hidepid(root, add_finding):
    # Shell history token-like line counts (NEVER print matched lines or secret values)
    hist_paths = []
    for hname in (".bash_history", ".zsh_history", ".sh_history"):
        p_root = rpath(root, f"/root/{hname}")
        if os.path.isfile(p_root):
            hist_paths.append(p_root)
        hist_paths.extend(sorted(glob.glob(rpath(root, f"/home/*/{hname}"))))

    hist_hits = []
    for hp in hist_paths[:40]:
        if not os.access(hp, os.R_OK):
            continue
        disp = "/" + os.path.relpath(hp, root).replace(os.sep, "/") if root != "/" else hp
        count = 0
        txt = read_text(hp, 1048576)
        for line in txt.splitlines():
            if any(pat.search(line) for pat in HISTORY_SECRET_PATTERNS):
                count += 1
        if count > 0:
            hist_hits.append(f"{disp}({count})")
    if hist_hits:
        add_finding("WARN", "secrets.shell_history_tokens", "shell_history",
                    f"Shell history file(s) contain token/secret-like entries (file and count only, content omitted): {', '.join(hist_hits[:10])}",
                    recommendation="Rotate any exposed credentials and remove secret-bearing commands from history files")

    # Running process command line secrets (ONLY report pid, comm, and pattern kind)
    if root == "/" and os.path.isdir("/proc"):
        my_pid = os.getpid()
        skip_pids = {my_pid, os.getppid()}
        cmd_hits = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in skip_pids:
                continue
            clp = f"/proc/{pid}/cmdline"
            if not os.access(clp, os.R_OK):
                continue
            try:
                with open(clp, "rb") as f:
                    raw = f.read(8192)
                if not raw:
                    continue
                cl_str = raw.replace(b"\x00", b" ").decode("utf-8", "ignore")
                if "server-audit" in cl_str or "host_security_check.py" in cl_str:
                    continue
                for kind, pat in CMDLINE_SECRET_PATTERNS:
                    if pat.search(cl_str):
                        comm = read_text(f"/proc/{pid}/comm", 64).strip() or "unknown"
                        cmd_hits.append(f"pid={pid}({comm}:{kind})")
                        break
            except OSError:
                continue
            if len(cmd_hits) >= 15:
                break
        if cmd_hits:
            add_finding("WARN", "secrets.process_cmdline_exposure", "proc_cmdline",
                        f"Process command line(s) appear to contain inline credential/token patterns (values omitted): {', '.join(cmd_hits)}",
                        recommendation="Pass secrets via protected files (0600) or systemd LoadCredential instead of CLI flags")

    # /proc hidepid mount option
    mounts_p = rpath(root, "/proc/mounts")
    if os.path.isfile(mounts_p) and os.access(mounts_p, os.R_OK):
        for raw in read_text(mounts_p, 65536).splitlines():
            parts = raw.split()
            if len(parts) >= 4 and parts[1] == "/proc":
                opts = parts[3]
                if re.search(r"(^|,)hidepid=(2|invisible|1|noaccess)(,|$)", opts):
                    add_finding("PASS", "kernel.proc_hidepid_enabled", "/proc",
                                f"/proc mounted with hidepid restriction ({opts})", approval_required=False)
                else:
                    add_finding("INFO", "kernel.proc_hidepid_missing", "/proc",
                                "/proc is mounted without hidepid=2/invisible (other users can inspect process metadata)",
                                approval_required=False)
                break


PTH_SUSPICIOUS_RE = re.compile(
    r"(subprocess|os\.system|os\.popen|\burllib\b|http\.client|\bsocket\b|\bbase64\b|\bexec\s*\(|\beval\s*\(|\bcompile\s*\(|/proc/|\benviron\b|\bcurl\b|\bwget\b)",
)
OLLAMA_WILDCARD_RE = re.compile(
    r"OLLAMA_HOST\s*=\s*['\"]?(?:http://)?(?:\[::\]|0\.0\.0\.0|::|\*)(?::\d+)?(?:/|\s|['\"]|$)",
    re.I,
)
EBPF_HOOK_TYPES = {"kprobe", "tracepoint", "fentry", "fexit", "lsm"}


def check_python_pth_persistence(root, add_finding):
    pth_files = []
    seen = set()

    def add_pth(p):
        if p not in seen and os.path.isfile(p) and len(pth_files) < 200:
            seen.add(p)
            pth_files.append(p)

    for pat in (
        "/usr/lib/python*/dist-packages/*.pth",
        "/usr/lib/python*/site-packages/*.pth",
        "/usr/lib64/python*/site-packages/*.pth",
        "/usr/local/lib/python*/dist-packages/*.pth",
        "/usr/local/lib/python*/site-packages/*.pth",
    ):
        for p in sorted(glob.glob(rpath(root, pat))):
            add_pth(p)

    for base in ("/opt", "/srv"):
        bp = rpath(root, base)
        if not os.path.isdir(bp):
            continue
        base_d = os.path.normpath(bp).count(os.sep)
        for cur, dirs, files in os.walk(bp):
            if cur.count(os.sep) - base_d >= 6:
                dirs[:] = []
            else:
                dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", "__pycache__")]
            if os.path.basename(cur) in ("site-packages", "dist-packages"):
                for fn in sorted(files):
                    if fn.endswith(".pth"):
                        add_pth(os.path.join(cur, fn))

    suspicious = []
    for pf in pth_files:
        if not os.access(pf, os.R_OK):
            continue
        txt = read_text(pf, 65536)
        for raw in txt.splitlines():
            # Python executes .pth lines that start literally with "import " (case-sensitive)
            if raw.startswith("import ") and PTH_SUSPICIOUS_RE.search(raw):
                disp = "/" + os.path.relpath(pf, root).replace(os.sep, "/") if root != "/" else pf
                suspicious.append(disp)
                break

    if suspicious:
        add_finding(
            "FAIL",
            "supply_chain.python_suspicious_pth",
            "python_site_packages",
            f"Suspicious executable Python .pth file(s) detected (paths only, contents omitted): {', '.join(sorted(set(suspicious))[:10])}",
            recommendation="Inspect flagged .pth files immediately for supply-chain persistence or credential harvesters",
        )


def check_ai_runtime_exposure(root, add_finding):
    ollama_files = [
        rpath(root, "/etc/systemd/system/ollama.service"),
        rpath(root, "/usr/lib/systemd/system/ollama.service"),
        rpath(root, "/lib/systemd/system/ollama.service"),
    ]
    ollama_files.extend(sorted(glob.glob(rpath(root, "/etc/systemd/system/ollama.service.d/*.conf"))))
    ollama_wildcard = []
    for of in ollama_files:
        if not os.path.isfile(of) or not os.access(of, os.R_OK):
            continue
        txt = read_text(of, 32768)
        for raw in txt.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if OLLAMA_WILDCARD_RE.search(line):
                disp = "/" + os.path.relpath(of, root).replace(os.sep, "/") if root != "/" else of
                ollama_wildcard.append(disp)
                break
    if ollama_wildcard:
        add_finding(
            "WARN",
            "ai.ollama_wildcard_bind",
            "ollama",
            f"Ollama systemd unit configures wildcard OLLAMA_HOST binding: {', '.join(sorted(set(ollama_wildcard))[:5])}",
            recommendation="Bind OLLAMA_HOST to 127.0.0.1:11434 or a VPN interface and enforce reverse-proxy authentication",
        )

    if root != "/" or not os.path.isdir("/proc"):
        return

    my_pid = os.getpid()
    skip_pids = {my_pid, os.getppid()}
    vllm_hits = []
    mcp_hits = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid in skip_pids:
            continue
        clp = f"/proc/{pid}/cmdline"
        if not os.access(clp, os.R_OK):
            continue
        try:
            with open(clp, "rb") as f:
                raw = f.read(8192)
            if not raw:
                continue
            cl_str = raw.replace(b"\x00", b" ").decode("utf-8", "ignore")
            low = cl_str.lower()
            if "server-audit" in low or "host_security_check.py" in low:
                continue

            if ("vllm.entrypoints" in low or "vllm serve" in low) and "--api-key" not in low:
                m_host = re.search(r"--host(?:=|\s+)(\S+)", low)
                host_val = m_host.group(1).strip("[]'\"") if m_host else ""
                if host_val not in ("127.0.0.1", "localhost", "::1"):
                    vllm_hits.append(f"pid={pid}")

            is_mcp = bool(re.search(r"\b(fastmcp|modelcontextprotocol|mcp-server|mcp_server)\b", low) or re.search(r"(?:^|[/\s])mcp(?:\s|$)", low))
            is_net_mcp = bool(re.search(r"--transport(?:=|\s+)(?:sse|streamable-http|http)\b|\bstreamable-http\b|\b0\.0\.0\.0\b", low))
            if is_mcp and is_net_mcp:
                uid = "unknown"
                try:
                    uid = str(os.stat(f"/proc/{pid}").st_uid)
                except OSError:
                    pass
                mcp_hits.append(f"pid={pid}(uid={uid})")
        except OSError:
            continue
        if len(vllm_hits) >= 10 and len(mcp_hits) >= 10:
            break

    if vllm_hits:
        add_finding(
            "WARN",
            "ai.vllm_no_api_key",
            "vllm",
            f"Running vLLM server process(es) without --api-key and non-loopback host binding: {', '.join(vllm_hits[:10])}",
            recommendation="Bind vLLM to loopback/VPN and configure --api-key or authenticated reverse-proxy access",
        )
    if mcp_hits:
        add_finding(
            "WARN",
            "ai.mcp_network_server",
            "mcp",
            f"Network-exposed MCP server process(es) detected (arguments omitted): {', '.join(mcp_hits[:10])}",
            recommendation="Bind MCP HTTP/SSE servers to loopback, require auth, and avoid running as root or with docker.sock access",
        )


def check_ebpf_programs(root, add_finding):
    if root != "/":
        return
    bpf_dir = "/sys/fs/bpf"
    if os.path.isdir(bpf_dir) and os.access(bpf_dir, os.R_OK):
        try:
            entries = sorted(e for e in os.listdir(bpf_dir) if not e.startswith("."))
        except OSError:
            entries = []
        if entries:
            add_finding(
                "INFO",
                "kernel.ebpf_pinned_objects",
                bpf_dir,
                f"Pinned eBPF object(s) present under /sys/fs/bpf (count={len(entries)}): {', '.join(entries[:10])}",
                approval_required=False,
            )

    if shutil.which("bpftool") and hasattr(os, "geteuid") and os.geteuid() == 0:
        rc, out = run_cmd(["bpftool", "-j", "prog", "list"], timeout=5)
        if rc == 0 and out.strip():
            try:
                progs = json.loads(out)
            except ValueError:
                progs = []
            if isinstance(progs, list) and progs:
                hooks = []
                for p in progs:
                    if not isinstance(p, dict):
                        continue
                    ptype = str(p.get("type") or "").lower()
                    if ptype in EBPF_HOOK_TYPES:
                        pname = str(p.get("name") or "unnamed")
                        hooks.append(f"{ptype}:{pname}")
                detail = f"; hook programs={len(hooks)} ({', '.join(hooks[:10])})" if hooks else ""
                add_finding(
                    "INFO",
                    "kernel.ebpf_programs_loaded",
                    "ebpf",
                    f"Loaded eBPF programs detected via bpftool (total={len(progs)}{detail})",
                    approval_required=False,
                )


def main():
    parser = argparse.ArgumentParser(description="Package supply chain, mail server, DNS/time, and secret exposure checks.")
    parser.add_argument("--root", default="/", help="Root filesystem prefix (for fixture testing).")
    args = parser.parse_args()
    root = args.root or "/"

    findings = []
    partial_coverage = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=True):
        findings.append({
            "level": level,
            "id": fid,
            "category": "host_security",
            "target": target,
            "message": message,
            "evidence": evidence,
            "risk": risk,
            "recommendation": recommendation,
            "fixability": fixability,
            "approval_required": bool(approval_required),
        })

    check_supply_chain(root, add_finding)
    check_python_pth_persistence(root, add_finding)
    check_mail_servers(root, add_finding)
    check_dns_and_time(root, add_finding)
    check_local_privesc_versions(root, add_finding)
    check_ai_runtime_exposure(root, add_finding)
    check_ebpf_programs(root, add_finding)
    check_history_cmdline_hidepid(root, add_finding)

    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"host_security": "verified"},
        "meta": {},
    }))


if __name__ == "__main__":
    main()
