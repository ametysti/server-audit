import argparse
import glob
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys


def rpath(root, abs_path):
    return os.path.join(root, abs_path.lstrip("/"))


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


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


def ver_tuple(ver_str):
    nums = re.findall(r"\d+", str(ver_str or ""))
    return tuple(int(n) for n in nums[:3])


def parse_kv_sections(raw):
    inv = {}
    probes = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line == "@@SA_CBOM_INV@@":
            cur = "inv"
            buf = []
        elif line == "@@SA_CBOM_PROBES@@":
            if cur == "inv":
                try:
                    inv = json.loads("\n".join(buf) or "{}")
                except ValueError:
                    inv = {}
            cur = "probes"
            buf = []
        else:
            buf.append(line)
    if cur == "probes":
        try:
            probes = json.loads("\n".join(buf) or "{}")
        except ValueError:
            probes = {}
    elif cur == "inv":
        try:
            inv = json.loads("\n".join(buf) or "{}")
        except ValueError:
            inv = {}
    return inv, probes


def parse_semicolon_meta(raw):
    out = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def is_openssl_35_plus(vstr):
    t = ver_tuple(vstr)
    return len(t) >= 2 and (t[0] > 3 or (t[0] == 3 and t[1] >= 5))


def is_gnutls_pq(vstr):
    t = ver_tuple(vstr)
    return len(t) >= 3 and (t > (3, 8, 9) or t == (3, 8, 9))


def is_go_pq(vstr):
    t = ver_tuple(vstr)
    return len(t) >= 2 and (t[0] > 1 or (t[0] == 1 and t[1] >= 24))


def is_jdk_pq(vstr):
    t = ver_tuple(vstr)
    return len(t) >= 1 and t[0] >= 24


def detect_tls_libraries(root, inventory, add_finding, cbom_entries):
    # Host runtimes
    if root == "/":
        # OpenSSL
        ossl_ver = os.environ.get("SA_OSSL_VER", "")
        ossl_pq = os.environ.get("SA_HAS_OSSL_PQ", "false") == "true"
        if ossl_ver:
            cbom_entries.append({
                "id": "lib:openssl:host",
                "protocol": "TLS",
                "endpoint_class": "host_library",
                "target": "openssl",
                "purpose": "key_establishment",
                "hndl_relevant": True,
                "algorithm": "X25519MLKEM768" if ossl_pq else "X25519/ECDH",
                "library": ossl_ver,
                "pq_status": "hybrid-pq" if ossl_pq else "classical",
                "verified_live": False,
            })

        # Python SSL
        py_ossl = ssl.OPENSSL_VERSION
        py_pq = is_openssl_35_plus(py_ossl)
        cbom_entries.append({
            "id": "lib:python-ssl:host",
            "protocol": "TLS",
            "endpoint_class": "runtime_library",
            "target": "python3",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": "X25519MLKEM768" if py_pq else "classical",
            "library": py_ossl,
            "pq_status": "hybrid-pq" if py_pq else "classical",
            "verified_live": False,
        })

        # GnuTLS
        if shutil.which("gnutls-cli"):
            rc, out = run_cmd(["gnutls-cli", "--version"], timeout=5)
            if rc == 0 and out.strip():
                gv = out.splitlines()[0].strip()
                gpq = is_gnutls_pq(gv)
                cbom_entries.append({
                    "id": "lib:gnutls:host",
                    "protocol": "TLS",
                    "endpoint_class": "host_library",
                    "target": "gnutls",
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "X25519MLKEM768" if gpq else "classical",
                    "library": gv,
                    "pq_status": "hybrid-pq" if gpq else "classical",
                    "verified_live": False,
                })

        # Node.js
        if shutil.which("node"):
            rc, out = run_cmd(["node", "-p", "process.version + '|' + process.versions.openssl"], timeout=5)
            if rc == 0 and "|" in out:
                nv, no = out.strip().split("|", 1)
                npq = is_openssl_35_plus(no)
                cbom_entries.append({
                    "id": "lib:node:host",
                    "protocol": "TLS",
                    "endpoint_class": "runtime_library",
                    "target": "node",
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "X25519MLKEM768" if npq else "classical",
                    "library": f"Node {nv} / OpenSSL {no}",
                    "pq_status": "hybrid-pq" if npq else "classical",
                    "verified_live": False,
                })

        # Java
        if shutil.which("java"):
            try:
                r = subprocess.run(["java", "-version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5, check=False)
                jout = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
                first_j = jout.splitlines()[0] if jout else ""
                m_j = re.search(r'"(\d+[\d._]*)"', first_j)
                if m_j:
                    jv = m_j.group(1)
                    jpq = is_jdk_pq(jv)
                    cbom_entries.append({
                        "id": "lib:java:host",
                        "protocol": "TLS",
                        "endpoint_class": "runtime_library",
                        "target": "java",
                        "purpose": "key_establishment",
                        "hndl_relevant": True,
                        "algorithm": "X25519MLKEM768" if jpq else "classical",
                        "library": f"JDK {jv}",
                        "pq_status": "hybrid-pq" if jpq else "classical",
                        "verified_live": False,
                    })
            except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
                pass

    # Per-service binaries from inventory (Go, ldd OpenSSL/GnuTLS/wolfSSL/BoringSSL)
    seen_exes = set()
    for svc in (inventory.get("services") or []):
        if not isinstance(svc, dict):
            continue
        sid = str(svc.get("id") or "unknown")
        bin_info = svc.get("binary") if isinstance(svc.get("binary"), dict) else {}
        go_ver = str(bin_info.get("go_version") or "")
        if go_ver and go_ver.startswith("go"):
            gpq = is_go_pq(go_ver)
            cbom_entries.append({
                "id": f"svc:go:{sid}",
                "protocol": "TLS",
                "endpoint_class": str(svc.get("category") or "service"),
                "target": sid,
                "purpose": "key_establishment",
                "hndl_relevant": True,
                "algorithm": "X25519MLKEM768" if gpq else "classical",
                "library": go_ver,
                "pq_status": "hybrid-pq" if gpq else "classical",
                "verified_live": False,
            })
            continue
        exe = str(bin_info.get("path") or "")
        if root == "/" and exe and exe not in seen_exes and len(seen_exes) < 30 and os.path.isfile(exe) and shutil.which("ldd"):
            seen_exes.add(exe)
            rc_l, out_l = run_cmd(["ldd", exe], timeout=4)
            if rc_l != 0 or not out_l:
                continue
            low_l = out_l.lower()
            libs_found = []
            if "libssl.so" in low_l:
                libs_found.append("openssl")
            if "libgnutls.so" in low_l:
                libs_found.append("gnutls")
            if "libwolfssl.so" in low_l:
                libs_found.append("wolfssl")
            if libs_found:
                ossl_pq = os.environ.get("SA_HAS_OSSL_PQ", "false") == "true"
                lib_lbl = ",".join(libs_found)
                pq_st = "hybrid-pq" if ("openssl" in libs_found and ossl_pq) else "unknown"
                cbom_entries.append({
                    "id": f"svc:lib:{sid}",
                    "protocol": "TLS",
                    "endpoint_class": str(svc.get("category") or "service"),
                    "target": sid,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "X25519MLKEM768" if pq_st == "hybrid-pq" else "unknown",
                    "library": lib_lbl,
                    "pq_status": pq_st,
                    "verified_live": False,
                })

    # Detect rustls in discovered Cargo.lock artifacts
    for art in (inventory.get("language_artifacts_and_sboms") or []):
        if not isinstance(art, dict):
            continue
        apath = str(art.get("path") or "")
        if apath.endswith("Cargo.lock") and os.path.isfile(apath) and os.access(apath, os.R_OK):
            txt = read_text(apath, 262144)
            m_rl = re.search(r'name\s*=\s*"rustls"\s*\nversion\s*=\s*"([^"]+)"', txt)
            if m_rl:
                rv = m_rl.group(1)
                rt = ver_tuple(rv)
                has_awslc = 'name = "aws-lc-rs"' in txt
                rpq = has_awslc and rt >= (0, 23, 13)
                cbom_entries.append({
                    "id": f"lib:rustls:{apath}",
                    "protocol": "TLS",
                    "endpoint_class": "application_artifact",
                    "target": apath,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "X25519MLKEM768" if rpq else "classical",
                    "library": f"rustls {rv}" + (" (aws-lc-rs)" if has_awslc else ""),
                    "pq_status": "hybrid-pq" if rpq else "classical",
                    "verified_live": False,
                })


def check_extra_tls_stacks(root, add_finding, cbom_entries):
    ossl_pq = os.environ.get("SA_HAS_OSSL_PQ", "false") == "true"

    # Postfix TLS policy
    pf_main = rpath(root, "/etc/postfix/main.cf")
    if os.path.isfile(pf_main) and os.access(pf_main, os.R_OK):
        txt = read_text(pf_main, 131072)
        m_proto = re.search(r"^\s*smtpd_tls_protocols\s*=\s*([^\r\n]+)", txt, re.M | re.I)
        m_mand = re.search(r"^\s*smtpd_tls_mandatory_protocols\s*=\s*([^\r\n]+)", txt, re.M | re.I)
        pval = (m_mand.group(1) if m_mand else (m_proto.group(1) if m_proto else "")).strip()
        if re.search(r"!TLSv1\.3\b", pval, re.I):
            add_finding("WARN", "crypto.postfix.tls13_disabled", pf_main,
                        f"Postfix disables TLSv1.3 ({pval}); blocks X25519MLKEM768 PQ",
                        recommendation="Allow TLSv1.3 in Postfix TLS protocol settings")
        cbom_entries.append({
            "id": "svc:postfix:smtp-tls",
            "protocol": "SMTP/STARTTLS",
            "endpoint_class": "mail_server",
            "target": pf_main,
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": "X25519MLKEM768" if (ossl_pq and "!TLSv1.3" not in pval) else "classical",
            "library": "OpenSSL (Postfix)",
            "pq_status": "hybrid-pq" if (ossl_pq and "!TLSv1.3" not in pval) else "classical",
            "verified_live": False,
        })

    # Dovecot TLS policy
    dc_files = [rpath(root, "/etc/dovecot/dovecot.conf")] + sorted(glob.glob(rpath(root, "/etc/dovecot/conf.d/*.conf")))
    dc_txt = ""
    for df in dc_files:
        if os.path.isfile(df) and os.access(df, os.R_OK):
            dc_txt += "\n" + read_text(df, 65536)
    if dc_txt.strip():
        m_min = re.search(r"^\s*ssl_min_protocol\s*=\s*(\S+)", dc_txt, re.M | re.I)
        min_p = m_min.group(1) if m_min else "default"
        if re.match(r"^TLSv1(\.1)?$", min_p, re.I):
            add_finding("FAIL", "crypto.dovecot.legacy_tls", "/etc/dovecot",
                        f"Dovecot allows deprecated TLS protocol (ssl_min_protocol={min_p})",
                        recommendation="Set ssl_min_protocol = TLSv1.2 or TLSv1.3")
        cbom_entries.append({
            "id": "svc:dovecot:imap-tls",
            "protocol": "IMAPS/POP3S",
            "endpoint_class": "mail_server",
            "target": "/etc/dovecot",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": "X25519MLKEM768" if ossl_pq else "classical",
            "library": "OpenSSL (Dovecot)",
            "pq_status": "hybrid-pq" if ossl_pq else "classical",
            "verified_live": False,
        })

    # Mosquitto MQTT
    mq_files = [rpath(root, "/etc/mosquitto/mosquitto.conf")] + sorted(glob.glob(rpath(root, "/etc/mosquitto/conf.d/*.conf")))
    mq_txt = ""
    for mf in mq_files:
        if os.path.isfile(mf) and os.access(mf, os.R_OK):
            mq_txt += "\n" + read_text(mf, 65536)
    if mq_txt.strip():
        if re.search(r"^\s*allow_anonymous\s+true\b", mq_txt, re.M | re.I):
            add_finding("WARN", "crypto.mqtt.allow_anonymous", "/etc/mosquitto",
                        "Mosquitto MQTT broker enables allow_anonymous true",
                        recommendation="Disable anonymous access and require authentication with TLS")
        m_tv = re.search(r"^\s*tls_version\s+(\S+)", mq_txt, re.M | re.I)
        tv = m_tv.group(1) if m_tv else "default"
        if tv in ("tlsv1", "tlsv1.1"):
            add_finding("FAIL", "crypto.mqtt.legacy_tls", "/etc/mosquitto",
                        f"Mosquitto configures deprecated tls_version {tv}")
        cbom_entries.append({
            "id": "svc:mosquitto:mqtt-tls",
            "protocol": "MQTTS",
            "endpoint_class": "message_broker",
            "target": "/etc/mosquitto",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": "X25519MLKEM768" if (ossl_pq and tv not in ("tlsv1", "tlsv1.1", "tlsv1.2")) else "classical",
            "library": "OpenSSL (Mosquitto)",
            "pq_status": "hybrid-pq" if (ossl_pq and tv not in ("tlsv1", "tlsv1.1", "tlsv1.2")) else "classical",
            "verified_live": False,
        })

    # RabbitMQ / Kafka / NATS
    rmq_cfg = rpath(root, "/etc/rabbitmq/rabbitmq.conf")
    if os.path.isfile(rmq_cfg) and os.access(rmq_cfg, os.R_OK):
        rtxt = read_text(rmq_cfg, 65536)
        has_ssl = bool(re.search(r"^\s*listeners\.ssl\b", rtxt, re.M))
        cbom_entries.append({
            "id": "svc:rabbitmq:amqp-tls",
            "protocol": "AMQPS" if has_ssl else "AMQP",
            "endpoint_class": "message_broker",
            "target": rmq_cfg,
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": "unknown" if has_ssl else "plaintext",
            "library": "Erlang/OTP ssl",
            "pq_status": "unknown",
            "verified_live": False,
        })

    for kcfg in (rpath(root, "/etc/kafka/server.properties"), rpath(root, "/opt/kafka/config/server.properties")):
        if os.path.isfile(kcfg) and os.access(kcfg, os.R_OK):
            ktxt = read_text(kcfg, 65536)
            m_kp = re.search(r"^\s*ssl\.enabled\.protocols\s*=\s*([^\r\n]+)", ktxt, re.M)
            kval = m_kp.group(1).strip() if m_kp else "default"
            if re.search(r"TLSv1(\.1)?([^0-9.]|$)", kval):
                add_finding("FAIL", "crypto.kafka.legacy_tls", kcfg, f"Kafka enables legacy TLS protocol(s): {kval}")
            cbom_entries.append({
                "id": "svc:kafka:tls",
                "protocol": "Kafka/TLS",
                "endpoint_class": "message_broker",
                "target": kcfg,
                "purpose": "key_establishment",
                "hndl_relevant": True,
                "algorithm": "unknown",
                "library": "Java JSSE",
                "pq_status": "unknown",
                "verified_live": False,
            })

    for ncfg in sorted(glob.glob(rpath(root, "/etc/nats/*.conf"))):
        if os.path.isfile(ncfg) and os.access(ncfg, os.R_OK):
            ntxt = read_text(ncfg, 65536)
            if re.search(r"\btls\s*\{", ntxt):
                cbom_entries.append({
                    "id": f"svc:nats:{ncfg}",
                    "protocol": "NATS/TLS",
                    "endpoint_class": "message_broker",
                    "target": ncfg,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "unknown",
                    "library": "Go crypto/tls",
                    "pq_status": "unknown",
                    "verified_live": False,
                })

    # etcd / Kubernetes API
    for kman in sorted(glob.glob(rpath(root, "/etc/kubernetes/manifests/*.yaml"))):
        if os.path.isfile(kman) and os.access(kman, os.R_OK):
            ktxt = read_text(kman, 65536)
            if "kube-apiserver" in os.path.basename(kman):
                if re.search(r"--tls-min-version=VersionTLS1[01]\b", ktxt):
                    add_finding("FAIL", "crypto.k8s.legacy_tls", kman, "kube-apiserver configures deprecated TLS 1.0/1.1 minimum version")
                cbom_entries.append({
                    "id": "svc:k8s:apiserver",
                    "protocol": "HTTPS/gRPC",
                    "endpoint_class": "control_plane",
                    "target": kman,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "unknown",
                    "library": "Go crypto/tls",
                    "pq_status": "unknown",
                    "verified_live": False,
                })
            elif "etcd" in os.path.basename(kman):
                cbom_entries.append({
                    "id": "svc:etcd:tls",
                    "protocol": "gRPC/TLS",
                    "endpoint_class": "control_plane",
                    "target": kman,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "unknown",
                    "library": "Go crypto/tls",
                    "pq_status": "unknown",
                    "verified_live": False,
                })

    # OpenLDAP slapd
    ldap_files = sorted(glob.glob(rpath(root, "/etc/ldap/slapd.d/cn=config.ldif"))) + sorted(glob.glob(rpath(root, "/etc/openldap/slapd.d/cn=config.ldif"))) + [rpath(root, "/etc/ldap/slapd.conf"), rpath(root, "/etc/openldap/slapd.conf")]
    for lf in ldap_files:
        if os.path.isfile(lf) and os.access(lf, os.R_OK):
            ltxt = read_text(lf, 65536)
            has_tls = bool(re.search(r"(olcTLSCertificateFile|TLSCertificateFile)", ltxt))
            if has_tls:
                cbom_entries.append({
                    "id": "svc:ldap:starttls",
                    "protocol": "LDAP/StartTLS",
                    "endpoint_class": "directory_service",
                    "target": lf,
                    "purpose": "key_establishment",
                    "hndl_relevant": True,
                    "algorithm": "unknown",
                    "library": "OpenSSL/GnuTLS (slapd)",
                    "pq_status": "unknown",
                    "verified_live": False,
                })
            break


def check_client_outbound_tls(root, add_finding):
    scan_files = []
    for p in ("/etc/crontab",):
        fp = rpath(root, p)
        if os.path.isfile(fp):
            scan_files.append((p, fp, "cron"))
    for d, kind in (
        ("/etc/cron.d", "cron"),
        ("/etc/cron.daily", "cron"),
        ("/etc/cron.hourly", "cron"),
        ("/etc/cron.weekly", "cron"),
        ("/etc/cron.monthly", "cron"),
        ("/etc/systemd/system", "systemd"),
    ):
        dp = rpath(root, d)
        if not os.path.isdir(dp):
            continue
        for cur, dirs, files in os.walk(dp):
            dirs[:] = [x for x in sorted(dirs) if not x.endswith(".wants")]
            for fn in sorted(files):
                if kind == "systemd" and not fn.endswith((".service", ".conf")):
                    continue
                fp = os.path.join(cur, fn)
                if os.path.isfile(fp):
                    disp = "/" + os.path.relpath(fp, root).replace(os.sep, "/") if root != "/" else fp
                    scan_files.append((disp, fp, kind))
                    if len(scan_files) >= 200:
                        break
            if len(scan_files) >= 200:
                break

    # Also check app .env files (NEVER emit secret values)
    for d in ("/var/www", "/srv", "/opt"):
        dp = rpath(root, d)
        if not os.path.isdir(dp):
            continue
        base_d = os.path.normpath(dp).count(os.sep)
        for cur, dirs, files in os.walk(dp):
            if cur.count(os.sep) - base_d >= 3:
                dirs[:] = []
            else:
                dirs[:] = [x for x in sorted(dirs) if x not in (".git", "node_modules", "vendor", "venv", ".venv")]
            for fn in sorted(files):
                if (fn == ".env" or fn.startswith(".env.")) and not fn.endswith((".example", ".sample", ".template")):
                    fp = os.path.join(cur, fn)
                    disp = "/" + os.path.relpath(fp, root).replace(os.sep, "/") if root != "/" else fp
                    scan_files.append((disp, fp, "env"))

    node_disabled = []
    py_disabled = []
    git_disabled = []
    insecure_dl = []
    db_disable = []
    db_prefer = []
    db_verify_ca = []

    for disp, fp, kind in scan_files:
        if not os.access(fp, os.R_OK):
            continue
        txt = read_text(fp, 65536)
        for raw in txt.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.search(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?\b", line):
                node_disabled.append(disp)
            if re.search(r"PYTHONHTTPSVERIFY\s*=\s*['\"]?0['\"]?\b", line):
                py_disabled.append(disp)
            if re.search(r"GIT_SSL_NO_VERIFY\s*=\s*['\"]?(1|true)['\"]?\b", line, re.I):
                git_disabled.append(disp)
            if kind in ("cron", "systemd"):
                if re.search(r"\bcurl\b[^#\n]*(\s-[A-Za-z]*k\b|--insecure\b)", line) or re.search(r"\bwget\b[^#\n]*--no-check-certificate\b", line):
                    insecure_dl.append(disp)
            m_db = re.search(r"\bssl[-_]?mode\s*=\s*([a-zA-Z0-9-]+)", line, re.I)
            if m_db:
                mode = m_db.group(1).lower()
                if not re.search(r"(localhost|127\.0\.0\.1|::1)", line, re.I):
                    if mode in ("disable", "disabled"):
                        db_disable.append(disp)
                    elif mode in ("allow", "prefer"):
                        db_prefer.append(disp)
                    elif mode == "verify-ca":
                        db_verify_ca.append(disp)

    if node_disabled:
        add_finding("FAIL", "crypto.client_tls.node_reject_unauthorized_disabled", "client_tls",
                    f"NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification in: {', '.join(sorted(set(node_disabled))[:8])}",
                    recommendation="Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and trust the proper CA bundle instead")
    if py_disabled:
        add_finding("FAIL", "crypto.client_tls.python_https_verify_disabled", "client_tls",
                    f"PYTHONHTTPSVERIFY=0 disables TLS verification in: {', '.join(sorted(set(py_disabled))[:8])}",
                    recommendation="Remove PYTHONHTTPSVERIFY=0 and configure SSL_CERT_FILE/system CA bundle")
    if git_disabled:
        add_finding("WARN", "crypto.client_tls.git_ssl_no_verify", "client_tls",
                    f"GIT_SSL_NO_VERIFY disables Git TLS verification in: {', '.join(sorted(set(git_disabled))[:8])}",
                    recommendation="Remove GIT_SSL_NO_VERIFY and configure proper CA trust")
    if insecure_dl:
        add_finding("WARN", "crypto.client_tls.insecure_download_flag", "client_tls",
                    f"curl -k/--insecure or wget --no-check-certificate found in scheduled/service file(s): {', '.join(sorted(set(insecure_dl))[:8])}",
                    recommendation="Remove insecure TLS bypass flags and validate server certificates")
    if db_disable:
        add_finding("WARN", "crypto.client_tls.db_sslmode_weak", "client_tls",
                    f"Non-loopback DB client config disables TLS (sslmode=disable; file path only): {', '.join(sorted(set(db_disable))[:8])}",
                    recommendation="Use sslmode=verify-full for remote database connections")
    if db_prefer:
        add_finding("INFO", "crypto.client_tls.db_sslmode_prefer", "client_tls",
                    f"Non-loopback DB client config uses sslmode=allow/prefer (allows fallback to plaintext; file path only): {', '.join(sorted(set(db_prefer))[:8])}",
                    approval_required=False)
    if db_verify_ca:
        add_finding("INFO", "crypto.client_tls.db_sslmode_verify_ca", "client_tls",
                    f"DB client config uses sslmode=verify-ca without hostname verification: {', '.join(sorted(set(db_verify_ca))[:8])}",
                    approval_required=False)

    # Reverse-proxy upstream TLS verification disabled
    proxy_no_verify = []
    for pdir, pat in (
        ("/etc/nginx", r"^\s*proxy_ssl_verify\s+off\s*;"),
        ("/etc/haproxy", r"\bssl\s+verify\s+none\b"),
        ("/etc/apache2", r"^\s*SSLProxyVerify\s+none\b"),
        ("/etc/httpd", r"^\s*SSLProxyVerify\s+none\b"),
    ):
        dp = rpath(root, pdir)
        if not os.path.isdir(dp):
            continue
        for cur, _, files in os.walk(dp):
            for fn in sorted(files):
                fp = os.path.join(cur, fn)
                if not os.path.isfile(fp) or not os.access(fp, os.R_OK):
                    continue
                txt = read_text(fp, 65536)
                for raw in txt.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if re.search(pat, line, re.I):
                        if pdir == "/etc/haproxy" and re.search(r"\b(127\.0\.0\.1|::1|localhost):\d+", line, re.I):
                            continue
                        disp = "/" + os.path.relpath(fp, root).replace(os.sep, "/") if root != "/" else fp
                        proxy_no_verify.append(disp)
                        break
    if proxy_no_verify:
        add_finding("WARN", "crypto.client_tls.upstream_verify_disabled", "client_tls",
                    f"Reverse proxy disables upstream TLS certificate verification in: {', '.join(sorted(set(proxy_no_verify))[:8])}",
                    recommendation="Enable upstream TLS verification with trusted CA certificates")

    # System OpenSSL client config forcing classical-only groups
    ossl_pq = os.environ.get("SA_HAS_OSSL_PQ", "false") == "true"
    if ossl_pq:
        for ocnf in ("/etc/ssl/openssl.cnf", "/etc/crypto-policies/back-ends/opensslcnf.config"):
            fp = rpath(root, ocnf)
            if not os.path.isfile(fp) or not os.access(fp, os.R_OK):
                continue
            txt = read_text(fp, 65536)
            for raw in txt.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^(Groups|Curves)\s*=", line, re.I) and "x25519mlkem768" not in line.lower():
                    add_finding("WARN", "crypto.client_tls.openssl_cnf_classical_only", ocnf,
                                f"System OpenSSL config {ocnf} restricts Groups/Curves without X25519MLKEM768",
                                recommendation="Include X25519MLKEM768 in Groups or rely on OpenSSL 3.5+ defaults")
                    break


def check_artifact_signing_and_wrapping(root, add_finding, cbom_entries):
    # Package repo signing keys
    apt_trusted = rpath(root, "/etc/apt/trusted.gpg")
    if os.path.isfile(apt_trusted) and os.path.getsize(apt_trusted) > 0:
        cbom_entries.append({
            "id": "sign:apt:trusted_gpg",
            "protocol": "OpenPGP",
            "endpoint_class": "package_signing",
            "target": "/etc/apt/trusted.gpg",
            "purpose": "artifact_signing",
            "hndl_relevant": False,
            "algorithm": "RSA/Ed25519 (classical OpenPGP)",
            "library": "apt/gpgv",
            "pq_status": "classical",
            "verified_live": False,
        })
    if glob.glob(rpath(root, "/etc/apt/trusted.gpg.d/*")):
        cbom_entries.append({
            "id": "sign:apt:trusted_gpg_d",
            "protocol": "OpenPGP",
            "endpoint_class": "package_signing",
            "target": "/etc/apt/trusted.gpg.d",
            "purpose": "artifact_signing",
            "hndl_relevant": False,
            "algorithm": "RSA/Ed25519 (classical OpenPGP)",
            "library": "apt/gpgv",
            "pq_status": "classical",
            "verified_live": False,
        })
    if glob.glob(rpath(root, "/etc/pki/rpm-gpg/*")):
        cbom_entries.append({
            "id": "sign:rpm:gpg",
            "protocol": "OpenPGP",
            "endpoint_class": "package_signing",
            "target": "/etc/pki/rpm-gpg",
            "purpose": "artifact_signing",
            "hndl_relevant": False,
            "algorithm": "RSA/Ed25519 (classical OpenPGP)",
            "library": "rpm",
            "pq_status": "classical",
            "verified_live": False,
        })
    if glob.glob(rpath(root, "/etc/apk/keys/*")):
        cbom_entries.append({
            "id": "sign:apk:keys",
            "protocol": "RSA/SHA256",
            "endpoint_class": "package_signing",
            "target": "/etc/apk/keys",
            "purpose": "artifact_signing",
            "hndl_relevant": False,
            "algorithm": "RSA-4096 (classical)",
            "library": "apk",
            "pq_status": "classical",
            "verified_live": False,
        })

    # Container image signature policy
    cpol = rpath(root, "/etc/containers/policy.json")
    if os.path.isfile(cpol) and os.access(cpol, os.R_OK):
        try:
            doc = json.loads(read_text(cpol, 65536))
            defs = doc.get("default") or []
            if any(isinstance(d, dict) and d.get("type") == "insecureAcceptAnything" for d in defs):
                add_finding("INFO", "crypto.signing.container_policy_unsigned", "/etc/containers/policy.json",
                            "Container image policy defaults to insecureAcceptAnything (unsigned images accepted)",
                            approval_required=False)
            cbom_entries.append({
                "id": "sign:container:policy",
                "protocol": "Sigstore/GPG",
                "endpoint_class": "container_policy",
                "target": "/etc/containers/policy.json",
                "purpose": "artifact_signing",
                "hndl_relevant": False,
                "algorithm": "unsigned" if any(isinstance(d, dict) and d.get("type") == "insecureAcceptAnything" for d in defs) else "configured",
                "library": "containers-image",
                "pq_status": "unknown",
                "verified_live": False,
            })
        except ValueError:
            pass

    # Backup encryption & key wrapping
    for bt in ("restic", "borg", "kopia"):
        if root == "/" and shutil.which(bt):
            cbom_entries.append({
                "id": f"backup:sym:{bt}",
                "protocol": "AEAD",
                "endpoint_class": "backup_encryption",
                "target": bt,
                "purpose": "symmetric_encryption",
                "hndl_relevant": False,
                "algorithm": "AES-256/ChaCha20-Poly1305",
                "library": bt,
                "pq_status": "pq-safe-symmetric",
                "verified_live": False,
            })

    bkp_scan = []
    for pat in ("/etc/restic*", "/etc/borg*", "/etc/backup*", "/etc/systemd/system/*backup*", "/etc/systemd/system/*restic*", "/etc/systemd/system/*borg*"):
        for p in sorted(glob.glob(rpath(root, pat))):
            if os.path.isfile(p):
                bkp_scan.append(p)
            elif os.path.isdir(p):
                for cur, _, files in os.walk(p):
                    for fn in sorted(files):
                        bkp_scan.append(os.path.join(cur, fn))

    classical_wrap_hits = []
    world_readable_key_files = []
    for bp in bkp_scan[:60]:
        if not os.access(bp, os.R_OK):
            continue
        disp = "/" + os.path.relpath(bp, root).replace(os.sep, "/") if root != "/" else bp
        txt = read_text(bp, 65536)
        if re.search(r"\bage1[0-9a-z]{50,}\b", txt) and "age1pq1" not in txt:
            classical_wrap_hits.append(f"{disp}(age-x25519)")
            cbom_entries.append({
                "id": f"backup:wrap:{disp}",
                "protocol": "age",
                "endpoint_class": "backup_key_wrapping",
                "target": disp,
                "purpose": "key_wrapping",
                "hndl_relevant": True,
                "algorithm": "X25519",
                "library": "age",
                "pq_status": "classical",
                "verified_live": False,
            })
        elif re.search(r"\bgpg\b.*(--encrypt|-e\b)", txt):
            classical_wrap_hits.append(f"{disp}(gpg)")
            cbom_entries.append({
                "id": f"backup:wrap:{disp}",
                "protocol": "OpenPGP",
                "endpoint_class": "backup_key_wrapping",
                "target": disp,
                "purpose": "key_wrapping",
                "hndl_relevant": True,
                "algorithm": "RSA/ECC (classical OpenPGP)",
                "library": "gpg",
                "pq_status": "classical",
                "verified_live": False,
            })
        m_pwf = re.search(r"\b(?:RESTIC_PASSWORD_FILE|BORG_PASSPHRASE_FILE|KOPIA_PASSWORD_FILE)\s*=\s*['\"]?([^'\"\s]+)", txt)
        if m_pwf:
            kf = m_pwf.group(1)
            kfp = rpath(root, kf) if root != "/" else kf
            if os.path.isfile(kfp):
                try:
                    mode = stat.S_IMODE(os.stat(kfp).st_mode)
                    if mode & 0o004:
                        world_readable_key_files.append(kf)
                    else:
                        add_finding("INFO", "crypto.backup.local_key_storage", kf,
                                    f"Backup key file stored locally at {kf} (mode={oct(mode)}; ensure offline recovery copy exists)",
                                    approval_required=False)
                except OSError:
                    pass
    if classical_wrap_hits:
        add_finding("INFO", "crypto.backup.classical_key_wrapping", "backups",
                    f"Long-lived backup key wrapping uses classical asymmetric scheme(s): {', '.join(sorted(set(classical_wrap_hits))[:6])} (symmetric backup encryption itself is PQ-safe)",
                    approval_required=False)
    if world_readable_key_files:
        add_finding("FAIL", "crypto.backup.world_readable_key_file", "backups",
                    f"Backup key file(s) are world-readable: {', '.join(sorted(set(world_readable_key_files))[:6])}",
                    recommendation="Restrict backup key files to chmod 0600")

    # Git signing config metadata
    git_cfgs = [rpath(root, "/etc/gitconfig"), rpath(root, "/root/.gitconfig")] + sorted(glob.glob(rpath(root, "/home/*/.gitconfig")))
    for gc in git_cfgs[:20]:
        if not os.path.isfile(gc) or not os.access(gc, os.R_OK):
            continue
        disp = "/" + os.path.relpath(gc, root).replace(os.sep, "/") if root != "/" else gc
        gtxt = read_text(gc, 16384)
        if re.search(r"^\s*signingkey\s*=", gtxt, re.M | re.I):
            m_fmt = re.search(r"^\s*format\s*=\s*(\S+)", gtxt, re.M | re.I)
            gfmt = m_fmt.group(1) if m_fmt else "openpgp"
            cbom_entries.append({
                "id": f"sign:git:{disp}",
                "protocol": f"git-{gfmt}",
                "endpoint_class": "artifact_signing",
                "target": disp,
                "purpose": "artifact_signing",
                "hndl_relevant": False,
                "algorithm": gfmt,
                "library": "git",
                "pq_status": "classical",
                "verified_live": False,
            })


def collect_ssh_and_vpn_cbom(cbom_entries):
    ssh_meta = parse_semicolon_meta(os.environ.get("SA_SSH_META", ""))
    if ssh_meta:
        kex = ssh_meta.get("kex", "unknown")
        kex_pq = "hybrid-pq" if ("mlkem" in kex or "sntrup" in kex) else ("classical" if kex != "unknown" else "unknown")
        cbom_entries.append({
            "id": "svc:sshd:kex",
            "protocol": "SSH",
            "endpoint_class": "remote_access",
            "target": "sshd",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": kex,
            "library": ssh_meta.get("ver", "OpenSSH"),
            "pq_status": kex_pq,
            "verified_live": False,
        })
        pk_pq = ssh_meta.get("pubkey_pq", "unknown")
        cbom_entries.append({
            "id": "svc:sshd:auth",
            "protocol": "SSH",
            "endpoint_class": "remote_access",
            "target": "sshd",
            "purpose": "authentication_signature",
            "hndl_relevant": False,
            "algorithm": "mldsa+ed25519" if pk_pq == "true" else "ed25519/classical",
            "library": ssh_meta.get("ver", "OpenSSH"),
            "pq_status": "hybrid-pq" if pk_pq == "true" else ("classical" if pk_pq == "false" else "unknown"),
            "verified_live": False,
        })

    wg_meta = parse_semicolon_meta(os.environ.get("SA_WG_SUMMARY", ""))
    try:
        wg_ifaces = int(wg_meta.get("ifaces", "0") or 0)
        wg_peers = int(wg_meta.get("peers", "0") or 0)
        wg_psk = int(wg_meta.get("psk", "0") or 0)
    except ValueError:
        wg_ifaces, wg_peers, wg_psk = 0, 0, 0
    if wg_ifaces > 0:
        rp = wg_meta.get("rosenpass", "false") == "true"
        if wg_peers > 0 and wg_psk == wg_peers:
            wg_pq = "hybrid-pq"
            wg_alg = "Noise_IK_25519+Rosenpass-PSK" if rp else "Noise_IK_25519+static-PSK256"
        else:
            wg_pq = "classical"
            wg_alg = "Noise_IK_25519"
        cbom_entries.append({
            "id": "svc:wireguard:kex",
            "protocol": "WireGuard",
            "endpoint_class": "vpn",
            "target": "wireguard",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": wg_alg,
            "library": "kernel-wireguard",
            "pq_status": wg_pq,
            "verified_live": False,
        })

    ts_ver = os.environ.get("SA_TAILSCALE_VER", "")
    if ts_ver:
        try:
            ts_act = int(os.environ.get("SA_TAILSCALE_ACTIVE_PEERS", "0") or 0)
            ts_pq = int(os.environ.get("SA_TAILSCALE_PQ_PEERS", "0") or 0)
            ts_cl = int(os.environ.get("SA_TAILSCALE_CL_PEERS", "0") or 0)
        except ValueError:
            ts_act, ts_pq, ts_cl = 0, 0, 0
        m_tv = re.match(r"^v?(\d+)\.(\d+)", ts_ver)
        ts_cap = bool(m_tv and (int(m_tv.group(1)) > 1 or (int(m_tv.group(1)) == 1 and int(m_tv.group(2)) >= 106)))
        if ts_act > 0 and ts_cl == 0 and ts_pq > 0:
            st = "hybrid-pq"
            alg = "ML-KEM-768+X25519"
        elif ts_act > 0 and ts_cl > 0:
            st = "classical"
            alg = "mixed-hybrid-pq/classical"
        elif ts_cap:
            st = "hybrid-pq"
            alg = "ML-KEM-768+X25519 (capable)"
        else:
            st = "classical"
            alg = "WireGuard-X25519"
        cbom_entries.append({
            "id": "svc:tailscale:kex",
            "protocol": "Tailscale/WireGuard",
            "endpoint_class": "vpn",
            "target": "tailscale",
            "purpose": "key_establishment",
            "hndl_relevant": True,
            "algorithm": alg,
            "library": f"tailscaled {ts_ver}",
            "pq_status": st,
            "verified_live": ts_act > 0,
        })


def main():
    parser = argparse.ArgumentParser(description="Cryptographic inventory (CBOM), extra TLS stacks, client TLS, and artifact signing audit.")
    parser.add_argument("--root", default="/", help="Root filesystem prefix (for fixture testing).")
    args = parser.parse_args()
    root = args.root or "/"

    raw_in = sys.stdin.read() if not sys.stdin.isatty() else ""
    inventory, probe_data = parse_kv_sections(raw_in)

    findings = []
    partial_coverage = []
    cbom_entries = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=True):
        findings.append({
            "level": level,
            "id": fid,
            "category": "crypto",
            "target": target,
            "message": message,
            "evidence": evidence,
            "risk": risk,
            "recommendation": recommendation,
            "fixability": fixability,
            "approval_required": bool(approval_required),
        })

    detect_tls_libraries(root, inventory, add_finding, cbom_entries)
    check_extra_tls_stacks(root, add_finding, cbom_entries)
    check_client_outbound_tls(root, add_finding)
    check_artifact_signing_and_wrapping(root, add_finding, cbom_entries)
    collect_ssh_and_vpn_cbom(cbom_entries)

    # Merge any live s_client probe CBOM entries
    for pe in ((probe_data.get("meta") or {}).get("cbom_entries") or []):
        if isinstance(pe, dict):
            cbom_entries.append(pe)

    # Deduplicate by id (prefer verified_live=True)
    by_id = {}
    for e in cbom_entries:
        eid = str(e.get("id") or "")
        if not eid:
            continue
        if eid not in by_id or (e.get("verified_live") and not by_id[eid].get("verified_live")):
            by_id[eid] = e
    dedup_entries = [by_id[k] for k in sorted(by_id.keys())]

    by_pq = {}
    by_purpose = {}
    hndl_classical = 0
    verified_live = 0
    for e in dedup_entries:
        ps = str(e.get("pq_status") or "unknown")
        pp = str(e.get("purpose") or "unknown")
        by_pq[ps] = by_pq.get(ps, 0) + 1
        by_purpose[pp] = by_purpose.get(pp, 0) + 1
        if e.get("hndl_relevant") and ps == "classical":
            hndl_classical += 1
        if e.get("verified_live"):
            verified_live += 1

    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"cbom": "verified"},
        "meta": {
            "cbom_entries": dedup_entries,
            "cbom_summary": {
                "total": len(dedup_entries),
                "by_pq_status": by_pq,
                "by_purpose": by_purpose,
                "hndl_relevant_classical": hndl_classical,
                "verified_live": verified_live,
            },
        },
    }))


if __name__ == "__main__":
    main()
