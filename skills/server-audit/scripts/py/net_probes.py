import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request


def parse_set_cookie_flags(header_val):
    # Strictly extracts cookie name and security attribute flags;
    # NEVER returns or stores the cookie value.
    parts = [p.strip() for p in (header_val or "").split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name = parts[0].split("=", 1)[0].strip()
    if not name:
        return None
    attrs_low = [p.lower() for p in parts[1:]]
    has_secure = "secure" in attrs_low
    has_httponly = "httponly" in attrs_low
    samesite = "missing"
    for a in attrs_low:
        if a.startswith("samesite="):
            samesite = a.split("=", 1)[1].strip() or "empty"
            break
    return {
        "name": name,
        "secure": has_secure,
        "httponly": has_httponly,
        "samesite": samesite,
    }


def classify_dns_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "cgnat_private_overlay"
    if ip.version == 6 and ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
        return "private_overlay"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return "private_or_internal"
    return "public"


def _parse_pem_cert_info(pem_text, role="leaf"):
    info = {
        "role": role,
        "sig_alg": "unknown",
        "key_type": "unknown",
        "key_bits": None,
        "days_left": None,
    }
    if not shutil.which("openssl"):
        return info
    try:
        r = subprocess.run(
            ["openssl", "x509", "-noout", "-text", "-enddate"],
            input=pem_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
        if r.returncode != 0 or not r.stdout:
            return info
        txt = r.stdout
        m_sig = re.search(r"Signature Algorithm:\s*([^\r\n]+)", txt)
        if m_sig:
            info["sig_alg"] = m_sig.group(1).strip()
        m_pk = re.search(r"Public Key Algorithm:\s*([^\r\n]+)", txt)
        if m_pk:
            info["key_type"] = m_pk.group(1).strip()
        m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", txt)
        if m_bits:
            info["key_bits"] = int(m_bits.group(1))
        m_na = re.search(r"notAfter=([^\r\n]+)", txt)
        if m_na:
            raw_na = re.sub(r"\s+", " ", m_na.group(1).strip())
            try:
                exp_dt = datetime.datetime.strptime(raw_na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                info["days_left"] = (exp_dt - datetime.datetime.now(datetime.timezone.utc)).days
            except ValueError:
                pass
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        pass
    return info


def parse_sclient_output(stdout_text, stderr_text="", parse_pems=True):
    combined = (stdout_text or "") + "\n" + (stderr_text or "")
    res = {
        "connected": False,
        "protocol": "unknown",
        "cipher": "unknown",
        "group": "unknown",
        "pq_negotiated": False,
        "peer_sig_type": "unknown",
        "session_ticket_seen": False,
        "ticket_lifetime_sec": None,
        "early_data_max": 0,
        "ocsp_stapling": "unknown",
        "certs": [],
    }

    has_connected = bool(re.search(r"\bCONNECTED\(", combined))
    has_fail = bool(re.search(
        r"(handshake failure|no peer certificate available|alert handshake failure|no ciphers available|no protocols available|wrong version number|connect:errno=)",
        combined, re.I,
    ))

    m_proto = re.search(r"^\s*Protocol\s*:\s*([^\s,]+)", combined, re.M)
    if not m_proto:
        m_proto = re.search(r"New,\s*(TLSv[0-9.]+),\s*Cipher is\s*([^\r\n]+)", combined)
        if m_proto:
            res["protocol"] = m_proto.group(1).strip()
            res["cipher"] = m_proto.group(2).strip()
    else:
        res["protocol"] = m_proto.group(1).strip()

    if res["cipher"] == "unknown":
        m_ciph = re.search(r"^\s*Cipher\s*:\s*([^\s,]+)", combined, re.M)
        if m_ciph:
            res["cipher"] = m_ciph.group(1).strip()

    if has_connected and not has_fail and res["cipher"] not in ("unknown", "0000", "(NONE)"):
        res["connected"] = True
    elif res["protocol"].startswith("TLSv") and res["cipher"] not in ("unknown", "0000", "(NONE)") and not has_fail:
        res["connected"] = True

    m_grp = re.search(r"Negotiated TLS1\.3 group:\s*([^\r\n]+)", combined, re.I)
    if not m_grp:
        m_grp = re.search(r"(?:Server|Peer) Temp Key:\s*([^\r\n]+)", combined, re.I)
    if m_grp:
        raw_g = m_grp.group(1).strip()
        res["group"] = raw_g
        low_g = raw_g.lower()
        if "mlkem" in low_g or "kyber" in low_g or "sntrup" in low_g or "x25519mlkem768" in low_g:
            res["pq_negotiated"] = True

    m_sig = re.search(r"Peer signature type:\s*([^\r\n]+)", combined, re.I)
    if m_sig:
        res["peer_sig_type"] = m_sig.group(1).strip()

    if re.search(r"Post-Handshake New Session Ticket|TLS session ticket lifetime hint:", combined, re.I):
        res["session_ticket_seen"] = True
    m_lt = re.search(r"TLS session ticket lifetime hint:\s*(\d+)", combined, re.I)
    if m_lt:
        res["ticket_lifetime_sec"] = int(m_lt.group(1))
    else:
        m_lt2 = re.search(r"Timeout\s*:\s*(\d+)\s*\(sec\)", combined, re.I)
        if m_lt2 and res["session_ticket_seen"]:
            res["ticket_lifetime_sec"] = int(m_lt2.group(1))

    m_ed = re.search(r"Max Early Data:\s*(\d+)", combined, re.I)
    if m_ed:
        res["early_data_max"] = int(m_ed.group(1))
    elif re.search(r"Early data was accepted", combined, re.I):
        res["early_data_max"] = 1

    if re.search(r"OCSP Response Status:\s*successful", combined, re.I):
        res["ocsp_stapling"] = "present"
    elif re.search(r"OCSP response:\s*no response sent", combined, re.I):
        res["ocsp_stapling"] = "absent"

    if parse_pems:
        pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", combined, re.S)
        for idx, pem in enumerate(pems[:6]):
            role = "leaf" if idx == 0 else ("intermediate" if idx < len(pems) - 1 else "root")
            res["certs"].append(_parse_pem_cert_info(pem, role=role))
    else:
        # Lightweight summary parse for canned offline test text without real PEMs
        for m_c in re.finditer(r"Signature Algorithm:\s*([^\r\n]+)", combined):
            res["certs"].append({
                "role": "leaf" if not res["certs"] else "intermediate",
                "sig_alg": m_c.group(1).strip(),
                "key_type": "unknown",
                "key_bits": None,
                "days_left": None,
            })

    return res


if len(sys.argv) > 1 and sys.argv[1] == "--test-parse-cookie":
    raw = sys.stdin.read().strip()
    print(json.dumps(parse_set_cookie_flags(raw)))
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--test-classify-ip":
    raw = sys.stdin.read().strip()
    print(json.dumps({"class": classify_dns_ip(raw)}))
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--test-parse-sclient":
    raw = sys.stdin.read()
    print(json.dumps(parse_sclient_output(raw, parse_pems=False)))
    sys.exit(0)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not silently follow cross-host redirects during scoped probes.
        return None


def run_cmd(cmd, timeout=10, input_text=None):
    try:
        r = subprocess.run(
            cmd,
            input=input_text,
            stdin=subprocess.DEVNULL if input_text is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return 127, "", ""


def local_openssl_has_pq():
    env_flag = os.environ.get("SA_HAS_OSSL_PQ", "")
    if env_flag in ("true", "false"):
        return env_flag == "true"
    if not shutil.which("openssl"):
        return False
    _, out, _ = run_cmd(["openssl", "list", "-kem-algorithms"], timeout=5)
    return "x25519mlkem768" in out.lower()


def probe_tls_endpoint(host, port, target_label, servername=None, starttls=None, add_finding=None, add_partial=None, cbom_entries=None):
    if not shutil.which("openssl"):
        if add_partial:
            add_partial("http_tls_dns", "missing_tool", f"openssl not installed; live s_client probe skipped for {target_label}")
        return {"target": target_label, "status": "missing_tool"}

    has_pq = local_openssl_has_pq()
    connect_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    base_cmd = ["openssl", "s_client", "-connect", f"{connect_host}:{port}"]
    if servername:
        base_cmd.extend(["-servername", servername])
    if starttls:
        base_cmd.extend(["-starttls", starttls])

    summary = {
        "target": target_label,
        "local_openssl_pq": has_pq,
        "pq_accepted": None,
        "pq_group": "unknown",
        "classical_tls13_accepted": None,
        "tls12_accepted": None,
        "ocsp_stapling": "unknown",
        "early_data_max": 0,
        "ticket_lifetime_sec": None,
        "peer_sig_type": "unknown",
        "certs": [],
    }

    primary_parsed = None
    if has_pq:
        _, so, se = run_cmd(base_cmd + ["-tls1_3", "-groups", "X25519MLKEM768", "-status", "-showcerts"], timeout=8, input_text="Q\n")
        p_pq = parse_sclient_output(so, se, parse_pems=True)
        summary["pq_accepted"] = bool(p_pq["connected"] and p_pq["pq_negotiated"])
        summary["pq_group"] = p_pq["group"]
        if p_pq["connected"] and p_pq["pq_negotiated"]:
            primary_parsed = p_pq
            if add_finding:
                add_finding("PASS", "http_tls.pq_kex_negotiated", target_label,
                            f"Live TLS probe negotiated hybrid PQ group ({p_pq['group']}) on {target_label}",
                            approval_required=False)
        else:
            if add_finding:
                add_finding("WARN", "http_tls.pq_kex_unsupported", target_label,
                            f"Live TLS probe did not negotiate X25519MLKEM768 on {target_label}",
                            recommendation="Enable OpenSSL 3.5+ / Go 1.24+ / X25519MLKEM768 group on TLS terminator",
                            fixability="manual", approval_required=True)
    else:
        if add_partial:
            add_partial("http_tls_dns", "local_openssl_no_pq", f"Local openssl lacks X25519MLKEM768; cannot verify PQ offer against {target_label}")

    # Classical-only TLS 1.3 offer (downgrade surface, INFO never FAIL)
    cl_args = ["-tls1_3", "-groups", "X25519:P-256"]
    if primary_parsed is None:
        cl_args.extend(["-status", "-showcerts"])
    _, so_cl, se_cl = run_cmd(base_cmd + cl_args, timeout=8, input_text="Q\n")
    p_cl = parse_sclient_output(so_cl, se_cl, parse_pems=(primary_parsed is None))
    summary["classical_tls13_accepted"] = bool(p_cl["connected"])
    if p_cl["connected"]:
        if primary_parsed is None:
            primary_parsed = p_cl
        if add_finding:
            add_finding("INFO", "http_tls.classical_kex_accepted", target_label,
                        f"Endpoint {target_label} accepts classical-only TLS 1.3 group ({p_cl['group']}; downgrade surface, INFO for client compatibility)",
                        approval_required=False)

    # TLS 1.2 offer
    _, so_12, se_12 = run_cmd(base_cmd + ["-tls1_2"], timeout=8, input_text="Q\n")
    p_12 = parse_sclient_output(so_12, se_12, parse_pems=False)
    summary["tls12_accepted"] = bool(p_12["connected"])
    if p_12["connected"] and add_finding:
        add_finding("INFO", "http_tls.tls12_accepted", target_label,
                    f"Endpoint {target_label} still accepts TLS 1.2 (classical-only key exchange)",
                    approval_required=False)

    if primary_parsed is not None:
        summary["ocsp_stapling"] = primary_parsed["ocsp_stapling"]
        summary["early_data_max"] = primary_parsed["early_data_max"]
        summary["ticket_lifetime_sec"] = primary_parsed["ticket_lifetime_sec"]
        summary["peer_sig_type"] = primary_parsed["peer_sig_type"]
        summary["certs"] = primary_parsed["certs"]

        if primary_parsed["early_data_max"] > 0 and add_finding:
            add_finding("WARN", "http_tls.tls13_early_data_enabled", target_label,
                        f"Endpoint {target_label} advertises TLS 1.3 0-RTT early data (Max Early Data={primary_parsed['early_data_max']}; replay risk)",
                        recommendation="Disable 0-RTT early data unless requests are strictly idempotent and replay-protected",
                        fixability="manual", approval_required=True)

        lt = primary_parsed["ticket_lifetime_sec"]
        if lt is not None and lt > 86400 and add_finding:
            add_finding("WARN", "http_tls.session_ticket_long_lifetime", target_label,
                        f"Endpoint {target_label} advertises long TLS session ticket lifetime ({lt}s > 86400s)",
                        recommendation="Lower session ticket lifetime and rotate ticket keys regularly",
                        fixability="manual", approval_required=True)

        if primary_parsed["ocsp_stapling"] == "present" and add_finding:
            add_finding("PASS", "http_tls.ocsp_stapling_present", target_label,
                        f"OCSP stapling response present on {target_label}", approval_required=False)
        elif primary_parsed["ocsp_stapling"] == "absent" and add_finding:
            add_finding("INFO", "http_tls.ocsp_stapling_absent", target_label,
                        f"OCSP stapling not sent by {target_label}", approval_required=False)

        leaf_sig = "unknown"
        for c in primary_parsed["certs"]:
            role = c.get("role", "unknown")
            days_left = c.get("days_left")
            sig_alg = str(c.get("sig_alg") or "unknown")
            key_bits = c.get("key_bits")
            key_type = str(c.get("key_type") or "")
            if role == "leaf":
                leaf_sig = sig_alg
            if days_left is not None and add_finding:
                if days_left < 0:
                    add_finding("FAIL", "http_tls.chain_cert_expired", target_label,
                                f"{role.capitalize()} certificate in chain is expired ({days_left}d) on {target_label}")
                elif days_left < 14:
                    add_finding("WARN", "http_tls.chain_cert_expiring_soon", target_label,
                                f"{role.capitalize()} certificate in chain expires in {days_left} day(s) on {target_label}")
            if re.search(r"(sha1|md5)", sig_alg, re.I) and add_finding:
                add_finding("FAIL", "http_tls.weak_chain_sig_alg", target_label,
                            f"{role.capitalize()} certificate uses weak signature algorithm ({sig_alg}) on {target_label}")
            if "rsa" in key_type.lower() and key_bits is not None and key_bits < 2048 and add_finding:
                add_finding("FAIL", "http_tls.weak_chain_key", target_label,
                            f"{role.capitalize()} certificate uses weak RSA key ({key_bits}-bit) on {target_label}")

        # Report authentication/signatures as classical INFO (expected today)
        auth_alg = primary_parsed["peer_sig_type"] if primary_parsed["peer_sig_type"] != "unknown" else leaf_sig
        if auth_alg and auth_alg != "unknown":
            auth_pq = "hybrid-pq" if re.search(r"mldsa|ml-dsa|slh-dsa", auth_alg, re.I) else "classical"
            if auth_pq == "classical" and add_finding:
                add_finding("INFO", "http_tls.auth_classical_expected", target_label,
                            f"TLS authentication on {target_label} uses classical signature ({auth_alg}); expected while public PQ certificates are not yet deployable",
                            approval_required=False)

        if cbom_entries is not None:
            kex_alg = primary_parsed["group"]
            pq_st = "hybrid-pq" if summary["pq_accepted"] else ("classical" if summary["pq_accepted"] is False else "unknown")
            cbom_entries.append({
                "id": f"tls:kex:{target_label}",
                "protocol": primary_parsed["protocol"],
                "endpoint_class": "tls_endpoint_live",
                "target": target_label,
                "purpose": "key_establishment",
                "hndl_relevant": True,
                "algorithm": kex_alg if kex_alg != "unknown" else "unknown",
                "library": "openssl-s_client",
                "pq_status": pq_st,
                "verified_live": True,
            })
            cbom_entries.append({
                "id": f"tls:auth:{target_label}",
                "protocol": primary_parsed["protocol"],
                "endpoint_class": "tls_endpoint_live",
                "target": target_label,
                "purpose": "authentication_signature",
                "hndl_relevant": False,
                "algorithm": auth_alg,
                "library": "openssl-s_client",
                "pq_status": "hybrid-pq" if re.search(r"mldsa|ml-dsa|slh-dsa", str(auth_alg), re.I) else ("classical" if auth_alg != "unknown" else "unknown"),
                "verified_live": True,
            })

    return summary


def probe_http(url, add_finding, add_partial, cbom_entries=None):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        add_partial("http_tls_dns", "invalid_url", f"Invalid --probe-http URL: {url}")
        return {"url": url, "status": "error"}

    result = {"url": url, "scheme": parsed.scheme, "host": host, "status": "ok"}

    # Direct TLS inspection for https://
    if parsed.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["tls_version"] = ssock.version() or "unknown"
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                        days_left = (exp_dt - datetime.datetime.now(datetime.timezone.utc)).days
                        result["cert_days_left"] = days_left
                        if days_left < 0:
                            add_finding("FAIL", "http_tls.cert_expired", url, f"TLS certificate expired ({days_left}d) for {host}")
                        elif days_left < 14:
                            add_finding("WARN", "http_tls.cert_expiring_soon", url, f"TLS certificate expires in {days_left} day(s) for {host}")
                    if result["tls_version"] in ("TLSv1", "TLSv1.1"):
                        add_finding("FAIL", "http_tls.legacy_tls", url, f"Endpoint {url} negotiated deprecated {result['tls_version']}")
        except ssl.SSLCertVerificationError as e:
            add_finding("FAIL", "http_tls.cert_verify_failed", url, f"TLS certificate verification/hostname check failed for {url}: {e}")
            result["tls_verify"] = "failed"
        except Exception as e:
            add_partial("http_tls_dns", "tls_probe_failed", f"{url}: {e}")
            result["tls_verify"] = "error"

        result["tls_live"] = probe_tls_endpoint(
            host, port, url, servername=host, starttls=None,
            add_finding=add_finding, add_partial=add_partial, cbom_entries=cbom_entries,
        )

    opener = urllib.request.build_opener(NoRedirectHandler())
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "server-audit-probe"})
    headers = None
    try:
        with opener.open(req, timeout=10) as resp:
            result["http_code"] = resp.getcode()
            headers = resp.headers
    except urllib.error.HTTPError as e:
        result["http_code"] = e.code
        headers = e.headers
    except Exception as e:
        add_partial("http_tls_dns", "http_probe_failed", f"{url}: {e}")
        result["status"] = "unreachable"
        return result

    if headers is None:
        return result

    hsts = headers.get("Strict-Transport-Security", "")
    csp = headers.get("Content-Security-Policy", "")
    xcto = headers.get("X-Content-Type-Options", "")
    if parsed.scheme == "https":
        if not hsts:
            add_finding("WARN", "http_tls.missing_hsts", url, f"HTTPS endpoint {url} is missing Strict-Transport-Security header")
        else:
            result["hsts"] = True
    if not csp:
        add_finding("INFO", "http_tls.missing_csp", url, f"Endpoint {url} is missing Content-Security-Policy header", approval_required=False)
    else:
        result["csp"] = True
        m_script = re.search(r"script-src\s+([^;]+)", csp, re.I)
        if m_script and ("'unsafe-inline'" in m_script.group(1) or "'unsafe-eval'" in m_script.group(1)):
            add_finding("WARN", "http_tls.weak_csp", url, f"CSP script-src allows unsafe-inline or unsafe-eval on {url}")
    if xcto.lower() != "nosniff":
        add_finding("INFO", "http_tls.missing_xcto", url, f"Endpoint {url} does not send X-Content-Type-Options: nosniff", approval_required=False)

    set_cookies = headers.get_all("Set-Cookie") or []
    cookie_meta = []
    for sc in set_cookies[:20]:
        parsed_c = parse_set_cookie_flags(sc)
        if not parsed_c:
            continue
        cookie_meta.append(parsed_c)
        missing_flags = []
        if parsed.scheme == "https" and not parsed_c["secure"]:
            missing_flags.append("Secure")
        if not parsed_c["httponly"]:
            missing_flags.append("HttpOnly")
        if parsed_c["samesite"] == "missing":
            missing_flags.append("SameSite")
        if missing_flags:
            add_finding(
                "WARN",
                "http_tls.cookie_missing_flags",
                url,
                f"Cookie '{parsed_c['name']}' on {url} is missing attribute(s): {', '.join(missing_flags)} (value omitted)",
                recommendation="Set Secure, HttpOnly, and appropriate SameSite attributes on session/auth cookies",
            )
    result["cookies"] = cookie_meta
    return result


LOCAL_TLS_PORTS = {
    443: None,
    8443: None,
    465: None,
    993: None,
    995: None,
    636: None,
    8883: None,
    2379: None,
    6443: None,
    587: "smtp",
    5432: "postgres",
}


def probe_local_tls_listeners(inventory, add_finding, add_partial, cbom_entries):
    results = []
    seen = set()
    for l in (inventory.get("listeners") or []):
        if not isinstance(l, dict) or l.get("proto") != "tcp":
            continue
        port = l.get("port")
        if port not in LOCAL_TLS_PORTS:
            continue
        bind = str(l.get("bind") or "")
        fam = str(l.get("family") or "ipv4")
        if bind in ("127.0.0.1", "0.0.0.0", "*", ""):
            conn_host = "127.0.0.1"
        elif bind in ("::1", "::", ":::"):
            conn_host = "::1"
        elif fam == "ipv6":
            conn_host = bind
        else:
            conn_host = bind
        key = (conn_host, int(port))
        if key in seen:
            continue
        seen.add(key)
        label = f"local:{port}"
        results.append(probe_tls_endpoint(
            conn_host, int(port), label, servername=None,
            starttls=LOCAL_TLS_PORTS[port],
            add_finding=add_finding, add_partial=add_partial, cbom_entries=cbom_entries,
        ))
    return results


def probe_cloud_metadata(add_finding):
    targets = [
        ("http://169.254.169.254/", "169.254.169.254"),
        ("http://[fd00:ec2::254]/", "fd00:ec2::254"),
        ("http://100.100.100.200/", "100.100.100.200"),
    ]
    results = []
    opener = urllib.request.build_opener(NoRedirectHandler())
    for url, label in targets:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "server-audit-probe"})
        code = None
        try:
            with opener.open(req, timeout=2) as resp:
                code = resp.getcode()
        except urllib.error.HTTPError as e:
            code = e.code
        except Exception:
            code = None
        if code is None:
            results.append({"endpoint": label, "reachable": False, "http_code": None})
            add_finding("PASS", "ssrf.metadata_unreachable", label,
                        f"Cloud metadata endpoint {label} is not reachable from host probe",
                        approval_required=False)
        elif code in (401, 403):
            results.append({"endpoint": label, "reachable": True, "http_code": code})
            add_finding("INFO", "ssrf.metadata_reachable_auth_required", label,
                        f"Cloud metadata endpoint {label} responded HTTP {code} (authentication/IMDSv2 required; body not read)",
                        approval_required=False)
        else:
            results.append({"endpoint": label, "reachable": True, "http_code": code})
            add_finding("WARN", "ssrf.metadata_imdsv1_reachable", label,
                        f"Cloud metadata endpoint {label} responded HTTP {code} without auth token (body not read)",
                        recommendation="Enforce IMDSv2 / hop-limit=1 and restrict OUTPUT/FORWARD egress to metadata endpoints",
                        fixability="manual", approval_required=True)
    return results


def probe_dns(domain, add_finding, add_partial):
    res = {"domain": domain, "status": "ok", "caa_present": None, "dnssec_ad": None, "internal_ips": [], "mail": {}}
    if not shutil.which("dig"):
        add_partial("http_tls_dns", "missing_tool", f"dig not installed; DNS CAA/DNSSEC probe skipped for {domain}")
        res["status"] = "missing_tool"
        return res

    # CAA
    rc_caa, out_caa, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "CAA"])
    if rc_caa == 0:
        has_caa = bool(out_caa.strip())
        res["caa_present"] = has_caa
        if not has_caa:
            add_finding("INFO", "dns.missing_caa", domain, f"Domain {domain} has no CAA DNS record restricting certificate issuers", approval_required=False)
    else:
        add_partial("http_tls_dns", "dns_query_failed", f"CAA lookup failed for {domain}")

    # DNSSEC AD flag
    rc_sec, out_sec, _ = run_cmd(["dig", "+dnssec", "+time=5", "+tries=1", domain, "A"])
    if rc_sec == 0:
        has_ad = bool(re.search(r"flags:.*\bad\b", out_sec))
        res["dnssec_ad"] = has_ad
        if not has_ad:
            add_finding("INFO", "dns.dnssec_unverified", domain, f"DNSSEC authenticated data (AD) flag not set for {domain}", approval_required=False)

    # CNAME dangling check
    rc_cn, out_cn, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "CNAME"])
    if rc_cn == 0 and out_cn.strip():
        target = out_cn.splitlines()[0].strip().rstrip(".")
        if target:
            rc_t, out_t, _ = run_cmd(["dig", "+time=5", "+tries=1", target, "A"])
            if rc_t == 0 and "status: NXDOMAIN" in out_t:
                add_finding("FAIL", "dns.dangling_cname", domain, f"Possible dangling CNAME: {domain} points to {target} which returned NXDOMAIN",
                            risk="Subdomain takeover risk", recommendation="Remove stale CNAME or reclaim target resource")

    # Internal / private IP exposure in public A/AAAA records
    for rtype in ("A", "AAAA"):
        rc_a, out_a, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, rtype])
        if rc_a == 0:
            for ln in out_a.splitlines():
                val = ln.strip()
                if not val or val.endswith("."):
                    continue
                cls = classify_dns_ip(val)
                if cls in ("private_or_internal", "cgnat_private_overlay", "private_overlay"):
                    res["internal_ips"].append(val)
    if res["internal_ips"]:
        add_finding("WARN", "dns.internal_ip_exposed", domain,
                    f"Public DNS lookup for {domain} returned private/internal IP address(es) (count={len(res['internal_ips'])}, class=internal)",
                    recommendation="Verify whether publishing internal/overlay addresses in DNS is intentional")

    # Mail DNS checks: MX, SPF, DMARC, DKIM, MTA-STS, DANE
    rc_mx, out_mx, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "MX"])
    mx_hosts = []
    if rc_mx == 0:
        for ln in out_mx.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[1].strip().rstrip("."):
                mx_hosts.append(parts[1].strip().rstrip("."))
    has_mx = bool(mx_hosts)
    res["mail"]["has_mx"] = has_mx

    rc_txt, out_txt, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "TXT"])
    spf_vals = []
    if rc_txt == 0:
        for ln in out_txt.splitlines():
            clean = ln.strip().strip('"').replace('" "', "")
            if clean.lower().startswith("v=spf1"):
                spf_vals.append(clean)
    res["mail"]["spf_present"] = bool(spf_vals)
    if not spf_vals:
        add_finding("WARN" if has_mx else "INFO", "dns.mail.missing_spf", domain,
                    f"Domain {domain} has no SPF (v=spf1) TXT record",
                    recommendation="Publish an SPF record restricting authorized mail senders",
                    approval_required=False)
    else:
        spf_low = spf_vals[0].lower()
        if "+all" in spf_low:
            add_finding("FAIL", "dns.mail.spf_plus_all", domain,
                        f"Domain {domain} SPF record ends with permissive +all (allows any sender)",
                        recommendation="Replace +all with ~all or -all")
        elif "?all" in spf_low:
            add_finding("WARN", "dns.mail.spf_neutral_all", domain,
                        f"Domain {domain} SPF record uses neutral ?all",
                        recommendation="Tighten SPF policy to ~all or -all")

    rc_dm, out_dm, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", f"_dmarc.{domain}", "TXT"])
    dmarc_val = ""
    if rc_dm == 0:
        for ln in out_dm.splitlines():
            clean = ln.strip().strip('"').replace('" "', "")
            if "v=dmarc1" in clean.lower():
                dmarc_val = clean
                break
    res["mail"]["dmarc_present"] = bool(dmarc_val)
    if not dmarc_val:
        add_finding("WARN" if has_mx else "INFO", "dns.mail.missing_dmarc", domain,
                    f"Domain {domain} has no DMARC record at _dmarc.{domain}",
                    recommendation="Publish a DMARC policy starting with p=none/quarantine and move to p=reject",
                    approval_required=False)
    elif re.search(r"\bp\s*=\s*none\b", dmarc_val, re.I):
        add_finding("INFO", "dns.mail.dmarc_p_none", domain,
                    f"Domain {domain} DMARC policy is p=none (monitoring only)",
                    approval_required=False)
    elif re.search(r"\bp\s*=\s*(quarantine|reject)\b", dmarc_val, re.I):
        add_finding("PASS", "dns.mail.dmarc_enforced", domain,
                    f"Domain {domain} publishes enforcing DMARC policy",
                    approval_required=False)

    if has_mx:
        dkim_found = []
        for sel in ("default", "selector1", "selector2", "google", "mail", "dkim", "s1", "s2"):
            rc_dk, out_dk, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", f"{sel}._domainkey.{domain}", "TXT"])
            if rc_dk == 0 and out_dk.strip():
                dkim_found.append(sel)
        res["mail"]["dkim_selectors_found"] = dkim_found
        if dkim_found:
            add_finding("PASS", "dns.mail.dkim_present", domain,
                        f"DKIM record found for {domain} (selector(s): {','.join(dkim_found)})",
                        approval_required=False)
        else:
            add_finding("INFO", "dns.mail.dkim_not_found_common", domain,
                        f"No DKIM record found on common selectors for {domain} (custom selector may be in use)",
                        approval_required=False)

        rc_sts, out_sts, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", f"_mta-sts.{domain}", "TXT"])
        has_sts = rc_sts == 0 and "v=stsv1" in out_sts.lower()
        res["mail"]["mta_sts_present"] = has_sts
        if has_sts:
            add_finding("PASS", "dns.mail.mta_sts_present", domain, f"MTA-STS record present for {domain}", approval_required=False)
        else:
            add_finding("INFO", "dns.mail.mta_sts_missing", domain, f"No MTA-STS record found at _mta-sts.{domain}", approval_required=False)

        first_mx = mx_hosts[0]
        rc_dane, out_dane, _ = run_cmd(["dig", "+short", "+time=5", "+tries=1", f"_25._tcp.{first_mx}", "TLSA"])
        has_dane = rc_dane == 0 and bool(out_dane.strip())
        res["mail"]["dane_present"] = has_dane
        if has_dane:
            add_finding("PASS", "dns.mail.dane_present", domain, f"DANE TLSA record present for primary MX of {domain}", approval_required=False)
        else:
            add_finding("INFO", "dns.mail.dane_missing", domain, f"No DANE TLSA record found for primary MX of {domain}", approval_required=False)

    return res


def main():
    http_urls = [u.strip() for u in os.environ.get("SA_PROBE_HTTP_URLS", "").splitlines() if u.strip()]
    dns_domains = [d.strip() for d in os.environ.get("SA_PROBE_DNS_DOMAINS", "").splitlines() if d.strip()]
    probe_tls_local = os.environ.get("SA_PROBE_TLS_LOCAL", "false") == "true"
    probe_metadata = os.environ.get("SA_PROBE_METADATA", "false") == "true"

    inv_raw = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    try:
        inventory = json.loads(inv_raw) if inv_raw else {}
    except ValueError:
        inventory = {}

    findings = []
    partial_coverage = []
    cbom_entries = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=False):
        findings.append({
            "level": level,
            "id": fid,
            "category": "http_tls_dns",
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

    http_results = [probe_http(u, add_finding, add_partial, cbom_entries=cbom_entries) for u in http_urls]
    dns_results = [probe_dns(d, add_finding, add_partial) for d in dns_domains]
    local_tls_results = probe_local_tls_listeners(inventory, add_finding, add_partial, cbom_entries) if probe_tls_local else []
    metadata_results = probe_cloud_metadata(add_finding) if probe_metadata else []

    any_ran = bool(http_results or dns_results or local_tls_results or metadata_results)
    cov = "verified" if any_ran and not partial_coverage else ("partial" if any_ran else "unverified")
    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"http_tls_dns": cov},
        "meta": {
            "http_probes": http_results,
            "dns_probes": dns_results,
            "local_tls_probes": local_tls_results,
            "metadata_probes": metadata_results,
            "cbom_entries": cbom_entries,
        },
    }))


if __name__ == "__main__":
    main()
