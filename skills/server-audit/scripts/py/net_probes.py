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


if len(sys.argv) > 1 and sys.argv[1] == "--test-parse-cookie":
    raw = sys.stdin.read().strip()
    print(json.dumps(parse_set_cookie_flags(raw)))
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--test-classify-ip":
    raw = sys.stdin.read().strip()
    print(json.dumps({"class": classify_dns_ip(raw)}))
    sys.exit(0)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not silently follow cross-host redirects during scoped probes.
        return None


def probe_http(url, add_finding, add_partial):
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


def run_cmd(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=False)
        return r.returncode, r.stdout or ""
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return 127, ""


def probe_dns(domain, add_finding, add_partial):
    res = {"domain": domain, "status": "ok", "caa_present": None, "dnssec_ad": None, "internal_ips": []}
    if not shutil.which("dig"):
        add_partial("http_tls_dns", "missing_tool", f"dig not installed; DNS CAA/DNSSEC probe skipped for {domain}")
        res["status"] = "missing_tool"
        return res

    # CAA
    rc_caa, out_caa = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "CAA"])
    if rc_caa == 0:
        has_caa = bool(out_caa.strip())
        res["caa_present"] = has_caa
        if not has_caa:
            add_finding("INFO", "dns.missing_caa", domain, f"Domain {domain} has no CAA DNS record restricting certificate issuers", approval_required=False)
    else:
        add_partial("http_tls_dns", "dns_query_failed", f"CAA lookup failed for {domain}")

    # DNSSEC AD flag
    rc_sec, out_sec = run_cmd(["dig", "+dnssec", "+time=5", "+tries=1", domain, "A"])
    if rc_sec == 0:
        has_ad = bool(re.search(r"flags:.*\bad\b", out_sec))
        res["dnssec_ad"] = has_ad
        if not has_ad:
            add_finding("INFO", "dns.dnssec_unverified", domain, f"DNSSEC authenticated data (AD) flag not set for {domain}", approval_required=False)

    # CNAME dangling check
    rc_cn, out_cn = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, "CNAME"])
    if rc_cn == 0 and out_cn.strip():
        target = out_cn.splitlines()[0].strip().rstrip(".")
        if target:
            rc_t, out_t = run_cmd(["dig", "+time=5", "+tries=1", target, "A"])
            if rc_t == 0 and "status: NXDOMAIN" in out_t:
                add_finding("FAIL", "dns.dangling_cname", domain, f"Possible dangling CNAME: {domain} points to {target} which returned NXDOMAIN",
                            risk="Subdomain takeover risk", recommendation="Remove stale CNAME or reclaim target resource")

    # Internal / private IP exposure in public A/AAAA records
    for rtype in ("A", "AAAA"):
        rc_a, out_a = run_cmd(["dig", "+short", "+time=5", "+tries=1", domain, rtype])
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
    return res


def main():
    http_urls = [u.strip() for u in os.environ.get("SA_PROBE_HTTP_URLS", "").splitlines() if u.strip()]
    dns_domains = [d.strip() for d in os.environ.get("SA_PROBE_DNS_DOMAINS", "").splitlines() if d.strip()]

    findings = []
    partial_coverage = []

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

    http_results = [probe_http(u, add_finding, add_partial) for u in http_urls]
    dns_results = [probe_dns(d, add_finding, add_partial) for d in dns_domains]

    cov = "verified" if (http_results or dns_results) and not partial_coverage else ("partial" if (http_results or dns_results) else "unverified")
    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"http_tls_dns": cov},
        "meta": {
            "http_probes": http_results,
            "dns_probes": dns_results,
        },
    }))


if __name__ == "__main__":
    main()
