import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

BOUNDARY_INV = "@@SA_UPSTREAM_INV@@"
BOUNDARY_CVE = "@@SA_UPSTREAM_CVE@@"


def parse_sections(raw):
    inv_buf, cve_buf = [], []
    cur = None
    for line in raw.splitlines():
        if line == BOUNDARY_INV:
            cur = "inv"
        elif line == BOUNDARY_CVE:
            cur = "cve"
        elif cur == "inv":
            inv_buf.append(line)
        elif cur == "cve":
            cve_buf.append(line)
    try:
        inv = json.loads("\n".join(inv_buf).strip() or "{}")
    except ValueError:
        inv = {}
    try:
        cve = json.loads("\n".join(cve_buf).strip() or "{}")
    except ValueError:
        cve = {}
    return inv, cve


def fetch_text(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "server-audit"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def ver_tuple(v):
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in nums[:4])


def check_local_security_updates(add_finding):
    sec_pkgs = set()
    if shutil.which("apt-cache"):
        try:
            r = subprocess.run(
                ["apt", "list", "--upgradable"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=10, check=False,
            )
            if r.returncode == 0:
                for ln in (r.stdout or "").splitlines()[1:]:
                    if "-security" in ln.lower():
                        sec_pkgs.add(ln.split("/", 1)[0].strip())
        except Exception:
            pass
    elif shutil.which("dnf"):
        try:
            r = subprocess.run(
                ["dnf", "-q", "check-update", "--security", "--cacheonly"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, timeout=10, check=False,
            )
            if r.returncode == 100:
                for ln in (r.stdout or "").splitlines():
                    parts = ln.split()
                    if parts:
                        sec_pkgs.add(parts[0].split(".", 1)[0].strip())
        except Exception:
            pass
    return sec_pkgs


def main():
    raw = sys.stdin.read()
    inv, cve_data = parse_sections(raw)

    haproxy_ver = os.environ.get("SA_HAPROXY_VER", "").strip()
    vinyl_ver = os.environ.get("SA_VINYL_VER", "").strip()
    node_exp_ver = os.environ.get("SA_NODE_EXP_VER", "").strip()

    findings = []
    partial_coverage = []
    entries = []

    def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=True):
        findings.append({
            "level": level,
            "id": fid,
            "category": "upstream",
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

    # Allowed official endpoints per AGENTS.md:
    # 1. HAProxy -> https://www.haproxy.org/
    if haproxy_ver:
        branch = ".".join(haproxy_ver.split(".")[:2])
        try:
            html = re.sub(r"<[^>]*>", " ", fetch_text("https://www.haproxy.org/"))
            html = re.sub(r"\s+", " ", html)
            m = re.search(rf"{re.escape(branch)} \d{{4}}-\d{{2}}-\d{{2}} \d{{4}}-Q[1-4] \((?:LTS|stable)\) ({re.escape(branch)}\.\d+)", html)
            if m:
                latest = m.group(1)
                if haproxy_ver == latest:
                    add_finding("PASS", "upstream.haproxy_current", "haproxy", f"HAProxy {haproxy_ver} is the latest patch in branch {branch}", approval_required=False)
                    entries.append({"service": "haproxy", "installed": haproxy_ver, "latest": latest, "release_type": "current", "status": "verified"})
                else:
                    add_finding("WARN", "upstream.haproxy_outdated", "haproxy", f"HAProxy {haproxy_ver} behind latest {branch} patch ({latest})")
                    entries.append({"service": "haproxy", "installed": haproxy_ver, "latest": latest, "release_type": "unknown_check_changelog", "status": "verified"})
            else:
                add_partial("upstream", "parse_failed", f"Could not parse latest patch for HAProxy branch {branch}")
                entries.append({"service": "haproxy", "installed": haproxy_ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})
            lts_vers = re.findall(r"\d+\.\d+ \d{4}-\d{2}-\d{2} \d{4}-Q[1-4] \(LTS\) (\d+\.\d+\.\d+)", html)
            if lts_vers:
                newest_lts = sorted(set(lts_vers), key=ver_tuple)[-1]
                if ".".join(newest_lts.split(".")[:2]) != branch:
                    add_finding("INFO", "upstream.haproxy_new_lts", "haproxy", f"Newer HAProxy LTS branch available upstream: {newest_lts} (branch upgrade is manual)", approval_required=False)
        except Exception as e:
            add_finding("WARN", "upstream.haproxy_fetch_failed", "haproxy", f"Failed to fetch https://www.haproxy.org/ ({e})")
            add_partial("upstream", "fetch_failed", "https://www.haproxy.org/")
            entries.append({"service": "haproxy", "installed": haproxy_ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})

    # 2. Vinyl Cache -> https://vinyl-cache.org/releases/index.html
    if vinyl_ver:
        try:
            html = fetch_text("https://vinyl-cache.org/releases/index.html")
            vers = re.findall(r"vinyl-cache-(9\.\d+\.\d+)\.tgz", html)
            if vers:
                latest = sorted(set(vers), key=ver_tuple)[-1]
                if vinyl_ver == latest:
                    add_finding("PASS", "upstream.vinyl_current", "vinyl-cache", f"Vinyl Cache {vinyl_ver} is the latest stable 9.x release", approval_required=False)
                    entries.append({"service": "vinyl-cache", "installed": vinyl_ver, "latest": latest, "release_type": "current", "status": "verified"})
                else:
                    add_finding("WARN", "upstream.vinyl_outdated", "vinyl-cache", f"Vinyl Cache {vinyl_ver} behind latest stable ({latest})")
                    entries.append({"service": "vinyl-cache", "installed": vinyl_ver, "latest": latest, "release_type": "unknown_check_notes", "status": "verified"})
            else:
                add_partial("upstream", "parse_failed", "Could not parse Vinyl Cache releases index")
                entries.append({"service": "vinyl-cache", "installed": vinyl_ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})
        except Exception as e:
            add_finding("WARN", "upstream.vinyl_fetch_failed", "vinyl-cache", f"Failed to fetch https://vinyl-cache.org/releases/index.html ({e})")
            add_partial("upstream", "fetch_failed", "https://vinyl-cache.org/releases/index.html")
            entries.append({"service": "vinyl-cache", "installed": vinyl_ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})

    # 3. Prometheus node_exporter -> https://api.github.com/repos/prometheus/node_exporter/releases/latest
    if node_exp_ver:
        try:
            data = json.loads(fetch_text("https://api.github.com/repos/prometheus/node_exporter/releases/latest"))
            tag = str(data.get("tag_name") or "").lstrip("v")
            body = str(data.get("body") or "")
            is_sec = bool(re.search(r"\b(CVE-\d{4}-\d+|security|vulnerabilit)\b", body, re.I))
            if tag:
                if node_exp_ver == tag:
                    add_finding("PASS", "upstream.node_exporter_current", "node_exporter", f"node_exporter {node_exp_ver} is up to date", approval_required=False)
                    entries.append({"service": "node_exporter", "installed": node_exp_ver, "latest": tag, "release_type": "current", "status": "verified"})
                else:
                    rtype = "security" if is_sec else "routine"
                    add_finding("WARN" if is_sec else "INFO", "upstream.node_exporter_outdated", "node_exporter",
                                f"node_exporter {node_exp_ver} behind latest {tag} (classified as {rtype} release)",
                                evidence=f"release_type={rtype}", approval_required=True)
                    entries.append({"service": "node_exporter", "installed": node_exp_ver, "latest": tag, "release_type": rtype, "status": "verified"})
            else:
                add_partial("upstream", "parse_failed", "node_exporter latest release tag missing")
        except Exception as e:
            add_finding("WARN", "upstream.node_exporter_fetch_failed", "node_exporter", f"Failed to fetch latest node_exporter release ({e})")
            add_partial("upstream", "fetch_failed", "https://api.github.com/repos/prometheus/node_exporter/releases/latest")
            entries.append({"service": "node_exporter", "installed": node_exp_ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})

    # 4. Generic inventory-driven advisory/update classification (offline pkg cache + OSV findings)
    sec_updates = check_local_security_updates(add_finding)
    cve_findings = cve_data.get("findings") or []
    cve_pkgs = set()
    for cf in cve_findings:
        if isinstance(cf, dict) and cf.get("fixability") == "fix_available":
            for p in str(cf.get("target") or "").split(","):
                if p.strip():
                    cve_pkgs.add(p.strip().lower())

    unknown_svcs = []
    for svc in (inv.get("services") or []):
        if not isinstance(svc, dict):
            continue
        sid = svc.get("id", "unknown")
        src = svc.get("installation_source", "unknown")
        ver = svc.get("version", "unknown")
        if src == "distribution_package":
            bpkg = str(((svc.get("binary") or {}).get("package_name") or "")).lower()
            if bpkg and (bpkg in sec_updates or bpkg in cve_pkgs):
                add_finding("WARN", "upstream.security_update_available", sid,
                            f"Service {sid} ({bpkg}={ver}) has a pending security update (distinct from routine updates)")
                entries.append({"service": sid, "installed": ver, "latest": "distro_security_update", "release_type": "security", "status": "verified"})
            else:
                entries.append({"service": sid, "installed": ver, "latest": "distro_managed", "release_type": "current_or_unknown", "status": "verified"})
        elif src in ("container", "custom_build", "unknown"):
            if sid in ("systemd:system:node_exporter.service",) and node_exp_ver:
                continue
            unknown_svcs.append(sid)
            entries.append({"service": sid, "installed": ver, "latest": "unknown", "release_type": "unknown", "status": "partial"})

    if unknown_svcs:
        sample = ", ".join(unknown_svcs[:6])
        more = f" (+{len(unknown_svcs) - 6} more)" if len(unknown_svcs) > 6 else ""
        add_finding("INFO", "upstream.unknown_advisory_source", "services",
                    f"No approved upstream advisory endpoint configured for {len(unknown_svcs)} discovered service(s): {sample}{more}; review manually",
                    approval_required=False)
        add_partial("upstream", "unknown_advisory_source", f"{len(unknown_svcs)} service(s) lack an approved upstream feed under supply-chain rules")

    cov = "verified" if entries and not partial_coverage else ("partial" if entries or partial_coverage else "unverified")
    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {"upstream": cov},
        "meta": {
            "services_evaluated": len(entries),
            "unknown_advisory_source_count": len(unknown_svcs),
            "entries": entries[:40],
        },
    }))


if __name__ == "__main__":
    main()
