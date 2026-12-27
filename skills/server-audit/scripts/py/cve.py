import datetime
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Pure-Python container image package DB parsers (Priority 1)
def map_os_release_to_osv(os_release_text):
    os_rel = {}
    for raw in (os_release_text or "").splitlines():
        line = raw.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            os_rel[k.strip()] = v.strip().strip('"').strip("'")
    oid = os_rel.get("ID", "").lower()
    vid = os_rel.get("VERSION_ID", "")
    if oid == "debian" and vid:
        return f"Debian:{vid.split('.')[0]}"
    if oid == "ubuntu" and vid:
        lts = ":LTS" if vid in ("20.04", "22.04", "24.04", "26.04") else ""
        return f"Ubuntu:{vid}{lts}"
    if oid == "alpine" and vid:
        mm = ".".join(vid.split(".")[:2])
        return f"Alpine:v{mm}"
    if oid in ("rocky", "almalinux") and vid:
        maj = vid.split(".")[0]
        return ("Rocky Linux:" if oid == "rocky" else "AlmaLinux:") + maj
    if oid == "rhel" and vid:
        return "Red Hat"
    return None

def ecosystem_matches(pkg_eco, target_eco):
    if not pkg_eco or not target_eco:
        return False
    if pkg_eco == target_eco:
        return True
    if target_eco == "Red Hat" and str(pkg_eco).startswith("Red Hat"):
        return True
    return False

def parse_dpkg_status(text):
    pkgs = []
    seen = set()
    for block in (text or "").split("\n\n"):
        status = ""
        pkg = ""
        src = ""
        ver = ""
        for raw in block.splitlines():
            if raw.startswith("Status:"):
                status = raw.split(":", 1)[1].strip()
            elif raw.startswith("Package:"):
                pkg = raw.split(":", 1)[1].strip()
            elif raw.startswith("Source:"):
                src = raw.split(":", 1)[1].strip().split(" ", 1)[0]
            elif raw.startswith("Version:"):
                ver = raw.split(":", 1)[1].strip()
        if "install ok installed" in status and ver and (src or pkg):
            name = src or pkg
            if (name, ver) not in seen:
                seen.add((name, ver))
                pkgs.append((name, ver))
    return pkgs

def parse_apk_installed(text):
    pkgs = []
    seen = set()
    for block in (text or "").split("\n\n"):
        name = ""
        ver = ""
        for raw in block.splitlines():
            if raw.startswith("P:"):
                name = raw[2:].strip()
            elif raw.startswith("V:"):
                ver = raw[2:].strip()
        if name and ver and (name, ver) not in seen:
            seen.add((name, ver))
            pkgs.append((name, ver))
    return pkgs

IGNORED_URGENCY = {"unimportant", "end-of-life", "ignored"}

def cvss3_score(vec):
    try:
        parts = dict(p.split(":", 1) for p in vec.split("/")[1:])
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        scope_changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[parts["C"]]) * (1 - cia[parts["I"]]) * (1 - cia[parts["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        if impact <= 0:
            return 0.0
        expl = 8.22 * av * ac * pr * ui
        raw = min(1.08 * (impact + expl), 10) if scope_changed else min(impact + expl, 10)
        return math.ceil(raw * 10 - 1e-9) / 10
    except Exception:
        return None

def extract_cve_id(vid, vd):
    for cand in list((vd.get("upstream") or []) if vd else []) + [vid]:
        if re.match(r"^CVE-\d{4}-\d+$", str(cand)):
            return str(cand)
    return str((vd.get("upstream") or [vid])[0]) if vd else vid

def norm_urgency(raw):
    u = str(raw or "").strip().lower()
    if u in ("not yet assigned", "high", "medium", "low", "unimportant", "end-of-life", "ignored"):
        return u
    return "unknown" if not u else u

def band(score):
    if score is None or score < 0:
        return "UNSCORED"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"

def triage_container_osv(cvm, rec, im_ref, im_dig, img_slug, eco_filter, scanner_label, details_map, add_finding_fn, add_partial_fn, kev_lookup=None, epss_lookup=None, detail_fetcher=None):
    kev_lookup = kev_lookup or {}
    epss_lookup = epss_lookup or {}
    rec.setdefault("ignored_count", 0)
    missing_vids = [vid_c for vid_c in sorted(cvm.keys()) if vid_c not in details_map]
    if missing_vids and detail_fetcher is not None:
        with ThreadPoolExecutor(max_workers=24) as pool:
            fetched = dict(pool.map(detail_fetcher, missing_vids))
        details_map.update(fetched)
        failed_c = [v for v in missing_vids if not fetched.get(v)]
        if failed_c:
            add_partial_fn("container_cve", "detail_fetch_failed", f"{len(failed_c)} of {len(missing_vids)} OSV detail fetch(es) failed for {im_ref}")

    c_fixable = []
    c_unfixed = []
    for vid_c, pkset in sorted(cvm.items()):
        vd = details_map.get(vid_c)
        if not vd:
            continue
        score = None
        for s_obj in vd.get("severity", []) or []:
            if str(s_obj.get("type", "")).startswith("CVSS_V3"):
                score = cvss3_score(str(s_obj.get("score", "")))
                if score is not None:
                    break
        ecos = set()
        pkg_names = set()
        for entry_s in pkset:
            # Format: "eco:name@ver" (ecosystem itself may contain ':', e.g. "Debian:13" or "Ubuntu:24.04:LTS")
            if "@" in entry_s:
                eco_name_part, _ver_part = entry_s.rsplit("@", 1)
                if ":" in eco_name_part:
                    e_part, n_part = eco_name_part.rsplit(":", 1)
                    ecos.add(e_part)
                    pkg_names.add(n_part)
        if eco_filter:
            ecos.add(eco_filter)
        fixed = None
        urgency = ""
        for a in vd.get("affected", []) or []:
            pkg = a.get("package", {})
            p_eco = pkg.get("ecosystem")
            if not any(ecosystem_matches(p_eco, e) for e in ecos) or pkg.get("name") not in pkg_names:
                continue
            urgency = str((a.get("ecosystem_specific") or {}).get("urgency", "")).lower()
            for rng in a.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if "fixed" in ev:
                        fixed = ev["fixed"]
        u_key = norm_urgency(urgency)
        cve_id = extract_cve_id(vid_c, vd)
        in_kev = cve_id in kev_lookup
        kev_due = kev_lookup.get(cve_id, "")
        epss_info = epss_lookup.get(cve_id)
        epss_score = epss_info["epss"] if epss_info else None
        if in_kev:
            rec["kev_matches"] += 1
        item = {
            "osv_id": vid_c,
            "cve_id": cve_id,
            "score": score,
            "band": band(score),
            "packages": sorted(pkset),
            "package_names": sorted(pkg_names),
            "fixed": fixed or "",
            "urgency": u_key,
            "in_kev": in_kev,
            "kev_due_date": kev_due,
            "epss_score": epss_score,
        }
        if fixed:
            c_fixable.append(item)
        elif u_key in IGNORED_URGENCY and not in_kev:
            rec["ignored_count"] += 1
        else:
            c_unfixed.append(item)

    c_fixable.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
    c_unfixed.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
    rec["fixable"] += len(c_fixable)
    rec["unfixed"] += len(c_unfixed)
    if c_fixable:
        rec["security_release_status"] = "fix_available_rebuild_needed"

    for item in c_fixable[:40]:
        b = item["band"]
        sc = item["score"] if item["score"] is not None else "n/a"
        lvl_c = "FAIL" if (b in ("CRITICAL", "HIGH") or item["in_kev"]) else ("WARN" if b == "MEDIUM" else "INFO")
        ctx_parts = [f"digest={im_dig[:24]}", f"scanner={scanner_label}", f"urgency={item['urgency']}"]
        if item["in_kev"]:
            ctx_parts.append(f"KEV=yes(due:{item['kev_due_date']})")
        if item["epss_score"] is not None:
            ctx_parts.append(f"EPSS={item['epss_score']:.2f}")
        add_finding_fn(
            lvl_c,
            f"cve.container.fixable.{item['cve_id'].lower()}.{img_slug}",
            im_ref,
            f"Container image {im_ref}: {item['cve_id']} [{b} {sc}] fix available ({item['fixed']}) in {', '.join(item['packages'][:4])} ({', '.join(ctx_parts)})",
            evidence=", ".join(ctx_parts),
            recommendation=f"Rebuild or update {im_ref} to pick up fixed version {item['fixed']}",
            fixability="fix_available",
            approval_required=True,
        )

    urgent_unfixed = 0
    for item in c_unfixed:
        if (item["score"] is not None and item["score"] >= 9.0) or item["in_kev"]:
            urgent_unfixed += 1
            b = item["band"]
            sc = item["score"] if item["score"] is not None else "n/a"
            ctx_parts = [f"digest={im_dig[:24]}", f"scanner={scanner_label}", f"urgency={item['urgency']}"]
            if item["in_kev"]:
                ctx_parts.append(f"KEV=yes(due:{item['kev_due_date']})")
            add_finding_fn(
                "WARN",
                f"cve.container.unfixed.{item['cve_id'].lower()}.{img_slug}",
                im_ref,
                f"Container image {im_ref}: {item['cve_id']} [{b} {sc}] has no fix yet in {', '.join(item['packages'][:4])} ({', '.join(ctx_parts)})",
                evidence=", ".join(ctx_parts),
                recommendation="Verify whether affected code path is reachable and monitor upstream image/distro tracker",
                fixability="unfixed",
                approval_required=False,
            )

    if not c_fixable and urgent_unfixed == 0:
        add_finding_fn(
            "PASS",
            f"cve.container.no_urgent_findings.{img_slug}",
            im_ref,
            f"Container image {im_ref} ({eco_filter or 'multi'}) via {scanner_label}: 0 fixable CVEs, 0 unfixed CRITICAL/KEV CVEs across {rec['packages_queried']} packages (unfixed={rec['unfixed']}, ignored={rec['ignored_count']})",
            evidence=f"digest={im_dig[:24]},scanner={scanner_label}",
            fixability="none",
            approval_required=False,
        )

if len(sys.argv) > 1 and sys.argv[1] == "--test-parse-container":
    mode = sys.argv[2] if len(sys.argv) > 2 else "dpkg"
    data = sys.stdin.read()
    if mode == "dpkg":
        print(json.dumps(parse_dpkg_status(data)))
    elif mode == "apk":
        print(json.dumps(parse_apk_installed(data)))
    elif mode == "os":
        print(json.dumps({"ecosystem": map_os_release_to_osv(data)}))
    sys.exit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--test-triage-container":
    payload = json.loads(sys.stdin.read() or "{}")
    cvm_t = {k: set(v) for k, v in (payload.get("cvm") or {}).items()}
    det_t = dict(payload.get("details") or {})
    eco_t = payload.get("ecosystem") or ""
    rec_t = {"packages_queried": payload.get("packages_queried", 1), "fixable": 0, "unfixed": 0, "ignored_count": 0, "kev_matches": 0, "security_release_status": "unknown_no_registry_check"}
    out_f = []
    out_p = []
    def _af(level, fid, target, message, evidence="", risk="", recommendation="", fixability="unknown", approval_required=False, extra=None):
        out_f.append({"level": level, "id": fid, "target": target, "message": message, "fixability": fixability})
    def _ap(area, reason, detail=""):
        out_p.append({"area": area, "reason": reason, "detail": detail})
    triage_container_osv(cvm_t, rec_t, "example.invalid/app:1.0", "sha256:0000000000000000", "example-app", eco_t, "rootfs_osv", det_t, _af, _ap, kev_lookup=payload.get("kev_map") or {})
    print(json.dumps({"rec": rec_t, "findings": out_f, "partial_coverage": out_p}))
    sys.exit(0)

CHECK_KEV_EPSS = os.environ.get("AUDIT_CHECK_KEV_EPSS", "false") == "true"
try:
    MAX_PACKAGES = int(os.environ.get("AUDIT_CVE_MAX_PACKAGES", "600"))
except ValueError:
    MAX_PACKAGES = 600

inv_raw = ""
try:
    inv_raw = sys.stdin.read()
except Exception:
    inv_raw = ""
try:
    inventory = json.loads(inv_raw) if inv_raw.strip() else {}
except ValueError:
    inventory = {}

services = inventory.get("services") or []
artifacts = inventory.get("language_artifacts_and_sboms") or []
has_containers = any(s.get("installation_source") == "container" for s in services)
has_custom_bins = bool(inventory.get("custom_binaries") or [])

findings = []
partial_coverage = []

def add_partial(area, reason, detail=""):
    partial_coverage.append({"area": area, "reason": reason, "detail": str(detail)})

def add_finding(level, fid, target, message, evidence="", risk="", recommendation="", fixability="unknown", approval_required=False, extra=None):
    rec = {
        "level": level,
        "id": fid,
        "category": "cve",
        "target": target,
        "message": message,
        "evidence": evidence,
        "risk": risk,
        "recommendation": recommendation,
        "fixability": fixability,
        "approval_required": bool(approval_required),
    }
    if extra:
        rec["cve"] = extra
    findings.append(rec)

def base_summary(ecosystem="unknown"):
    return {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ecosystem": ecosystem,
        "packages_total": 0,
        "packages_queried": 0,
        "packages_omitted_by_cap": 0,
        "detail_fetch_attempted": 0,
        "detail_fetch_failed": 0,
        "timed_out": False,
        "fixable": 0,
        "unfixed": 0,
        "ignored_count": 0,
        "unscored_count": 0,
        "kev_matches": 0,
        "epss_high_count": 0,
        "by_urgency": {
            "not yet assigned": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unimportant": 0,
            "end-of-life": 0,
            "ignored": 0,
            "unknown": 0,
        },
        "lockfiles_scanned": 0,
        "lockfile_packages_queried": 0,
        "lockfile_packages_omitted_by_cap": 0,
        "lockfile_fixable": 0,
        "lockfile_unfixed": 0,
        "container_images": [],
        "coverage_note": "OSV checks host distribution packages and discovered lockfiles; container image scan status is recorded per image in cve_summary.container_images.",
    }

def safe_read_lockfile(path, limit=4 * 1024 * 1024):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""

def parse_package_lock(text):
    out = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    pkgs_obj = data.get("packages")
    if isinstance(pkgs_obj, dict) and pkgs_obj:
        for k, meta in pkgs_obj.items():
            if not k or not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver or "node_modules/" not in k:
                continue
            name = k.rsplit("node_modules/", 1)[1].strip()
            if name:
                out.append(("npm", name, ver))
        return out
    deps = data.get("dependencies")
    def walk_deps(obj):
        if not isinstance(obj, dict):
            return
        for name, meta in obj.items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if name and ver and not ver.startswith(("file:", "git+", "http://", "https://")):
                out.append(("npm", str(name), ver))
            if isinstance(meta.get("dependencies"), dict):
                walk_deps(meta["dependencies"])
    walk_deps(deps)
    return out

def parse_requirements_txt(text):
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        line = line.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?==([A-Za-z0-9._+!-]+)$", line)
        if m:
            out.append(("PyPI", m.group(1), m.group(2)))
    return out

def parse_go_mod(text):
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_block:
            if line == ")":
                in_block = False
                continue
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^v[0-9]", parts[1]):
                out.append(("Go", parts[0], parts[1]))
            continue
        if re.match(r"^require\s*\($", line):
            in_block = True
            continue
        if line.startswith("require "):
            parts = line.split()
            if len(parts) >= 3 and re.match(r"^v[0-9]", parts[2]):
                out.append(("Go", parts[1], parts[2]))
    return out

def parse_toml_package_blocks(text, ecosystem):
    out = []
    in_pkg = False
    name = ""
    ver = ""
    for raw in text.splitlines():
        s = raw.strip()
        if s == "[[package]]":
            if in_pkg and name and ver:
                out.append((ecosystem, name, ver))
            in_pkg = True
            name = ""
            ver = ""
            continue
        if s.startswith("[") and s != "[[package]]":
            if in_pkg and name and ver:
                out.append((ecosystem, name, ver))
            in_pkg = False
            name = ""
            ver = ""
            continue
        if in_pkg:
            m_n = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', s)
            if m_n and not name:
                name = m_n.group(1)
            m_v = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', s)
            if m_v and not ver:
                ver = m_v.group(1)
    if in_pkg and name and ver:
        out.append((ecosystem, name, ver))
    return out

def parse_composer_lock(text):
    out = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return out
    for key in ("packages", "packages-dev"):
        for pkg in (data.get(key) or []):
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            ver = str(pkg.get("version") or "").strip()
            if name and ver:
                out.append(("Packagist", name, ver))
    return out

def parse_gemfile_lock(text):
    out = []
    in_gem = False
    in_specs = False
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if not raw.startswith(" "):
            in_gem = raw.strip() == "GEM"
            in_specs = False
            continue
        if in_gem and raw.strip() == "specs:":
            in_specs = True
            continue
        if in_gem and in_specs:
            m = re.match(r"^ {4}([A-Za-z0-9._-]+)\s+\(([^)=<>~!,\s]+)\)", raw)
            if m:
                out.append(("RubyGems", m.group(1), m.group(2)))
    return out

def parse_pnpm_lock(text):
    out = []
    seen = set()
    in_packages = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            in_packages = raw.strip() == "packages:"
            continue
        if not in_packages:
            continue
        # Only parse top-level package keys (2-space indent)
        if not raw.startswith("  ") or raw.startswith("    "):
            continue
        key = raw.strip().rstrip(":").strip("'\"")
        if not key or key.startswith(("file:", "link:", "workspace:")):
            continue
        # Strip peer-dependency suffix like (react@18.2.0) or _react@18.2.0
        key = key.split("(", 1)[0]
        if key.startswith("/"):
            key = key[1:]
        # Handle pnpm v6/v9 "@scope/pkg@1.2.3" or "pkg@1.2.3"
        if key.startswith("@"):
            rest = key[1:]
            if "@" not in rest:
                continue
            pkg_part, ver_part = rest.rsplit("@", 1)
            name = "@" + pkg_part
        else:
            if "@" not in key:
                continue
            name, ver_part = key.rsplit("@", 1)
        ver = ver_part.split("_", 1)[0].strip()
        if name and ver and re.match(r"^[0-9]", ver):
            rec = ("npm", name, ver)
            if rec not in seen:
                seen.add(rec)
                out.append(rec)
    return out


def parse_yarn_lock(text):
    out = []
    seen = set()
    cur_names = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith("__metadata"):
            cur_names = []
            continue
        if not raw.startswith(" "):
            cur_names = []
            header = s.rstrip(":")
            for part in header.split(","):
                tok = part.strip().strip("'\"")
                if not tok:
                    continue
                if tok.startswith("@"):
                    rest = tok[1:]
                    if "@" in rest:
                        name = "@" + rest.split("@", 1)[0]
                        cur_names.append(name)
                elif "@" in tok:
                    name = tok.split("@", 1)[0]
                    cur_names.append(name)
            continue
        if cur_names:
            m = re.match(r'^version[:\s]+["\']?([0-9][A-Za-z0-9._+-]*)["\']?$', s)
            if m:
                ver = m.group(1)
                for name in cur_names:
                    rec = ("npm", name, ver)
                    if rec not in seen:
                        seen.add(rec)
                        out.append(rec)
                cur_names = []
    return out


LOCKFILE_PARSERS = {
    "package-lock.json": parse_package_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "yarn.lock": parse_yarn_lock,
    "requirements.txt": parse_requirements_txt,
    "go.mod": parse_go_mod,
    "Cargo.lock": lambda t: parse_toml_package_blocks(t, "crates.io"),
    "poetry.lock": lambda t: parse_toml_package_blocks(t, "PyPI"),
    "uv.lock": lambda t: parse_toml_package_blocks(t, "PyPI"),
    "composer.lock": parse_composer_lock,
    "Gemfile.lock": parse_gemfile_lock,
}

def collect_lockfile_packages(artifact_list):
    pkg_sources = {}  # (ecosystem, name, ver) -> set(paths)
    scanned = 0
    seen_paths = set()
    for art in artifact_list or []:
        if not isinstance(art, dict):
            continue
        path = str(art.get("path") or "").strip()
        if not path or path in seen_paths or not os.path.isfile(path) or not os.access(path, os.R_OK):
            continue
        fn = os.path.basename(path)
        parser = LOCKFILE_PARSERS.get(fn)
        if not parser:
            continue
        seen_paths.add(path)
        txt = safe_read_lockfile(path)
        if not txt:
            continue
        try:
            parsed = parser(txt)
        except Exception:
            continue
        scanned += 1
        for eco, name, ver in parsed:
            if eco and name and ver:
                pkg_sources.setdefault((eco, name, ver), set()).add(path)
    return scanned, pkg_sources

def finish(summary, container_cov="unverified"):
    if has_containers and container_cov != "verified":
        add_finding(
            "INFO",
            "cve.host_only_coverage_note",
            "host_packages",
            "Host OS package CVEs never prove container images are safe; one or more container images could not be fully scanned (see cve_summary.container_images and partial_coverage).",
            recommendation="Install a local container scanner (trivy, grype, or syft) or run as root with readable container rootfs for complete image CVE coverage",
            fixability="manual",
            approval_required=False,
        )
    elif has_custom_bins:
        add_finding(
            "INFO",
            "cve.host_only_coverage_note",
            "host_packages",
            summary["coverage_note"],
            recommendation="Scan custom binaries separately for full application coverage",
            fixability="manual",
            approval_required=False,
        )
    print(json.dumps({
        "findings": findings,
        "cve_summary": summary,
        "partial_coverage": partial_coverage,
        "coverage": {"container_cves": container_cov},
    }))
    sys.exit(0)

def _on_alarm(_signum, _frame):
    raise TimeoutError("OSV request/DNS timed out")

if hasattr(signal, "SIGALRM"):
    signal.signal(signal.SIGALRM, _on_alarm)

def set_alarm(sec):
    if hasattr(signal, "SIGALRM"):
        signal.alarm(sec)

os_rel = {}
if os.path.exists("/etc/os-release"):
    with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                os_rel[k] = v.strip('"').strip("'")

os_id = os_rel.get("ID", "").lower()
ver_id = os_rel.get("VERSION_ID", "")
ecosystem = None
pkgs = []

def run_cmd(cmd):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)

if os_id == "debian" and ver_id:
    ecosystem = f"Debian:{ver_id.split('.')[0]}"
    r = run_cmd(["dpkg-query", "-W", "-f=${Source}\t${Package}\t${Version}\n"])
    seen = set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        src, pkg, ver = parts
        name = src.split(" ", 1)[0].strip() if src.strip() else pkg.strip()
        if not name or not ver or (name, ver) in seen:
            continue
        seen.add((name, ver))
        pkgs.append((name, ver))
elif os_id == "ubuntu" and ver_id:
    lts = ":LTS" if ver_id in ("20.04", "22.04", "24.04", "26.04") else ""
    ecosystem = f"Ubuntu:{ver_id}{lts}"
    r = run_cmd(["dpkg-query", "-W", "-f=${Source}\t${Package}\t${Version}\n"])
    seen = set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        src, pkg, ver = parts
        name = src.split(" ", 1)[0].strip() if src.strip() else pkg.strip()
        if not name or not ver or (name, ver) in seen:
            continue
        seen.add((name, ver))
        pkgs.append((name, ver))
elif os_id == "alpine" and ver_id:
    mm = ".".join(ver_id.split(".")[:2])
    ecosystem = f"Alpine:v{mm}"
    r = run_cmd(["apk", "info", "-v"])
    for line in r.stdout.splitlines():
        m = re.match(r"^(.+)-([0-9][^-]*-r[0-9]+)$", line.strip())
        if m:
            pkgs.append((m.group(1), m.group(2)))
elif os_id in ("rocky", "almalinux") and ver_id:
    maj = ver_id.split(".")[0]
    ecosystem = ("Rocky Linux:" if os_id == "rocky" else "AlmaLinux:") + maj
    r = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0] and parts[1]:
            pkgs.append((parts[0], parts[1]))
elif os_id == "rhel" and ver_id:
    ecosystem = "Red Hat"
    r = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0] and parts[1]:
            pkgs.append((parts[0], parts[1]))
lockfiles_scanned, lockfile_pkg_sources = collect_lockfile_packages(artifacts)
lockfile_items_all = sorted(lockfile_pkg_sources.keys())
if MAX_PACKAGES > 0:
    lockfile_selected = lockfile_items_all[:MAX_PACKAGES]
else:
    lockfile_selected = lockfile_items_all

if ecosystem is None:
    summary = base_summary(f"unsupported:{os_id}:{ver_id}")
    add_partial("cve", "unsupported_ecosystem", f"OSV ecosystem mapping not configured for OS '{os_id} {ver_id}'")
    add_finding("INFO", "cve.unsupported_ecosystem", os_id or "host", f"OSV ecosystem mapping not configured for OS '{os_id} {ver_id}'")
    if not lockfile_selected:
        finish(summary)
    selected = []
else:
    summary = base_summary(ecosystem)
    summary["packages_total"] = len(pkgs)
    if not pkgs:
        add_partial("cve", "no_packages_collected", f"No installed packages collected for OSV ({ecosystem})")
        add_finding("WARN", "cve.no_packages", ecosystem, f"No installed packages collected for OSV ({ecosystem})")
        selected = []
        if not lockfile_selected:
            finish(summary)
    else:
        priority_re = re.compile(r"^(openssl|openssh|haproxy|nginx|caddy|apache2|httpd|sudo|systemd|glibc|linux|curl|libcurl|ca-certificates|nftables|podman|docker|containerd|runc|postgresql|mariadb|mysql|redis|valkey|mongodb|clickhouse|python3|gnupg|gpg|bind9|sqlite|zlib|libxml2|libssl|libcrypto|jq|tar|gzip|xz|pam|shadow|login|util-linux|dbus|cron|unattended-upgrades|git|wget|procps|iproute2)")
        prio = [p for p in pkgs if priority_re.search(p[0])]
        rest = [p for p in pkgs if not priority_re.search(p[0])]
        ordered = prio + rest
        if MAX_PACKAGES > 0:
            selected = ordered[:MAX_PACKAGES]
        else:
            selected = ordered
        summary["packages_queried"] = len(selected)
        summary["packages_omitted_by_cap"] = max(0, len(ordered) - len(selected))
        if summary["packages_omitted_by_cap"] > 0:
            add_partial(
                "cve",
                "package_cap_omitted",
                f"{summary['packages_omitted_by_cap']} of {len(ordered)} packages omitted due to cap {MAX_PACKAGES}; pass --cve-max-packages 0 to scan all",
            )

summary["lockfiles_scanned"] = lockfiles_scanned
summary["lockfile_packages_queried"] = len(lockfile_selected)
summary["lockfile_packages_omitted_by_cap"] = max(0, len(lockfile_items_all) - len(lockfile_selected))
if summary["lockfile_packages_omitted_by_cap"] > 0:
    add_partial(
        "cve",
        "lockfile_package_cap_omitted",
        f"{summary['lockfile_packages_omitted_by_cap']} of {len(lockfile_items_all)} lockfile packages omitted due to cap {MAX_PACKAGES}; pass --cve-max-packages 0 to scan all",
    )
if lockfiles_scanned > 0:
    summary["coverage_note"] = f"OSV checked host distribution packages and {lockfiles_scanned} discovered application lockfile(s). Container image OS packages and custom binaries still require separate scanning."

vuln_map = {}           # vuln_id -> set of "pkg@ver" (host OS)
lockfile_vuln_map = {}  # vuln_id -> set of (eco, name, ver)
try:
    for i in range(0, len(selected), 200):
        chunk = selected[i:i + 200]
        body = json.dumps({
            "queries": [
                {"package": {"name": name, "ecosystem": ecosystem}, "version": ver}
                for name, ver in chunk
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "server-audit"},
            method="POST",
        )
        set_alarm(20)
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for (name, ver), entry in zip(chunk, res.get("results", [])):
            for v in entry.get("vulns", []) or []:
                vid = v.get("id")
                if vid:
                    vuln_map.setdefault(vid, set()).add(f"{name}@{ver}")

    for i in range(0, len(lockfile_selected), 200):
        chunk = lockfile_selected[i:i + 200]
        body = json.dumps({
            "queries": [
                {"package": {"name": name, "ecosystem": eco}, "version": ver}
                for eco, name, ver in chunk
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "server-audit"},
            method="POST",
        )
        set_alarm(20)
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for (eco, name, ver), entry in zip(chunk, res.get("results", [])):
            for v in entry.get("vulns", []) or []:
                vid = v.get("id")
                if vid:
                    lockfile_vuln_map.setdefault(vid, set()).add((eco, name, ver))
except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
    set_alarm(0)
    summary["timed_out"] = isinstance(e, TimeoutError) or "timed out" in str(e).lower()
    add_partial("cve", "osv_query_failed", str(e))
    add_finding("WARN", "cve.osv_unreachable", "api.osv.dev", f"Could not reach https://api.osv.dev/v1/querybatch ({e}); check outbound connectivity")
    finish(summary)

if not vuln_map and not lockfile_vuln_map:
    host_scope_note = " (host packages only; container images evaluated separately)" if has_containers else ""
    if ecosystem is not None and selected:
        add_finding("PASS", "cve.no_findings", ecosystem, f"OSV CVE audit found 0 known unpatched vulnerabilities across {len(selected)} host packages ({ecosystem}){host_scope_note}" + (f" and {len(lockfile_selected)} lockfile packages" if lockfile_selected else ""))
    elif lockfile_selected:
        add_finding("PASS", "cve.lockfile.no_findings", "lockfiles", f"OSV CVE audit found 0 known vulnerabilities across {len(lockfile_selected)} lockfile packages ({lockfiles_scanned} lockfile(s))")
    if not has_containers:
        finish(summary)

def fetch_detail(vid):
    try:
        req = urllib.request.Request(f"https://api.osv.dev/v1/vulns/{vid}", headers={"User-Agent": "server-audit"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return vid, json.loads(resp.read().decode("utf-8"))
    except Exception:
        return vid, None

vuln_ids = sorted(set(vuln_map.keys()) | set(lockfile_vuln_map.keys()))
summary["detail_fetch_attempted"] = len(vuln_ids)
details = {}
if vuln_ids:
    with ThreadPoolExecutor(max_workers=24) as pool:
        details = dict(pool.map(fetch_detail, vuln_ids))

failed_details = [vid for vid, vd in details.items() if not vd]
summary["detail_fetch_failed"] = len(failed_details)
if failed_details:
    add_partial("cve", "detail_fetch_failed", f"{len(failed_details)} of {len(vuln_ids)} OSV detail fetch(es) failed")

# Optional CISA KEV + FIRST EPSS enrichment
kev_map = {}   # cve_id -> dueDate
epss_map = {}  # cve_id -> {"epss": float, "percentile": float}

all_cves = sorted({extract_cve_id(vid, vd) for vid, vd in details.items() if re.match(r"^CVE-\d{4}-\d+$", extract_cve_id(vid, vd))})

if CHECK_KEV_EPSS and all_cves:
    try:
        kreq = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "server-audit"},
        )
        set_alarm(20)
        with urllib.request.urlopen(kreq, timeout=15) as resp:
            kdata = json.loads(resp.read().decode("utf-8"))
        set_alarm(0)
        for kv in kdata.get("vulnerabilities", []) or []:
            cid = kv.get("cveID")
            if cid:
                kev_map[str(cid)] = str(kv.get("dueDate", "unknown"))
    except Exception as e:
        set_alarm(0)
        add_partial("cve", "kev_fetch_failed", f"CISA KEV fetch failed: {e}")

    try:
        for i in range(0, len(all_cves), 100):
            chunk = all_cves[i:i + 100]
            q = urllib.parse.urlencode({"cve": ",".join(chunk)})
            ereq = urllib.request.Request(
                f"https://api.first.org/data/v1/epss?{q}",
                headers={"User-Agent": "server-audit"},
            )
            set_alarm(20)
            with urllib.request.urlopen(ereq, timeout=15) as resp:
                edata = json.loads(resp.read().decode("utf-8"))
            set_alarm(0)
            for row in edata.get("data", []) or []:
                cid = row.get("cve")
                if cid:
                    try:
                        epss_map[str(cid)] = {
                            "epss": float(row.get("epss", 0.0)),
                            "percentile": float(row.get("percentile", 0.0)),
                        }
                    except (TypeError, ValueError):
                        pass
    except Exception as e:
        set_alarm(0)
        add_partial("cve", "epss_fetch_failed", f"FIRST EPSS fetch failed: {e}")

EXPOSURE_RANK = {
    "public": 5,
    "vpn_private_overlay_only": 4,
    "container_network_only": 3,
    "localhost_only": 2,
    "local_only": 1,
    "unknown": 0,
}

TLS_LIB_RE = re.compile(r"^(openssl|libssl|libcrypto|gnutls|libgnutls|libnss|nss|libtls)($|[-0-9])")
HOST_CORE_NAMES = ("glibc", "libc6", "linux", "systemd", "sudo", "pam", "shadow")

def match_services(pkg_names):
    matched = []
    seen = set()
    low_pkgs = {p.lower() for p in pkg_names}
    is_tls_lib = any(TLS_LIB_RE.match(p) for p in low_pkgs)
    is_host_core = any(any(h == p or p.startswith(h + "-") for h in HOST_CORE_NAMES) for p in low_pkgs)
    for s in services:
        if s.get("installation_source") == "container":
            continue
        b = s.get("binary") or {}
        bpkg = str(b.get("package_name") or "").lower()
        bpath = os.path.basename(str(b.get("path") or "")).lower()
        dname = str(s.get("display_name") or "").lower()
        hit = False
        if bpkg and bpkg != "unknown" and (bpkg in low_pkgs or any(bpkg.startswith(p + "-") for p in low_pkgs if len(p) >= 4)):
            hit = True
        elif bpath and bpath in low_pkgs:
            hit = True
        elif any(p in dname for p in low_pkgs if len(p) >= 4):
            hit = True
        elif is_tls_lib and s.get("category") in ("reverse_proxy_web_cache", "database_datastore", "remote_access", "identity_secret_service"):
            hit = True
        elif is_host_core and s.get("id") not in seen and s.get("category") in ("remote_access", "system_service"):
            hit = True
        if hit and s.get("id") not in seen:
            seen.add(s.get("id"))
            matched.append({
                "id": s.get("id"),
                "category": s.get("category"),
                "exposure": (s.get("network") or {}).get("exposure", "unknown"),
                "privileged": bool((s.get("privilege") or {}).get("privileged", False)),
            })
    max_exp = "none"
    if matched:
        best = max(matched, key=lambda x: EXPOSURE_RANK.get(x["exposure"], 0))
        max_exp = best["exposure"]
    elif is_host_core:
        max_exp = "local_only"
    if max_exp == "public":
        hint = "potentially_reachable_public"
    elif max_exp in ("vpn_private_overlay_only", "container_network_only"):
        hint = "internal_network_service"
    elif max_exp == "localhost_only":
        hint = "localhost_only_service"
    else:
        hint = "unknown_reachability"
    return matched, max_exp, hint

actionable = []
unfixed = []
ignored_entries = 0

for vid, vd in details.items():
    if not vd or vid not in vuln_map:
        continue
    score = None
    for s in vd.get("severity", []) or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(s.get("score", "")))
            if score is not None:
                break
    if score is None:
        summary["unscored_count"] += 1
    fixed = None
    urgency = ""
    pkg_names = {p.split("@", 1)[0] for p in vuln_map[vid]}
    for a in vd.get("affected", []) or []:
        pkg = a.get("package", {})
        if not ecosystem_matches(pkg.get("ecosystem"), ecosystem) or pkg.get("name") not in pkg_names:
            continue
        urgency = str((a.get("ecosystem_specific") or {}).get("urgency", "")).lower()
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed = ev["fixed"]
    u_key = norm_urgency(urgency)
    summary["by_urgency"][u_key] = summary["by_urgency"].get(u_key, 0) + 1

    cve_id = extract_cve_id(vid, vd)
    in_kev = cve_id in kev_map
    kev_due = kev_map.get(cve_id, "")
    epss_info = epss_map.get(cve_id)
    epss_score = epss_info["epss"] if epss_info else None
    epss_pct = epss_info["percentile"] if epss_info else None
    if in_kev:
        summary["kev_matches"] += 1
    if epss_score is not None and epss_score >= 0.5:
        summary["epss_high_count"] += 1

    matched, max_exp, hint = match_services(pkg_names)
    item = {
        "osv_id": vid,
        "cve_id": cve_id,
        "score": score,
        "band": band(score),
        "packages": sorted(vuln_map[vid]),
        "package_names": sorted(pkg_names),
        "fixed": fixed or "",
        "urgency": u_key,
        "in_kev": in_kev,
        "kev_due_date": kev_due,
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "matched_services": matched[:10],
        "max_exposure": max_exp,
        "reachable_hint": hint,
    }
    if fixed:
        actionable.append(item)
    elif u_key in IGNORED_URGENCY and not in_kev:
        ignored_entries += 1
    else:
        unfixed.append(item)

actionable.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
unfixed.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)

summary["fixable"] = len(actionable)
summary["unfixed"] = len(unfixed)
summary["ignored_count"] = ignored_entries

def fmt_ctx(item):
    parts = [f"urgency={item['urgency']}", f"exposure={item['max_exposure']}"]
    if item["in_kev"]:
        parts.append(f"KEV=yes(due:{item['kev_due_date']})")
    if item["epss_score"] is not None:
        parts.append(f"EPSS={item['epss_score']:.2f}")
    return ", ".join(parts)

for item in actionable[:40]:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    pkgs_s = ", ".join(item["packages"])
    tgt = ",".join(item["package_names"])
    ctx = fmt_ctx(item)
    msg = f"{item['cve_id']} [{b} {sc}] fix available ({item['fixed']}) for {pkgs_s} ({ctx})"
    if b in ("CRITICAL", "HIGH") or (item["in_kev"] and item["max_exposure"] == "public"):
        lvl = "FAIL"
    elif b == "MEDIUM" or item["in_kev"]:
        lvl = "WARN"
    else:
        lvl = "INFO"
    add_finding(
        lvl,
        f"cve.fixable.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
        tgt,
        msg,
        evidence=ctx,
        risk=f"Fixable distro package vulnerability ({item['reachable_hint']})",
        recommendation=f"Upgrade {tgt} to fixed version {item['fixed']} or newer",
        fixability="fix_available",
        approval_required=True,
        extra=item,
    )
if len(actionable) > 40:
    add_finding("INFO", "cve.fixable_truncated", ecosystem, f"{len(actionable) - 40} more fixable CVE(s) omitted from detailed findings list")

for item in unfixed:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    pkgs_s = ", ".join(item["packages"])
    tgt = ",".join(item["package_names"])
    ctx = fmt_ctx(item)
    if (item["score"] is not None and item["score"] >= 9.0) or (item["in_kev"] and item["max_exposure"] in ("public", "vpn_private_overlay_only", "container_network_only")):
        add_finding(
            "WARN",
            f"cve.unfixed.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] has no distro fix yet for {pkgs_s} ({ctx})",
            evidence=ctx,
            risk=f"Unfixed high-impact vulnerability ({item['reachable_hint']})",
            recommendation="Verify whether affected code path is reachable, apply compensating controls, and monitor distro security tracker",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )
    elif item["in_kev"]:
        add_finding(
            "INFO",
            f"cve.unfixed_kev.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] is in CISA KEV with no distro fix yet for {pkgs_s} ({ctx})",
            evidence=ctx,
            recommendation="Monitor distro tracker and restrict service exposure",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )

if not actionable and not any((u["score"] is not None and u["score"] >= 9.0) or u["in_kev"] for u in unfixed):
    if ecosystem is not None and selected:
        host_scope_note = " (host packages only; container images evaluated separately)" if has_containers else ""
        add_finding(
            "PASS",
            "cve.no_urgent_findings",
            ecosystem,
            f"OSV found no fixable CVEs, no unfixed CRITICAL CVEs, and no KEV matches across {len(selected)} host packages ({ecosystem}){host_scope_note}",
        )

lf_actionable = []
lf_unfixed = []
for vid, vd in details.items():
    if not vd or vid not in lockfile_vuln_map:
        continue
    score = None
    for s in vd.get("severity", []) or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_score(str(s.get("score", "")))
            if score is not None:
                break
    entries = sorted(lockfile_vuln_map[vid])
    ecos = {e[0] for e in entries}
    pkg_names = sorted({e[1] for e in entries})
    pkg_labels = [f"{e[0]}:{e[1]}@{e[2]}" for e in entries]
    lock_paths = sorted({lp for e in entries for lp in lockfile_pkg_sources.get(e, set())})
    fixed = None
    for a in vd.get("affected", []) or []:
        pkg = a.get("package", {})
        if pkg.get("ecosystem") not in ecos or pkg.get("name") not in pkg_names:
            continue
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed = ev["fixed"]
    cve_id = extract_cve_id(vid, vd)
    in_kev = cve_id in kev_map
    kev_due = kev_map.get(cve_id, "")
    epss_info = epss_map.get(cve_id)
    epss_score = epss_info["epss"] if epss_info else None
    epss_pct = epss_info["percentile"] if epss_info else None
    if in_kev and vid not in vuln_map:
        summary["kev_matches"] += 1
    if epss_score is not None and epss_score >= 0.5 and vid not in vuln_map:
        summary["epss_high_count"] += 1
    lf_item = {
        "osv_id": vid,
        "cve_id": cve_id,
        "score": score,
        "band": band(score),
        "packages": pkg_labels,
        "package_names": pkg_names,
        "fixed": fixed or "",
        "in_kev": in_kev,
        "kev_due_date": kev_due,
        "epss_score": epss_score,
        "epss_percentile": epss_pct,
        "lockfiles": lock_paths[:10],
        "max_exposure": "unknown",
    }
    if fixed:
        lf_actionable.append(lf_item)
    else:
        lf_unfixed.append(lf_item)

lf_actionable.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
lf_unfixed.sort(key=lambda x: (1 if x["in_kev"] else 0, x["score"] if x["score"] is not None else -1.0, x["cve_id"]), reverse=True)
summary["lockfile_fixable"] = len(lf_actionable)
summary["lockfile_unfixed"] = len(lf_unfixed)

def fmt_lf_ctx(item):
    parts = [f"lockfile={','.join(item['lockfiles'][:3])}"]
    if item["in_kev"]:
        parts.append(f"KEV=yes(due:{item['kev_due_date']})")
    if item["epss_score"] is not None:
        parts.append(f"EPSS={item['epss_score']:.2f}")
    return ", ".join(parts)

for item in lf_actionable[:40]:
    b = item["band"]
    sc = item["score"] if item["score"] is not None else "n/a"
    tgt = ",".join(item["package_names"])
    ctx = fmt_lf_ctx(item)
    lvl = "FAIL" if (b in ("CRITICAL", "HIGH") or item["in_kev"]) else ("WARN" if b == "MEDIUM" else "INFO")
    add_finding(
        lvl,
        f"cve.lockfile.fixable.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
        tgt,
        f"{item['cve_id']} [{b} {sc}] fix available ({item['fixed']}) in {', '.join(item['packages'])} ({ctx})",
        evidence=ctx,
        risk="Vulnerable application dependency in discovered lockfile",
        recommendation=f"Update {tgt} to {item['fixed']} or newer and redeploy application",
        fixability="fix_available",
        approval_required=True,
        extra=item,
    )
if len(lf_actionable) > 40:
    add_finding("INFO", "cve.lockfile.fixable_truncated", "lockfiles", f"{len(lf_actionable) - 40} more fixable lockfile CVE(s) omitted from detailed findings list")

for item in lf_unfixed:
    if (item["score"] is not None and item["score"] >= 9.0) or item["in_kev"]:
        b = item["band"]
        sc = item["score"] if item["score"] is not None else "n/a"
        tgt = ",".join(item["package_names"])
        ctx = fmt_lf_ctx(item)
        add_finding(
            "WARN",
            f"cve.lockfile.unfixed.{item['cve_id'].lower()}.{re.sub(r'[^a-z0-9._-]+', '-', tgt.lower())[:40]}",
            tgt,
            f"{item['cve_id']} [{b} {sc}] has no fix yet in {', '.join(item['packages'])} ({ctx})",
            evidence=ctx,
            risk="Unfixed high-impact application dependency vulnerability",
            recommendation="Verify whether affected code path is reachable and monitor upstream advisory",
            fixability="unfixed",
            approval_required=False,
            extra=item,
        )

if lockfiles_scanned > 0 and not lf_actionable and not any((u["score"] is not None and u["score"] >= 9.0) or u["in_kev"] for u in lf_unfixed):
    add_finding("PASS", "cve.lockfile.no_urgent_findings", "lockfiles", f"OSV found no fixable CVEs, no unfixed CRITICAL CVEs, and no KEV matches across {len(lockfile_selected)} lockfile packages ({lockfiles_scanned} lockfile(s))")

# Priority 1: Container image vulnerability scanning (separate from host OS packages)
container_cov = "unverified"
if has_containers:
    img_groups = {}
    for s in services:
        if not isinstance(s, dict) or s.get("installation_source") != "container":
            continue
        ct = s.get("container") or {}
        im_ref = str(ct.get("image") or "unknown")
        im_dig = str(ct.get("image_digest") or "unknown")
        key = (im_ref, im_dig)
        ent = img_groups.setdefault(key, {"image": im_ref, "digest": im_dig, "containers": [], "state_pids": [], "working_dirs": []})
        ent["containers"].append(str(ct.get("name") or s.get("id", "unknown")))
        spid = ct.get("state_pid") or 0
        if isinstance(spid, int) and spid > 0:
            ent["state_pids"].append(spid)
        wd = str(ct.get("working_dir") or "")
        if wd:
            ent["working_dirs"].append(wd)

    has_trivy = shutil.which("trivy") is not None
    has_grype = shutil.which("grype") is not None
    has_syft = shutil.which("syft") is not None
    is_root_proc = hasattr(os, "geteuid") and os.geteuid() == 0

    def query_osv_batch(items):
        vm = {}
        for i in range(0, len(items), 200):
            chunk = items[i:i + 200]
            body = json.dumps({
                "queries": [
                    {"package": {"name": n, "ecosystem": e}, "version": v}
                    for e, n, v in chunk
                ]
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.osv.dev/v1/querybatch",
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "server-audit"},
                method="POST",
            )
            set_alarm(15)
            with urllib.request.urlopen(req, timeout=12) as resp:
                res = json.loads(resp.read().decode("utf-8"))
            set_alarm(0)
            for (e, n, v), entry in zip(chunk, res.get("results", [])):
                for vv in entry.get("vulns", []) or []:
                    vid_c = vv.get("id")
                    if vid_c:
                        vm.setdefault(vid_c, set()).add(f"{e}:{n}@{v}")
        return vm

    def run_scanner_json(cmd, timeout=15):
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=False)
            if r.returncode == 0 and (r.stdout or "").strip():
                return json.loads(r.stdout)
        except Exception:
            pass
        return None

    verified_imgs = 0
    for (im_ref, im_dig), ent in list(img_groups.items())[:20]:
        scan_time = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec = {
            "image": im_ref,
            "image_digest": im_dig,
            "containers": sorted(set(ent["containers"]))[:10],
            "scan_time": scan_time,
            "scanner": "none",
            "sbom_source": "none",
            "ecosystem": "unknown",
            "packages_queried": 0,
            "fixable": 0,
            "unfixed": 0,
            "ignored_count": 0,
            "kev_matches": 0,
            "security_release_status": "unknown_no_registry_check",
            "status": "partial",
        }
        img_slug = re.sub(r"[^a-z0-9._-]+", "-", im_ref.lower()).strip("-")[:40] or "unknown"

        # 1. Local trivy (offline cached DB)
        if has_trivy and im_ref != "unknown":
            tdata = run_scanner_json(["trivy", "image", "--format", "json", "--quiet", "--skip-db-update", im_ref], timeout=15)
            if isinstance(tdata, dict):
                rec["scanner"] = "trivy"
                rec["sbom_source"] = "trivy_image"
                rec["status"] = "verified"
                for res_obj in (tdata.get("Results") or []):
                    for vuln in (res_obj.get("Vulnerabilities") or []):
                        vid_c = str(vuln.get("VulnerabilityID") or "")
                        pkg_c = str(vuln.get("PkgName") or "")
                        ver_c = str(vuln.get("InstalledVersion") or "")
                        fix_c = str(vuln.get("FixedVersion") or "")
                        sev_c = str(vuln.get("Severity") or "UNKNOWN").upper()
                        if fix_c:
                            rec["fixable"] += 1
                            lvl_c = "FAIL" if sev_c in ("CRITICAL", "HIGH") else ("WARN" if sev_c == "MEDIUM" else "INFO")
                            add_finding(lvl_c, f"cve.container.fixable.{vid_c.lower()}.{img_slug}", im_ref,
                                        f"Container image {im_ref} ({pkg_c}@{ver_c}): {vid_c} [{sev_c}] fix available ({fix_c})",
                                        evidence=f"digest={im_dig[:24]},scanner=trivy", recommendation=f"Rebuild or update {im_ref} with {pkg_c} >= {fix_c}",
                                        fixability="fix_available", approval_required=True)
                        else:
                            rec["unfixed"] += 1
                if rec["fixable"] > 0:
                    rec["security_release_status"] = "fix_available_rebuild_needed"

        # 2. Local grype
        elif has_grype and im_ref != "unknown":
            gdata = run_scanner_json(["grype", im_ref, "-o", "json", "-q"], timeout=15)
            if isinstance(gdata, dict):
                rec["scanner"] = "grype"
                rec["sbom_source"] = "grype_image"
                rec["status"] = "verified"
                for m in (gdata.get("matches") or []):
                    v = m.get("vulnerability") or {}
                    art = m.get("artifact") or {}
                    vid_c = str(v.get("id") or "")
                    sev_c = str(v.get("severity") or "UNKNOWN").upper()
                    fix_vers = (v.get("fix") or {}).get("versions") or []
                    if fix_vers:
                        rec["fixable"] += 1
                        lvl_c = "FAIL" if sev_c in ("CRITICAL", "HIGH") else ("WARN" if sev_c == "MEDIUM" else "INFO")
                        add_finding(lvl_c, f"cve.container.fixable.{vid_c.lower()}.{img_slug}", im_ref,
                                    f"Container image {im_ref} ({art.get('name', '?')}@{art.get('version', '?')}): {vid_c} [{sev_c}] fix available ({fix_vers[0]})",
                                    evidence=f"digest={im_dig[:24]},scanner=grype", recommendation=f"Update {im_ref} to pick up {fix_vers[0]}",
                                    fixability="fix_available", approval_required=True)
                    else:
                        rec["unfixed"] += 1
                if rec["fixable"] > 0:
                    rec["security_release_status"] = "fix_available_rebuild_needed"

        # 3. Local syft SBOM + api.osv.dev
        elif has_syft and im_ref != "unknown":
            sdata = run_scanner_json(["syft", im_ref, "-o", "cyclonedx-json", "-q"], timeout=15)
            if isinstance(sdata, dict):
                rec["sbom_source"] = "syft_cyclonedx"
                c_items = []
                for comp in (sdata.get("components") or [])[:250]:
                    purl = str(comp.get("purl") or "")
                    nm = str(comp.get("name") or "")
                    vr = str(comp.get("version") or "")
                    eco_c = ""
                    if purl.startswith("pkg:npm/"):
                        eco_c = "npm"
                    elif purl.startswith("pkg:pypi/"):
                        eco_c = "PyPI"
                    elif purl.startswith("pkg:golang/"):
                        eco_c = "Go"
                    elif purl.startswith("pkg:cargo/"):
                        eco_c = "crates.io"
                    if eco_c and nm and vr:
                        c_items.append((eco_c, nm, vr))
                if c_items:
                    try:
                        cvm = query_osv_batch(c_items)
                        rec["scanner"] = "syft+osv"
                        rec["packages_queried"] = len(c_items)
                        rec["status"] = "verified"
                        triage_container_osv(
                            cvm, rec, im_ref, im_dig, img_slug, "", "syft+osv",
                            details, add_finding, add_partial,
                            kev_lookup=kev_map, epss_lookup=epss_map, detail_fetcher=fetch_detail,
                        )
                    except Exception:
                        add_partial("container_cve", "osv_query_failed", f"syft+osv query failed for {im_ref}")

        # 4. Built-in read-only /proc/<pid>/root package DB extraction + api.osv.dev
        elif is_root_proc and ent["state_pids"]:
            pid = ent["state_pids"][0]
            proot = f"/proc/{pid}/root"
            osr_path = os.path.join(proot, "etc/os-release")
            if os.path.isfile(osr_path) and os.access(osr_path, os.R_OK):
                eco_c = map_os_release_to_osv(safe_read_lockfile(osr_path, 8192))
                c_pkgs = []
                if eco_c:
                    dpkg_p = os.path.join(proot, "var/lib/dpkg/status")
                    apk_p = os.path.join(proot, "lib/apk/db/installed")
                    if os.path.isfile(dpkg_p) and os.access(dpkg_p, os.R_OK):
                        c_pkgs = parse_dpkg_status(safe_read_lockfile(dpkg_p, 2 * 1024 * 1024))
                        rec["sbom_source"] = "proc_rootfs_dpkg"
                    elif os.path.isfile(apk_p) and os.access(apk_p, os.R_OK):
                        c_pkgs = parse_apk_installed(safe_read_lockfile(apk_p, 2 * 1024 * 1024))
                        rec["sbom_source"] = "proc_rootfs_apk"
                if eco_c and c_pkgs:
                    rec["ecosystem"] = eco_c
                    sel_c = [(eco_c, n, v) for n, v in c_pkgs[:200]]
                    try:
                        cvm = query_osv_batch(sel_c)
                        rec["scanner"] = "rootfs_osv"
                        rec["packages_queried"] = len(sel_c)
                        rec["status"] = "verified"
                        triage_container_osv(
                            cvm, rec, im_ref, im_dig, img_slug, eco_c, "rootfs_osv",
                            details, add_finding, add_partial,
                            kev_lookup=kev_map, epss_lookup=epss_map, detail_fetcher=fetch_detail,
                        )
                    except Exception:
                        set_alarm(0)
                        add_partial("container_cve", "osv_query_failed", f"rootfs OSV query failed for {im_ref}")
                else:
                    add_partial("container_cve", "unsupported_image_os", f"Could not extract supported package DB from {im_ref}")
            else:
                add_partial("container_cve", "unreadable_rootfs", f"/proc/{pid}/root/etc/os-release unreadable for {im_ref}")
        else:
            reason_c = "requires_root" if (not is_root_proc and ent["state_pids"]) else ("stopped_container_no_scanner" if not ent["state_pids"] else "no_scanner_available")
            add_partial("container_cve", reason_c, f"Container image {im_ref} ({im_dig[:24]}) not scanned (no local trivy/grype/syft and rootfs unavailable)")

        if rec["status"] == "verified":
            verified_imgs += 1
        summary["container_images"].append(rec)

    if verified_imgs == len(summary["container_images"]) and summary["container_images"]:
        container_cov = "verified"
    else:
        container_cov = "partial"

finish(summary, container_cov=container_cov)
