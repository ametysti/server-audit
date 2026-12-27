import datetime
import hashlib
import json
import os
import re
import sys
import tempfile

BOUNDARY_PREFIX = "@@SA_BOUNDARY_9e8f1c2d:"
BOUNDARY_SUFFIX = "@@"

SCHEMA_VERSION = os.environ.get("SA_SCHEMA_VERSION", "1.0")
STARTED_AT = os.environ.get("SA_STARTED_AT", "unknown")
FINISHED_AT = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
OUT_FORMAT = os.environ.get("SA_FORMAT", "text")
JSON_OUT = os.environ.get("SA_JSON_OUT", "")
MD_OUT = os.environ.get("SA_MD_OUT", "")
CBOM_OUT = os.environ.get("SA_CBOM_OUT", "")
STATE_FILE = os.environ.get("SA_STATE_FILE", "")
COMPARE_STATE = os.environ.get("SA_COMPARE_STATE", "")
EXCEPTIONS_FILE = os.environ.get("SA_EXCEPTIONS", "")
CHANGES_ONLY = os.environ.get("SA_CHANGES_ONLY", "false") == "true"
try:
    REMINDER_DAYS = max(0, int(os.environ.get("SA_REMINDER_DAYS", "30")))
except ValueError:
    REMINDER_DAYS = 30

# Recursive secret redaction
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
BEARER_RE = re.compile(r"(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._~+/=-]+", re.I)
KV_SECRET_RE = re.compile(r"(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?secret|client[_-]?secret|private[_-]?key|webhook[_-]?secret|requirepass|aws[_-]?secret[_-]?access[_-]?key|aws[_-]?session[_-]?token)\b\s*[:=]\s*['\"]?)([^\s'\",;]{4,})", re.I)
SET_COOKIE_RE = re.compile(r"(Set-Cookie\s*:\s*[^=;\s]+=)([^;\r\n]+)", re.I)
TOKEN_PREFIX_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")
HASH_RE = re.compile(r"(\$[156y]\$[A-Za-z0-9./=+$_-]{12,}|\$2[aby]\$\d{2}\$[A-Za-z0-9./]{40,}|\$argon2[id]{0,2}\$[A-Za-z0-9./=+$_,-]{16,}|SCRAM-SHA-(?:256|512)\$[A-Za-z0-9:/=+$,_-]{16,})")

def redact_str(s):
    if not s:
        return s
    s = PEM_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = URL_CRED_RE.sub(r"\1[REDACTED]@", s)
    s = BEARER_RE.sub(r"\1[REDACTED]", s)
    s = SET_COOKIE_RE.sub(r"\1[REDACTED]", s)
    s = KV_SECRET_RE.sub(r"\1[REDACTED]", s)
    s = TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", s)
    s = HASH_RE.sub("[REDACTED_HASH]", s)
    return s

def redact_obj(obj):
    if isinstance(obj, str):
        return redact_str(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if ks.lower() in ("password", "passwd", "secret", "token", "api_key", "private_key", "connection_string", "aws_secret_access_key", "aws_session_token", "cookie_value"):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_obj(v)
        return out
    return obj

def parse_sections(raw):
    sections = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line.startswith(BOUNDARY_PREFIX) and line.endswith(BOUNDARY_SUFFIX):
            if cur is not None:
                sections[cur] = "\n".join(buf)
            cur = line[len(BOUNDARY_PREFIX):-len(BOUNDARY_SUFFIX)]
            buf = []
        else:
            buf.append(line)
    if cur is not None:
        sections[cur] = "\n".join(buf)
    return sections

def make_stable_id(category, target, message):
    cat = re.sub(r"[^a-z0-9_]+", "_", (category or "general").lower()).strip("_") or "general"
    norm = (message or "").lower()
    norm = re.sub(r"\b\d+(?:\.\d+)?%?\b", "N", norm)
    norm = re.sub(r"/[a-z0-9._/-]+", "<path>", norm)
    norm = re.sub(r"[^a-z0-9]+", "_", norm).strip("_")
    slug = norm[:42] or "item"
    tgt_part = ""
    if target:
        ts = re.sub(r"[^a-z0-9._-]+", "-", target.lower()).strip("-")[:32]
        if ts:
            tgt_part = f".{ts}"
    h = hashlib.sha256(f"{cat}|{target}|{norm}".encode("utf-8")).hexdigest()[:6]
    return f"{cat}.{slug}{tgt_part}.{h}"

def parse_iso_utc(ts):
    if not ts or ts == "unknown":
        return None
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None

def parse_date_utc(ds):
    if not ds:
        return None
    try:
        return datetime.datetime.strptime(str(ds).strip()[:10], "%Y-%m-%d").date()
    except ValueError:
        return None

SEV_RANK = {"PASS": 0, "INFO": 1, "WARN": 2, "FAIL": 3}

def write_atomic_0600(path, content):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    fd, tmp_path = tempfile.mkstemp(prefix=".sa_tmp_", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

raw_in = sys.stdin.read()
sec = parse_sections(raw_in)

# Load inventory JSON
inventory = {}
inv_raw = sec.get("INVENTORY", "").strip()
if inv_raw:
    try:
        inventory = json.loads(inv_raw)
    except ValueError:
        inventory = {}

# Load CVE JSON
cve_data = {}
cve_raw = sec.get("CVE", "").strip()
if cve_raw:
    try:
        cve_data = json.loads(cve_raw)
    except ValueError:
        cve_data = {}

def load_json_section(name):
    raw_s = sec.get(name, "").strip()
    if not raw_s:
        return {}
    try:
        val = json.loads(raw_s)
        return val if isinstance(val, dict) else {}
    except ValueError:
        return {}

cred_data = load_json_section("CREDENTIALS")
audit_fim_data = load_json_section("AUDIT_FIM")
backup_rb_data = load_json_section("BACKUP_ROLLBACK")
upstream_data = load_json_section("UPSTREAM")
net_probe_data = load_json_section("NET_PROBES")
provider_data = load_json_section("PROVIDER_BOUNDARY")
crypto_cbom_data = load_json_section("CRYPTO_CBOM")
host_sec_data = load_json_section("HOST_SEC")
optional_modules = [
    ("credentials", cred_data),
    ("audit_fim", audit_fim_data),
    ("backup_rollback", backup_rb_data),
    ("upstream", upstream_data),
    ("net_probes", net_probe_data),
    ("provider_boundary", provider_data),
    ("crypto_cbom", crypto_cbom_data),
    ("host_security", host_sec_data),
]

# Collect skipped checks and partial coverage
skipped = []
seen_skip = set()
for line in sec.get("SKIPPED", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t", 1)
    chk = parts[0].strip()
    rsn = parts[1].strip() if len(parts) > 1 else "unknown"
    if (chk, rsn) not in seen_skip:
        seen_skip.add((chk, rsn))
        skipped.append({"check": chk, "reason": rsn})

partial_reasons = []
seen_part = set()
def add_part(area, reason, detail=""):
    key = (str(area), str(reason), str(detail))
    if key not in seen_part:
        seen_part.add(key)
        partial_reasons.append({"area": str(area), "reason": str(reason), "detail": str(detail)})

for line in sec.get("PARTIAL", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t", 2)
    add_part(parts[0], parts[1] if len(parts) > 1 else "unknown", parts[2] if len(parts) > 2 else "")
for p in (inventory.get("partial_coverage") or []):
    if isinstance(p, dict):
        add_part(p.get("area", "discovery"), p.get("reason", "unknown"), p.get("detail", ""))
for p in (cve_data.get("partial_coverage") or []):
    if isinstance(p, dict):
        add_part(p.get("area", "cve"), p.get("reason", "unknown"), p.get("detail", ""))
for mod_name, mod_obj in optional_modules:
    for p in (mod_obj.get("partial_coverage") or []):
        if isinstance(p, dict):
            add_part(p.get("area", mod_name), p.get("reason", "unknown"), p.get("detail", ""))

# Collect findings from bash, inventory, and CVE engine
findings = []
def add_f(level, fid, category, target, message, evidence="", risk="", recommendation="", fixability="unknown", approval_required=False, cve=None):
    lvl = str(level).upper()
    if lvl not in SEV_RANK:
        lvl = "INFO"
    clean_id = str(fid).strip() if fid else make_stable_id(category, target, message)
    app_bool = approval_required if isinstance(approval_required, bool) else str(approval_required).lower() == "true"
    rec = {
        "id": clean_id,
        "severity": lvl,
        "category": str(category or "general"),
        "target": str(target or ""),
        "message": str(message or ""),
        "evidence": str(evidence or ""),
        "risk": str(risk or ""),
        "recommendation": str(recommendation or ""),
        "fixability": str(fixability or "unknown"),
        "approval_required": app_bool,
        "status": "active",
        "alert": lvl in ("WARN", "FAIL"),
        "alert_reason": "initial" if lvl in ("WARN", "FAIL") else "",
        "first_seen": FINISHED_AT,
        "last_seen": FINISHED_AT,
    }
    if cve:
        rec["cve"] = cve
    findings.append(rec)

for line in sec.get("FINDINGS", "").splitlines():
    if not line.strip():
        continue
    parts = line.split("\t")
    while len(parts) < 10:
        parts.append("")
    add_f(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8], parts[9])

for f in (inventory.get("findings") or []):
    if isinstance(f, dict):
        add_f(
            f.get("level", "INFO"),
            f.get("id", ""),
            f.get("category", "discovery"),
            f.get("target", ""),
            f.get("message", ""),
            f.get("evidence", ""),
            f.get("risk", ""),
            f.get("recommendation", ""),
            f.get("fixability", "manual"),
            f.get("approval_required", False),
        )

for f in (cve_data.get("findings") or []):
    if isinstance(f, dict):
        add_f(
            f.get("level", "INFO"),
            f.get("id", ""),
            f.get("category", "cve"),
            f.get("target", ""),
            f.get("message", ""),
            f.get("evidence", ""),
            f.get("risk", ""),
            f.get("recommendation", ""),
            f.get("fixability", "unknown"),
            f.get("approval_required", False),
            cve=f.get("cve"),
        )

for mod_name, mod_obj in optional_modules:
    for f in (mod_obj.get("findings") or []):
        if isinstance(f, dict):
            add_f(
                f.get("level", "INFO"),
                f.get("id", ""),
                f.get("category", mod_name),
                f.get("target", ""),
                f.get("message", ""),
                f.get("evidence", ""),
                f.get("risk", ""),
                f.get("recommendation", ""),
                f.get("fixability", "manual"),
                f.get("approval_required", False),
                cve=f.get("cve"),
            )

# Deduplicate finding keys (preserve order, append index suffix if truly colliding)
seen_keys = {}
for f in findings:
    base_k = f"{f['id']}::{f['target']}"
    if base_k in seen_keys:
        seen_keys[base_k] += 1
        f["_state_key"] = f"{base_k}#{seen_keys[base_k]}"
    else:
        seen_keys[base_k] = 0
        f["_state_key"] = base_k

# Load previous state (if --state-file exists or --compare-state provided)
prev_state_path = STATE_FILE if (STATE_FILE and os.path.exists(STATE_FILE)) else COMPARE_STATE
prev_state = None
if prev_state_path:
    try:
        with open(prev_state_path, "r", encoding="utf-8") as sf:
            prev_state = json.load(sf)
        if not isinstance(prev_state, dict):
            raise ValueError("State root must be a JSON object")
    except Exception as e:
        sys.stderr.write(f"ERROR: Invalid state file {prev_state_path}: {e}\n")
        sys.exit(2)

# Load approved exceptions
exceptions_list = []
if EXCEPTIONS_FILE:
    try:
        with open(EXCEPTIONS_FILE, "r", encoding="utf-8") as ef:
            ex_raw = json.load(ef)
        if isinstance(ex_raw, dict) and isinstance(ex_raw.get("exceptions"), list):
            exceptions_list = ex_raw["exceptions"]
        elif isinstance(ex_raw, list):
            exceptions_list = ex_raw
        else:
            raise ValueError("Exceptions JSON must be a list or an object containing an 'exceptions' list")
    except Exception as e:
        sys.stderr.write(f"ERROR: Invalid exceptions file {EXCEPTIONS_FILE}: {e}\n")
        sys.exit(2)

today = datetime.datetime.now(datetime.timezone.utc).date()
prev_findings = (prev_state or {}).get("findings") or {}

# Evaluate exceptions
exc_accepted = []
exc_expired = []
exc_invalidated = []

def match_exception(f):
    for ex in exceptions_list:
        if not isinstance(ex, dict):
            continue
        efid = str(ex.get("finding_id", "")).strip()
        etgt = str(ex.get("target", "*")).strip() or "*"
        if efid and efid == f["id"]:
            if etgt == "*" or etgt == f["target"]:
                return ex
    return None

for f in findings:
    ex = match_exception(f)
    if not ex:
        continue
    exp_date = parse_date_utc(ex.get("expiry_date"))
    inval_reason = ""
    conds = ex.get("invalidation_conditions") or {}
    if isinstance(conds, dict):
        if conds.get("fix_available") and f["fixability"] == "fix_available":
            inval_reason = "fix_available"
        elif conds.get("in_kev") and (f.get("cve") or {}).get("in_kev"):
            inval_reason = "in_kev"
        elif conds.get("exposure_changes_to"):
            exp_targets = conds["exposure_changes_to"]
            if isinstance(exp_targets, str):
                exp_targets = [exp_targets]
            cur_exp = (f.get("cve") or {}).get("max_exposure", "")
            if cur_exp and cur_exp in exp_targets:
                inval_reason = f"exposure_changes_to:{cur_exp}"
        elif conds.get("severity_increases"):
            pf = prev_findings.get(f["_state_key"]) or {}
            prev_s = pf.get("severity", "")
            if prev_s and SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(prev_s, 0):
                inval_reason = f"severity_increased:{prev_s}->{f['severity']}"
    ex_summary = {
        "finding_id": f["id"],
        "target": f["target"],
        "reason": str(ex.get("reason", "")),
        "approver": str(ex.get("approver", "")),
        "approval_date": str(ex.get("approval_date", "")),
        "expiry_date": str(ex.get("expiry_date", "")),
    }
    if inval_reason:
        ex_summary["invalidation_reason"] = inval_reason
        f["status"] = "invalidated_exception"
        f["exception"] = ex_summary
        f["alert"] = f["severity"] in ("WARN", "FAIL")
        f["alert_reason"] = f"exception_invalidated:{inval_reason}"
        exc_invalidated.append(ex_summary)
    elif exp_date is not None and exp_date < today:
        f["status"] = "expired_exception"
        f["exception"] = ex_summary
        f["alert"] = f["severity"] in ("WARN", "FAIL")
        f["alert_reason"] = "exception_expired"
        exc_expired.append(ex_summary)
    else:
        f["status"] = "accepted_exception"
        f["exception"] = ex_summary
        f["alert"] = False
        f["alert_reason"] = ""
        exc_accepted.append(ex_summary)

# State diff and alert decisions
now_dt = parse_iso_utc(FINISHED_AT) or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
changes = {
    "compared_to": prev_state_path or "none",
    "services_added": [],
    "services_removed": [],
    "service_versions_changed": [],
    "container_digests_changed": [],
    "custom_binary_hashes_changed": [],
    "listeners_added": [],
    "listeners_removed": [],
    "users_added": [],
    "users_removed": [],
    "sudo_changed": False,
    "ssh_keys_added": [],
    "ssh_keys_removed": [],
    "ssh_host_keys_added": [],
    "ssh_host_keys_removed": [],
    "cbom_added": [],
    "cbom_removed": [],
    "cbom_pq_status_changed": [],
    "firewall_changed": False,
    "proxy_configs_changed": [],
    "file_capabilities_added": [],
    "file_capabilities_removed": [],
    "file_capabilities_changed": [],
    "sensitive_acls_added": [],
    "sensitive_acls_removed": [],
    "sensitive_acls_changed": [],
    "suid_sgid_added": [],
    "suid_sgid_removed": [],
    "sensitive_dir_perms_changed": [],
    "findings_new": [],
    "findings_changed": [],
    "findings_resolved": [],
    "new_fixable_or_exploited_cves": [],
}

new_findings_state = {}
for f in findings:
    sk = f["_state_key"]
    pf = prev_findings.get(sk)
    if pf:
        f["first_seen"] = pf.get("first_seen", FINISHED_AT)
        f["last_seen"] = FINISHED_AT
        if f["status"] == "active":
            reasons = []
            if SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(pf.get("severity", "INFO"), 0):
                reasons.append(f"severity_increased:{pf.get('severity')}->{f['severity']}")
            if f["fixability"] == "fix_available" and pf.get("fixability") != "fix_available":
                reasons.append("fix_newly_available")
            cur_kev = bool((f.get("cve") or {}).get("in_kev"))
            prev_kev = bool(pf.get("in_kev"))
            if cur_kev and not prev_kev:
                reasons.append("kev_confirmed")
            cur_exp = (f.get("cve") or {}).get("max_exposure", "")
            prev_exp = pf.get("max_exposure", "")
            if cur_exp and prev_exp and cur_exp != prev_exp:
                reasons.append(f"exposure_changed:{prev_exp}->{cur_exp}")
            if reasons:
                f["status"] = "changed"
                f["alert"] = f["severity"] in ("WARN", "FAIL")
                f["alert_reason"] = ",".join(reasons)
                changes["findings_changed"].append({"id": f["id"], "target": f["target"], "reasons": reasons})
                if f["category"] == "cve" and ("fix_newly_available" in reasons or "kev_confirmed" in reasons):
                    changes["new_fixable_or_exploited_cves"].append(f["id"])
            else:
                f["status"] = "unchanged"
                last_al = parse_iso_utc(pf.get("last_alerted", ""))
                if f["severity"] in ("WARN", "FAIL") and REMINDER_DAYS >= 0 and last_al is not None and (now_dt - last_al).days >= REMINDER_DAYS:
                    f["alert"] = True
                    f["alert_reason"] = f"reminder_interval_{REMINDER_DAYS}d"
                else:
                    f["alert"] = False
                    f["alert_reason"] = ""
    else:
        if f["status"] == "active" and prev_state is not None:
            f["status"] = "new"
            if f["severity"] in ("WARN", "FAIL"):
                f["alert"] = True
                f["alert_reason"] = "new"
                changes["findings_new"].append(f["id"])
            if f["category"] == "cve" and (f["fixability"] == "fix_available" or (f.get("cve") or {}).get("in_kev")):
                changes["new_fixable_or_exploited_cves"].append(f["id"])

    last_alerted = FINISHED_AT if f["alert"] else ((pf or {}).get("last_alerted", ""))
    new_findings_state[sk] = {
        "id": f["id"],
        "target": f["target"],
        "severity": f["severity"],
        "fixability": f["fixability"],
        "in_kev": bool((f.get("cve") or {}).get("in_kev")),
        "max_exposure": (f.get("cve") or {}).get("max_exposure", ""),
        "first_seen": f["first_seen"],
        "last_seen": f["last_seen"],
        "last_alerted": last_alerted,
        "status": f["status"],
    }

if prev_state is not None:
    cur_keys = set(new_findings_state.keys())
    for sk, pf in prev_findings.items():
        if sk not in cur_keys and pf.get("severity") in ("WARN", "FAIL"):
            changes["findings_resolved"].append(pf.get("id", sk))

    # Diff services
    prev_svcs = {s.get("id"): s for s in (prev_state.get("services") or []) if isinstance(s, dict) and s.get("id")}
    cur_svcs = {s.get("id"): s for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("id")}
    changes["services_added"] = sorted(set(cur_svcs.keys()) - set(prev_svcs.keys()))
    changes["services_removed"] = sorted(set(prev_svcs.keys()) - set(cur_svcs.keys()))
    for sid in sorted(set(cur_svcs.keys()) & set(prev_svcs.keys())):
        cv = cur_svcs[sid].get("version", "unknown")
        pv = prev_svcs[sid].get("version", "unknown")
        if cv != pv:
            changes["service_versions_changed"].append({"id": sid, "from": pv, "to": cv})
        cd = (cur_svcs[sid].get("container") or {}).get("image_digest", cur_svcs[sid].get("image_digest", "unknown")) if isinstance(cur_svcs[sid].get("container"), dict) else cur_svcs[sid].get("image_digest", "unknown")
        pd = prev_svcs[sid].get("image_digest", "unknown")
        if cd != pd:
            changes["container_digests_changed"].append({"id": sid, "from": pd, "to": cd})

    # Diff custom binary hashes
    prev_bins = prev_state.get("custom_binary_hashes") or {}
    cur_bins = {b.get("path"): b.get("sha256") for b in (inventory.get("custom_binaries") or []) if isinstance(b, dict) and b.get("path")}
    for bp in sorted(set(cur_bins.keys()) | set(prev_bins.keys())):
        if cur_bins.get(bp) != prev_bins.get(bp):
            changes["custom_binary_hashes_changed"].append({"path": bp, "from": prev_bins.get(bp, "absent"), "to": cur_bins.get(bp, "absent")})

    # Diff listeners
    prev_ls = set(prev_state.get("listeners") or [])
    cur_ls = {f"{l.get('proto')}:{l.get('family')}:{l.get('bind')}:{l.get('port')}" for l in (inventory.get("listeners") or []) if isinstance(l, dict)}
    changes["listeners_added"] = sorted(cur_ls - prev_ls)
    changes["listeners_removed"] = sorted(prev_ls - cur_ls)

    # Diff host snapshot
    prev_hs = prev_state.get("host_snapshot") or {}
    cur_hs = inventory.get("host_snapshot") or {}
    prev_u = {u.get("name") for u in (prev_hs.get("users") or []) if isinstance(u, dict)}
    cur_u = {u.get("name") for u in (cur_hs.get("users") or []) if isinstance(u, dict)}
    changes["users_added"] = sorted(x for x in (cur_u - prev_u) if x)
    changes["users_removed"] = sorted(x for x in (prev_u - cur_u) if x)
    if prev_hs.get("sudo_rules_hash", "unknown") != cur_hs.get("sudo_rules_hash", "unknown"):
        changes["sudo_changed"] = True
    prev_ak = set(prev_hs.get("ssh_authorized_keys_fingerprints") or [])
    cur_ak = set(cur_hs.get("ssh_authorized_keys_fingerprints") or [])
    changes["ssh_keys_added"] = sorted(cur_ak - prev_ak)
    changes["ssh_keys_removed"] = sorted(prev_ak - cur_ak)
    if "ssh_host_key_fingerprints" in prev_hs and "ssh_host_key_fingerprints" in cur_hs:
        prev_hk = set(prev_hs.get("ssh_host_key_fingerprints") or [])
        cur_hk = set(cur_hs.get("ssh_host_key_fingerprints") or [])
        changes["ssh_host_keys_added"] = sorted(cur_hk - prev_hk)
        changes["ssh_host_keys_removed"] = sorted(prev_hk - cur_hk)
        if changes["ssh_host_keys_added"] or changes["ssh_host_keys_removed"]:
            emit_state_change_warn_hk = True
        else:
            emit_state_change_warn_hk = False
    else:
        emit_state_change_warn_hk = False
    if prev_hs.get("firewall_hash", "unknown") != cur_hs.get("firewall_hash", "unknown"):
        changes["firewall_changed"] = True
    prev_ph = prev_hs.get("proxy_config_hashes") or {}
    cur_ph = cur_hs.get("proxy_config_hashes") or {}
    for pp in sorted(set(prev_ph.keys()) | set(cur_ph.keys())):
        if prev_ph.get(pp) != cur_ph.get(pp):
            changes["proxy_configs_changed"].append(pp)

    # Priority 9 state-diff tracking: capabilities, ACLs, SUID/SGID, sensitive dir perms
    def emit_state_change_warn(fid, target, msg, ev):
        rec = {
            "id": fid,
            "severity": "WARN",
            "category": "integrity",
            "target": target,
            "message": msg,
            "evidence": ev,
            "risk": "Privilege-escalation or permission-boundary drift detected since previous state",
            "recommendation": "Verify this change was operator-approved and investigate unexpected modifications",
            "fixability": "manual",
            "approval_required": True,
            "status": "new",
            "alert": True,
            "alert_reason": "state_drift",
            "first_seen": FINISHED_AT,
            "last_seen": FINISHED_AT,
        }
        findings.append(rec)
        changes["findings_new"].append(fid)

    if "file_capabilities" in prev_hs and "file_capabilities" in cur_hs:
        prev_caps = prev_hs.get("file_capabilities") or {}
        cur_caps = cur_hs.get("file_capabilities") or {}
        if isinstance(prev_caps, dict) and isinstance(cur_caps, dict):
            changes["file_capabilities_added"] = sorted(set(cur_caps.keys()) - set(prev_caps.keys()))
            changes["file_capabilities_removed"] = sorted(set(prev_caps.keys()) - set(cur_caps.keys()))
            for fp in sorted(set(cur_caps.keys()) & set(prev_caps.keys())):
                if cur_caps.get(fp) != prev_caps.get(fp):
                    changes["file_capabilities_changed"].append({"path": fp, "from": prev_caps.get(fp), "to": cur_caps.get(fp)})
            if changes["file_capabilities_added"] or changes["file_capabilities_changed"]:
                emit_state_change_warn(
                    "state.file_capability_changed",
                    "file_capabilities",
                    f"File capabilities changed since previous state (added={len(changes['file_capabilities_added'])}, changed={len(changes['file_capabilities_changed'])})",
                    ",".join((changes["file_capabilities_added"] + [c["path"] for c in changes["file_capabilities_changed"]])[:10]),
                )

    if "sensitive_acls" in prev_hs and "sensitive_acls" in cur_hs:
        prev_acls = prev_hs.get("sensitive_acls") or {}
        cur_acls = cur_hs.get("sensitive_acls") or {}
        if isinstance(prev_acls, dict) and isinstance(cur_acls, dict):
            changes["sensitive_acls_added"] = sorted(set(cur_acls.keys()) - set(prev_acls.keys()))
            changes["sensitive_acls_removed"] = sorted(set(prev_acls.keys()) - set(cur_acls.keys()))
            for fp in sorted(set(cur_acls.keys()) & set(prev_acls.keys())):
                if cur_acls.get(fp) != prev_acls.get(fp):
                    changes["sensitive_acls_changed"].append(fp)
            if changes["sensitive_acls_added"] or changes["sensitive_acls_changed"]:
                emit_state_change_warn(
                    "state.sensitive_acl_changed",
                    "sensitive_acls",
                    f"Sensitive file/directory ACLs changed since previous state (added={len(changes['sensitive_acls_added'])}, changed={len(changes['sensitive_acls_changed'])})",
                    ",".join((changes["sensitive_acls_added"] + changes["sensitive_acls_changed"])[:10]),
                )

    if "suid_sgid_files" in prev_hs and "suid_sgid_files" in cur_hs:
        prev_suid = set(prev_hs.get("suid_sgid_files") or [])
        cur_suid = set(cur_hs.get("suid_sgid_files") or [])
        changes["suid_sgid_added"] = sorted(cur_suid - prev_suid)
        changes["suid_sgid_removed"] = sorted(prev_suid - cur_suid)
        if changes["suid_sgid_added"]:
            emit_state_change_warn(
                "state.suid_sgid_added",
                "suid_sgid_files",
                f"New SUID/SGID file(s) detected since previous state (count={len(changes['suid_sgid_added'])})",
                ",".join(changes["suid_sgid_added"][:10]),
            )

    if "sensitive_dir_perms" in prev_hs and "sensitive_dir_perms" in cur_hs:
        prev_dp = prev_hs.get("sensitive_dir_perms") or {}
        cur_dp = cur_hs.get("sensitive_dir_perms") or {}
        if isinstance(prev_dp, dict) and isinstance(cur_dp, dict):
            for dp in sorted(set(prev_dp.keys()) | set(cur_dp.keys())):
                if prev_dp.get(dp) != cur_dp.get(dp):
                    changes["sensitive_dir_perms_changed"].append({"path": dp, "from": prev_dp.get(dp, "absent"), "to": cur_dp.get(dp, "absent")})
            if changes["sensitive_dir_perms_changed"]:
                emit_state_change_warn(
                    "state.sensitive_dir_perms_changed",
                    "sensitive_dir_perms",
                    f"Sensitive directory permission/owner changed since previous state (count={len(changes['sensitive_dir_perms_changed'])})",
                    ",".join(c["path"] for c in changes["sensitive_dir_perms_changed"][:10]),
                )

    if emit_state_change_warn_hk:
        emit_state_change_warn(
            "state.ssh_host_key_changed",
            "ssh_host_keys",
            f"SSH host key fingerprint(s) changed since previous state (added={len(changes['ssh_host_keys_added'])}, removed={len(changes['ssh_host_keys_removed'])})",
            ",".join((changes["ssh_host_keys_added"] + changes["ssh_host_keys_removed"])[:6]),
        )

# Merge CBOM entries from crypto_cbom_check.py and live net_probes.py
_cbom_by_id = {}
for _ce in ((crypto_cbom_data.get("meta") or {}).get("cbom_entries") or []):
    if isinstance(_ce, dict) and _ce.get("id"):
        _cbom_by_id[str(_ce["id"])] = _ce
for _pe in ((net_probe_data.get("meta") or {}).get("cbom_entries") or []):
    if isinstance(_pe, dict) and _pe.get("id"):
        _pid = str(_pe["id"])
        if _pid not in _cbom_by_id or (_pe.get("verified_live") and not _cbom_by_id[_pid].get("verified_live")):
            _cbom_by_id[_pid] = _pe
cbom_entries = [_cbom_by_id[k] for k in sorted(_cbom_by_id.keys())]
_cbom_by_pq = {}
_cbom_by_purpose = {}
_cbom_hndl_classical = 0
_cbom_live = 0
for _ce in cbom_entries:
    _ps = str(_ce.get("pq_status") or "unknown")
    _pp = str(_ce.get("purpose") or "unknown")
    _cbom_by_pq[_ps] = _cbom_by_pq.get(_ps, 0) + 1
    _cbom_by_purpose[_pp] = _cbom_by_purpose.get(_pp, 0) + 1
    if _ce.get("hndl_relevant") and _ps == "classical":
        _cbom_hndl_classical += 1
    if _ce.get("verified_live"):
        _cbom_live += 1
cbom_summary = {
    "total": len(cbom_entries),
    "by_pq_status": _cbom_by_pq,
    "by_purpose": _cbom_by_purpose,
    "hndl_relevant_classical": _cbom_hndl_classical,
    "verified_live": _cbom_live,
}
cbom_snapshot = {str(e["id"]): str(e.get("pq_status") or "unknown") for e in cbom_entries if e.get("id")}

if prev_state is not None and isinstance(prev_state.get("cbom_snapshot"), dict):
    _prev_cbom = prev_state["cbom_snapshot"]
    changes["cbom_added"] = sorted(set(cbom_snapshot.keys()) - set(_prev_cbom.keys()))
    changes["cbom_removed"] = sorted(set(_prev_cbom.keys()) - set(cbom_snapshot.keys()))
    _cbom_regress = []
    for _cid in sorted(set(cbom_snapshot.keys()) & set(_prev_cbom.keys())):
        if _prev_cbom[_cid] != cbom_snapshot[_cid]:
            changes["cbom_pq_status_changed"].append({"id": _cid, "from": _prev_cbom[_cid], "to": cbom_snapshot[_cid]})
            if _prev_cbom[_cid] == "hybrid-pq" and cbom_snapshot[_cid] == "classical":
                _cbom_regress.append(_cid)
    if _cbom_regress:
        findings.append({
            "id": "state.cbom_pq_regression",
            "severity": "WARN",
            "category": "crypto",
            "target": "cbom",
            "message": f"Cryptographic inventory detected PQ regression (hybrid-pq -> classical): {', '.join(_cbom_regress[:8])}",
            "evidence": ",".join(_cbom_regress[:8]),
            "risk": "Traffic or services regressed from hybrid PQ protection to classical-only algorithms",
            "recommendation": "Verify recent config or library updates and restore hybrid PQ configuration",
            "fixability": "manual",
            "approval_required": True,
            "status": "new",
            "alert": True,
            "alert_reason": "state_drift",
            "first_seen": FINISHED_AT,
            "last_seen": FINISHED_AT,
        })
        changes["findings_new"].append("state.cbom_pq_regression")

# Strip internal _state_key before output
for f in findings:
    f.pop("_state_key", None)

# Compute summary & exit code
pass_total = sum(1 for f in findings if f["severity"] == "PASS")
info_total = sum(1 for f in findings if f["severity"] == "INFO")
warn_total = sum(1 for f in findings if f["severity"] == "WARN")
fail_total = sum(1 for f in findings if f["severity"] == "FAIL")

warn_unaccepted = sum(1 for f in findings if f["severity"] == "WARN" and f["status"] != "accepted_exception")
fail_unaccepted = sum(1 for f in findings if f["severity"] == "FAIL" and f["status"] != "accepted_exception")
warn_alertable = sum(1 for f in findings if f["severity"] == "WARN" and f["alert"])
fail_alertable = sum(1 for f in findings if f["severity"] == "FAIL" and f["alert"])

eff_fail = fail_alertable if CHANGES_ONLY else fail_unaccepted
eff_warn = warn_alertable if CHANGES_ONLY else warn_unaccepted
is_partial = bool(partial_reasons) or os.environ.get("SA_PARTIAL_AUDIT", "false") == "true"

if eff_fail > 0:
    result = "failed"
    exit_code = 1
elif is_partial:
    result = "partial"
    exit_code = 4
elif eff_warn > 0:
    result = "warnings"
    exit_code = 3
else:
    result = "clean"
    exit_code = 0

summary = {
    "passed": pass_total,
    "info": info_total,
    "warnings": warn_total,
    "failed": fail_total,
    "warnings_unaccepted": warn_unaccepted,
    "failed_unaccepted": fail_unaccepted,
    "warnings_alertable": warn_alertable,
    "failed_alertable": fail_alertable,
    "accepted_exceptions": len(exc_accepted),
    "expired_exceptions": len(exc_expired),
    "invalidated_exceptions": len(exc_invalidated),
    "services_discovered": len(inventory.get("services") or []),
    "unknown_services": sum(1 for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("category") == "unknown"),
    "skipped_checks": len(skipped),
    "partial_coverage_items": len(partial_reasons),
    "partial": is_partial,
}

# Explicit area coverage map (verified | partial | unverified)
coverage_map = {
    "provider_boundary": "unverified",
    "http_tls_dns": "unverified",
    "auditd": "unverified",
    "fim": "unverified",
    "capabilities": "unverified",
    "acls": "unverified",
    "container_cves": "unverified",
    "backups": "unverified",
    "rollback": "unverified",
    "upstream": "unverified",
}
inv_cov = inventory.get("coverage") or {}
if isinstance(inv_cov, dict):
    for k, v in inv_cov.items():
        if v in ("verified", "partial", "unverified"):
            coverage_map[k] = v
cve_cov = cve_data.get("coverage") or {}
if isinstance(cve_cov, dict):
    for k, v in cve_cov.items():
        if v in ("verified", "partial", "unverified"):
            coverage_map[k] = v
elif cve_data.get("cve_summary", {}).get("container_images"):
    imgs = cve_data["cve_summary"]["container_images"]
    if all(im.get("status") == "verified" for im in imgs if isinstance(im, dict)):
        coverage_map["container_cves"] = "verified"
    else:
        coverage_map["container_cves"] = "partial"
for _mn, _mo in optional_modules:
    mc = _mo.get("coverage") or {}
    if isinstance(mc, dict):
        for k, v in mc.items():
            if v in ("verified", "partial", "unverified"):
                coverage_map[k] = v

# Populate structured module metadata
backup_meta = (backup_rb_data.get("meta") or {}).get("backup_evidence") or {}
rollback_meta = (backup_rb_data.get("meta") or {}).get("rollback_readiness") or {}
audit_fim_meta = audit_fim_data.get("meta") or {}
upstream_meta = upstream_data.get("meta") or {}
provider_meta = provider_data.get("meta") or {}
net_probe_meta = net_probe_data.get("meta") or {}

report = {
    "schema_version": SCHEMA_VERSION,
    "started_at": STARTED_AT,
    "finished_at": FINISHED_AT,
    "host": {
        "os_id": os.environ.get("SA_OS_ID", "unknown"),
        "os_pretty": os.environ.get("SA_OS_PRETTY", "unknown"),
        "kernel": os.environ.get("SA_KERNEL", "unknown"),
        "arch": os.environ.get("SA_ARCH", "unknown"),
        "is_root": os.environ.get("SA_IS_ROOT", "false") == "true",
        "openssl_version": os.environ.get("SA_OSSL_VER", "unknown"),
        "openssl_pq": os.environ.get("SA_HAS_OSSL_PQ", "false") == "true",
    },
    "options": {
        "format": OUT_FORMAT,
        "changes_only": CHANGES_ONLY,
        "reminder_days": REMINDER_DAYS,
        "check_cves": os.environ.get("SA_CHECK_CVES", "false") == "true",
        "check_kev_epss": os.environ.get("SA_CHECK_KEV_EPSS", "false") == "true",
        "check_upstream": os.environ.get("SA_CHECK_UPSTREAM", "false") == "true",
        "only_db": os.environ.get("SA_ONLY_DB", "false") == "true",
        "skip_db": os.environ.get("SA_SKIP_DB", "false") == "true",
        "fix": os.environ.get("SA_DO_FIX", "false") == "true",
        "probe_origin": os.environ.get("SA_PROBE_ORIGIN", ""),
        "probe_http_count": int(os.environ.get("SA_PROBE_HTTP_COUNT", "0") or 0),
        "probe_dns_count": int(os.environ.get("SA_PROBE_DNS_COUNT", "0") or 0),
        "backup_evidence": bool(os.environ.get("SA_BACKUP_EVIDENCE", "")),
        "verify_backup_archive": bool(os.environ.get("SA_VERIFY_BACKUP_ARCHIVE", "")),
    },
    "result": result,
    "exit_code": exit_code,
    "summary": summary,
    "coverage": coverage_map,
    "inventory": {
        "services": inventory.get("services") or [],
        "listeners": inventory.get("listeners") or [],
        "custom_binaries": inventory.get("custom_binaries") or [],
        "container_images": inventory.get("container_images") or [],
        "deployment_definitions": inventory.get("deployment_definitions") or [],
        "language_artifacts_and_sboms": inventory.get("language_artifacts_and_sboms") or [],
        "schedules": inventory.get("schedules") or [],
        "proxy_routes": inventory.get("proxy_routes") or [],
    },
    "findings": findings,
    "exceptions": {
        "accepted": exc_accepted,
        "expired": exc_expired,
        "invalidated": exc_invalidated,
    },
    "changes": changes,
    "cve_summary": cve_data.get("cve_summary") or {},
    "backup_evidence": backup_meta,
    "rollback_readiness": rollback_meta,
    "audit_fim": audit_fim_meta,
    "upstream_summary": upstream_meta,
    "http_tls_dns": net_probe_meta,
    "provider_boundary_checklist": provider_meta.get("checklist") or [],
    "crypto_inventory": {
        "summary": cbom_summary,
        "entries": cbom_entries,
    },
    "skipped_checks": skipped,
    "partial_coverage": partial_reasons,
}

# Build state object for persistence
state_out = {
    "schema_version": SCHEMA_VERSION,
    "updated_at": FINISHED_AT,
    "findings": new_findings_state,
    "services": [
        {
            "id": s.get("id"),
            "version": s.get("version", "unknown"),
            "image_digest": (s.get("container") or {}).get("image_digest", "unknown") if isinstance(s.get("container"), dict) else "unknown",
            "category": s.get("category", "unknown"),
        }
        for s in (inventory.get("services") or []) if isinstance(s, dict) and s.get("id")
    ],
    "custom_binary_hashes": {
        b.get("path"): b.get("sha256")
        for b in (inventory.get("custom_binaries") or []) if isinstance(b, dict) and b.get("path")
    },
    "listeners": sorted({
        f"{l.get('proto')}:{l.get('family')}:{l.get('bind')}:{l.get('port')}"
        for l in (inventory.get("listeners") or []) if isinstance(l, dict)
    }),
    "host_snapshot": inventory.get("host_snapshot") or {},
    "cbom_snapshot": cbom_snapshot,
}

def build_cyclonedx_cbom(rep):
    ci = rep.get("crypto_inventory") or {}
    entries = ci.get("entries") or []
    components = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        purpose = str(e.get("purpose") or "unknown")
        if purpose in ("key_establishment", "key_wrapping"):
            primitive = "kem"
        elif purpose == "authentication_signature":
            primitive = "signature"
        elif purpose == "artifact_signing":
            primitive = "signature"
        elif purpose == "symmetric_encryption":
            primitive = "ae"
        else:
            primitive = "unknown"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": str(e.get("id") or "crypto:unknown"),
            "name": f"{e.get('protocol', 'unknown')}:{e.get('target', 'unknown')}",
            "version": str(e.get("library") or "unknown"),
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": primitive,
                },
            },
            "properties": [
                {"name": "server-audit:endpoint_class", "value": str(e.get("endpoint_class") or "unknown")},
                {"name": "server-audit:purpose", "value": purpose},
                {"name": "server-audit:algorithm", "value": str(e.get("algorithm") or "unknown")},
                {"name": "server-audit:pq_status", "value": str(e.get("pq_status") or "unknown")},
                {"name": "server-audit:hndl_relevant", "value": "true" if e.get("hndl_relevant") else "false"},
                {"name": "server-audit:verified_live", "value": "true" if e.get("verified_live") else "false"},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": rep.get("finished_at", FINISHED_AT),
            "tools": [{"vendor": "server-audit", "name": "audit.sh", "version": str(rep.get("schema_version", "1.0"))}],
            "properties": [
                {"name": "server-audit:hndl_relevant_classical", "value": str((ci.get("summary") or {}).get("hndl_relevant_classical", 0))},
                {"name": "server-audit:os_id", "value": str((rep.get("host") or {}).get("os_id", "unknown"))},
            ],
        },
        "components": components,
    }

# Redact EVERYTHING recursively before writing or printing
report = redact_obj(report)
state_out = redact_obj(state_out)

def render_markdown(rep):
    lines = []
    lines.append("# Server Audit Report")
    lines.append("")
    lines.append(f"- Schema version: `{rep['schema_version']}`")
    lines.append(f"- Finished at: `{rep['finished_at']}`")
    lines.append(f"- Result: **{rep['result']}** (exit code `{rep['exit_code']}`)")
    lines.append(f"- OS: `{rep['host']['os_pretty']}` | kernel: `{rep['host']['kernel']}` | arch: `{rep['host']['arch']}`")
    lines.append("")
    s = rep["summary"]
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | ---: |")
    lines.append(f"| Passed | {s['passed']} |")
    lines.append(f"| Warnings (unaccepted) | {s['warnings']} ({s['warnings_unaccepted']}) |")
    lines.append(f"| Failed (unaccepted) | {s['failed']} ({s['failed_unaccepted']}) |")
    lines.append(f"| Info | {s['info']} |")
    lines.append(f"| Accepted / Expired / Invalidated exceptions | {s['accepted_exceptions']} / {s['expired_exceptions']} / {s['invalidated_exceptions']} |")
    lines.append(f"| Services discovered (unknown) | {s['services_discovered']} ({s['unknown_services']}) |")
    lines.append(f"| Skipped checks | {s['skipped_checks']} |")
    lines.append(f"| Partial coverage items | {s['partial_coverage_items']} |")
    lines.append("")

    if rep["inventory"]["services"]:
        lines.append("## Service Inventory")
        lines.append("")
        lines.append("| ID | Category | Confidence | Source | Version | Exposure |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for svc in rep["inventory"]["services"]:
            exp = (svc.get("network") or {}).get("exposure", "unknown")
            lines.append(f"| `{svc.get('id')}` | `{svc.get('category')}` | `{svc.get('identity_confidence')}` | `{svc.get('installation_source')}` | `{svc.get('version')}` | `{exp}` |")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    shown = [f for f in rep["findings"] if f["severity"] in ("FAIL", "WARN")]
    if CHANGES_ONLY:
        shown = [f for f in shown if f["alert"]]
    if shown:
        for f in shown:
            lines.append(f"- **[{f['severity']}]** `{f['id']}` ({f['status']}): {f['message']}")
            if f.get("recommendation"):
                lines.append(f"  - Recommendation: {f['recommendation']}")
    else:
        lines.append("No active alertable WARN/FAIL findings.")
    lines.append("")

    if rep["exceptions"]["accepted"] or rep["exceptions"]["expired"] or rep["exceptions"]["invalidated"]:
        lines.append("## Exceptions")
        lines.append("")
        for kind in ("accepted", "expired", "invalidated"):
            for ex in rep["exceptions"][kind]:
                lines.append(f"- **{kind}**: `{ex['finding_id']}` target=`{ex['target']}` expiry=`{ex['expiry_date']}` reason={ex['reason']}")
        lines.append("")

    cs = rep.get("cve_summary") or {}
    if cs:
        lines.append("## CVE Summary")
        lines.append("")
        lines.append(f"- Ecosystem: `{cs.get('ecosystem', 'unknown')}` | Queried: `{cs.get('packages_queried', 0)}` / `{cs.get('packages_total', 0)}` (omitted by cap: `{cs.get('packages_omitted_by_cap', 0)}`)")
        lines.append(f"- Fixable: `{cs.get('fixable', 0)}` | Unfixed: `{cs.get('unfixed', 0)}` | Ignored: `{cs.get('ignored_count', 0)}` | Unscored: `{cs.get('unscored_count', 0)}` | KEV: `{cs.get('kev_matches', 0)}` | EPSS>=0.5: `{cs.get('epss_high_count', 0)}`")
        if cs.get("lockfiles_scanned", 0):
            lines.append(f"- Lockfiles scanned: `{cs.get('lockfiles_scanned', 0)}` | Lockfile pkgs queried: `{cs.get('lockfile_packages_queried', 0)}` (omitted: `{cs.get('lockfile_packages_omitted_by_cap', 0)}`) | Lockfile fixable/unfixed: `{cs.get('lockfile_fixable', 0)}` / `{cs.get('lockfile_unfixed', 0)}`")
        cimgs = cs.get("container_images") or []
        if cimgs:
            lines.append(f"- Container images evaluated: `{len(cimgs)}`")
            for ci in cimgs[:20]:
                if isinstance(ci, dict):
                    lines.append(f"  - `{ci.get('image')}` (`{str(ci.get('image_digest', 'unknown'))[:24]}`): status=`{ci.get('status')}`, scanner=`{ci.get('scanner')}`, fixable=`{ci.get('fixable', 0)}`, unfixed=`{ci.get('unfixed', 0)}`")
        if cs.get("coverage_note"):
            lines.append(f"- Coverage note: {cs['coverage_note']}")
        lines.append("")

    cov = rep.get("coverage") or {}
    if cov:
        lines.append("## Coverage Status")
        lines.append("")
        lines.append("| Area | Status |")
        lines.append("| :--- | :--- |")
        for ck in sorted(cov.keys()):
            lines.append(f"| `{ck}` | `{cov[ck]}` |")
        lines.append("")

    be = rep.get("backup_evidence") or {}
    if be:
        lines.append("## Backup Evidence")
        lines.append("")
        lines.append(f"- Tools: `{', '.join(be.get('tools') or []) or 'none'}` | Remote snapshot age: `{be.get('remote_snapshot_age', 'unknown')}` | Local staging age: `{be.get('local_staging_age', 'unknown')}`")
        lines.append(f"- Last restore test: `{be.get('last_restore_test_at', 'unknown')}` (`{be.get('last_restore_test_result', 'unknown')}`)")
        lines.append("")

    rb = rep.get("rollback_readiness") or {}
    if rb:
        lines.append("## Rollback Readiness")
        lines.append("")
        lines.append(f"- Stateful services: `{rb.get('stateful_services_count', 0)}` | Unpinned containers: `{rb.get('unpinned_containers', 0)}` | Missing healthcheck: `{rb.get('missing_healthchecks', 0)}` | Missing pre-update snapshot: `{rb.get('missing_pre_update_snapshots', 0)}`")
        lines.append("")

    pbc = rep.get("provider_boundary_checklist") or []
    if pbc:
        lines.append("## Provider Boundary Manual Checklist")
        lines.append("")
        for item in pbc:
            lines.append(f"- [ ] {item}")
        lines.append("")

    ci = rep.get("crypto_inventory") or {}
    c_entries = ci.get("entries") or []
    if c_entries:
        csum = ci.get("summary") or {}
        lines.append("## Crypto Inventory (CBOM)")
        lines.append("")
        lines.append(f"- Total assets: `{csum.get('total', 0)}` | HNDL-relevant classical: `{csum.get('hndl_relevant_classical', 0)}` | Live verified: `{csum.get('verified_live', 0)}`")
        lines.append("")
        lines.append("| ID | Protocol | Purpose | Algorithm | Library | PQ Status | Live |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for ce in c_entries[:60]:
            lines.append(f"| `{ce.get('id')}` | `{ce.get('protocol')}` | `{ce.get('purpose')}` | `{ce.get('algorithm')}` | `{ce.get('library')}` | `{ce.get('pq_status')}` | `{ce.get('verified_live')}` |")
        lines.append("")

    ch = rep["changes"]
    if ch.get("compared_to") != "none":
        lines.append("## Changes Since Previous State")
        lines.append("")
        lines.append(f"- Added services: {len(ch['services_added'])} | Removed: {len(ch['services_removed'])} | Version changes: {len(ch['service_versions_changed'])} | Digest changes: {len(ch['container_digests_changed'])}")
        lines.append(f"- Custom binary hash changes: {len(ch['custom_binary_hashes_changed'])} | Listeners +/-: {len(ch['listeners_added'])}/{len(ch['listeners_removed'])}")
        lines.append(f"- Users +/-: {len(ch['users_added'])}/{len(ch['users_removed'])} | Sudo changed: {ch['sudo_changed']} | Firewall changed: {ch['firewall_changed']} | SSH keys +/-: {len(ch['ssh_keys_added'])}/{len(ch['ssh_keys_removed'])}")
        lines.append(f"- Capabilities +/-/chg: {len(ch['file_capabilities_added'])}/{len(ch['file_capabilities_removed'])}/{len(ch['file_capabilities_changed'])} | ACLs +/-/chg: {len(ch['sensitive_acls_added'])}/{len(ch['sensitive_acls_removed'])}/{len(ch['sensitive_acls_changed'])} | SUID/SGID +/-: {len(ch['suid_sgid_added'])}/{len(ch['suid_sgid_removed'])} | Dir perms chg: {len(ch['sensitive_dir_perms_changed'])}")
        lines.append(f"- Findings new/changed/resolved: {len(ch['findings_new'])}/{len(ch['findings_changed'])}/{len(ch['findings_resolved'])}")
        lines.append("")

    if rep["partial_coverage"] or rep["skipped_checks"]:
        lines.append("## Partial Coverage and Skipped Checks")
        lines.append("")
        for p in rep["partial_coverage"]:
            lines.append(f"- Partial (`{p['area']}` / `{p['reason']}`): {p['detail']}")
        for sk in rep["skipped_checks"]:
            lines.append(f"- Skipped (`{sk['check']}`): {sk['reason']}")
        lines.append("")
    return "\n".join(lines) + "\n"

def render_text(rep):
    out = []
    suppressed = 0
    for f in rep["findings"]:
        if f["status"] == "accepted_exception":
            out.append(f"[INFO] [ACCEPTED EXCEPTION] {f['id']}: {f['message']}")
            continue
        if CHANGES_ONLY and f["severity"] in ("WARN", "FAIL") and not f["alert"]:
            suppressed += 1
            continue
        if CHANGES_ONLY and f["severity"] in ("PASS", "INFO"):
            continue
        out.append(f"[{f['severity']}] {f['message']}")
    if suppressed:
        out.append(f"[INFO] Suppressed {suppressed} unchanged previously seen finding(s) (--changes-only)")

    svcs = rep["inventory"]["services"]
    if svcs:
        unk = sum(1 for s in svcs if s.get("category") == "unknown")
        out.append(f"[INFO] Service inventory: {len(svcs)} service(s) discovered ({unk} unknown classification)")
        for s in svcs[:25]:
            exp = (s.get("network") or {}).get("exposure", "unknown")
            out.append(f"[INFO] Service {s.get('id')} | category={s.get('category')} | confidence={s.get('identity_confidence')} | source={s.get('installation_source')} | version={s.get('version')} | exposure={exp}")
        if len(svcs) > 25:
            out.append(f"[INFO] {len(svcs) - 25} more service(s) in JSON/Markdown output")

    cs = rep.get("cve_summary") or {}
    if cs:
        urg = cs.get("by_urgency") or {}
        urg_s = ", ".join(f"{k}={v}" for k, v in urg.items() if v)
        out.append(
            f"[INFO] OSV summary ({cs.get('ecosystem', 'unknown')}, {cs.get('packages_queried', 0)}/{cs.get('packages_total', 0)} pkgs, omitted={cs.get('packages_omitted_by_cap', 0)}, detail_failed={cs.get('detail_fetch_failed', 0)}): "
            f"fixable={cs.get('fixable', 0)}, unfixed={cs.get('unfixed', 0)}, ignored={cs.get('ignored_count', 0)}, unscored={cs.get('unscored_count', 0)}, kev={cs.get('kev_matches', 0)}, epss_high={cs.get('epss_high_count', 0)}"
            + (f" | lockfiles={cs.get('lockfiles_scanned', 0)}(pkgs={cs.get('lockfile_packages_queried', 0)},fixable={cs.get('lockfile_fixable', 0)})" if cs.get("lockfiles_scanned", 0) else "")
            + (f" | urgency: {urg_s}" if urg_s else "")
        )
        if cs.get("coverage_note"):
            out.append(f"[INFO] {cs['coverage_note']}")
        cimgs = cs.get("container_images") or []
        if cimgs:
            v_cnt = sum(1 for ci in cimgs if isinstance(ci, dict) and ci.get("status") == "verified")
            out.append(f"[INFO] Container image CVE coverage: {v_cnt}/{len(cimgs)} verified")

    cov = rep.get("coverage") or {}
    if cov:
        cov_s = ", ".join(f"{k}={cov[k]}" for k in sorted(cov.keys()))
        out.append(f"[INFO] Coverage: {cov_s}")

    be = rep.get("backup_evidence") or {}
    if be:
        out.append(f"[INFO] Backup evidence: remote_age={be.get('remote_snapshot_age', 'unknown')}, local_staging_age={be.get('local_staging_age', 'unknown')}, restore_test={be.get('last_restore_test_result', 'unknown')}")

    rb = rep.get("rollback_readiness") or {}
    if rb:
        out.append(f"[INFO] Rollback readiness: stateful={rb.get('stateful_services_count', 0)}, unpinned={rb.get('unpinned_containers', 0)}, no_healthcheck={rb.get('missing_healthchecks', 0)}, no_pre_update_snap={rb.get('missing_pre_update_snapshots', 0)}")

    ci_sum = (rep.get("crypto_inventory") or {}).get("summary") or {}
    if ci_sum.get("total", 0):
        pq_s = ", ".join(f"{k}={v}" for k, v in sorted((ci_sum.get("by_pq_status") or {}).items()))
        out.append(f"[INFO] Crypto inventory (CBOM): total={ci_sum.get('total', 0)}, hndl_classical={ci_sum.get('hndl_relevant_classical', 0)}, live={ci_sum.get('verified_live', 0)}" + (f" ({pq_s})" if pq_s else ""))

    ch = rep["changes"]
    if ch.get("compared_to") != "none":
        out.append(
            f"[INFO] State diff ({ch['compared_to']}): services +{len(ch['services_added'])}/-{len(ch['services_removed'])}, "
            f"listeners +{len(ch['listeners_added'])}/-{len(ch['listeners_removed'])}, "
            f"findings new={len(ch['findings_new'])} changed={len(ch['findings_changed'])} resolved={len(ch['findings_resolved'])}, "
            f"bin_hash_chg={len(ch['custom_binary_hashes_changed'])}, digest_chg={len(ch['container_digests_changed'])}, "
            f"cap_chg={len(ch['file_capabilities_added']) + len(ch['file_capabilities_changed'])}, "
            f"acl_chg={len(ch['sensitive_acls_added']) + len(ch['sensitive_acls_changed'])}, "
            f"suid_add={len(ch['suid_sgid_added'])}, dir_perm_chg={len(ch['sensitive_dir_perms_changed'])}"
        )

    if rep["exceptions"]["accepted"] or rep["exceptions"]["expired"] or rep["exceptions"]["invalidated"]:
        out.append(
            f"[INFO] Exceptions: accepted={len(rep['exceptions']['accepted'])}, expired={len(rep['exceptions']['expired'])}, invalidated={len(rep['exceptions']['invalidated'])}"
        )

    if rep["partial_coverage"] or rep["skipped_checks"]:
        out.append(f"[INFO] Partial coverage: {len(rep['partial_coverage'])} gap(s), {len(rep['skipped_checks'])} skipped check(s)")
        for p in rep["partial_coverage"][:10]:
            out.append(f"[INFO] Partial ({p['area']}/{p['reason']}): {p['detail']}")

    sm = rep["summary"]
    out.append(
        f"Summary: {sm['passed']} passed, {sm['warnings']} warnings, {sm['failed']} failed"
        + (f", {sm['accepted_exceptions']} accepted" if sm["accepted_exceptions"] else "")
        + (f", partial ({sm['partial_coverage_items']} gap(s))" if sm["partial"] else "")
        + f" | result={rep['result']} exit_code={rep['exit_code']}"
    )
    return "\n".join(out) + "\n"

# Opt-in file outputs only (zero writes in default mode)
if JSON_OUT:
    try:
        write_atomic_0600(JSON_OUT, json.dumps(report, indent=2) + "\n")
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --json-out {JSON_OUT}: {e}\n")
        sys.exit(2)

if MD_OUT:
    try:
        write_atomic_0600(MD_OUT, render_markdown(report))
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --markdown-out {MD_OUT}: {e}\n")
        sys.exit(2)

if CBOM_OUT:
    try:
        cbom_doc = redact_obj(build_cyclonedx_cbom(report))
        write_atomic_0600(CBOM_OUT, json.dumps(cbom_doc, indent=2) + "\n")
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --cbom-out {CBOM_OUT}: {e}\n")
        sys.exit(2)

if STATE_FILE:
    try:
        write_atomic_0600(STATE_FILE, json.dumps(state_out, indent=2) + "\n")
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to write --state-file {STATE_FILE}: {e}\n")
        sys.exit(2)

if OUT_FORMAT == "json":
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
elif OUT_FORMAT == "markdown":
    sys.stdout.write(render_markdown(report))
else:
    sys.stdout.write(render_text(report))

sys.exit(exit_code)
