import datetime
import errno
import glob
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys

IS_ROOT = os.environ.get("SA_IS_ROOT", "false") == "true"
SSH_TAILSCALE_ONLY = os.environ.get("SA_SSH_TAILSCALE_ONLY", "false") == "true"
FW_DEFAULT_DROP = os.environ.get("SA_FW_DEFAULT_DROP", "false") == "true"
FW_CDN_RESTRICTED = os.environ.get("SA_FW_CDN_RESTRICTED", "false") == "true"
HAS_TAILSCALE = os.environ.get("SA_HAS_TAILSCALE", "false") == "true"
HAS_VPN = os.environ.get("SA_HAS_VPN", "false") == "true"
DB_BROKER_PORTS = {3306, 5432, 6379, 27017, 8123, 9000, 9200, 11211, 2379, 5672, 15672, 4222}
AI_AGENT_PORTS = {11434, 6333, 6334, 19530, 8188, 8888, 4000, 5678, 8265, 7860}
RUNTIME_SOCKET_SUFFIXES = ("/docker.sock", "/podman.sock", "/containerd.sock")
SENSITIVE_HOST_MOUNTS = {"/", "/etc", "/root", "/proc", "/sys", "/var/lib/docker", "/var/lib/containers", "/boot", "/usr"}
DANGEROUS_DEVICE_PREFIXES = ("/dev/mem", "/dev/kmem", "/dev/port", "/dev/sd", "/dev/vd", "/dev/nvme")
ELEVATED_DEVICES = {"/dev/kvm", "/dev/net/tun", "/dev/fuse"}
GPU_DEVICE_PREFIXES = ("/dev/nvidia", "/dev/dri")
CRITICAL_CAPS = {"ALL", "SYS_MODULE"}
WARN_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH", "SYS_RAWIO"}

SECRET_KEY_RE = re.compile(r"(secret|token|passw|passwd|pwd|api[_-]?key|private[_-]?key|auth|cred|dsn|connection[_-]?string|cookie|session)", re.I)
FLAG_SECRET_RE = re.compile(r"(--?(?:password|passwd|pass|token|secret|api[-_]?key|auth[-_]?token|private[-_]?key|access[-_]?key|dsn|requirepass|admin[-_]?pass)[= ])(\S+)", re.I)
URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)

OCI_LABEL_PREFIXES = (
    "org.opencontainers.image.",
    "org.label-schema.",
    "com.docker.compose.",
    "io.containers.autoupdate",
    "PODMAN_SYSTEMD_UNIT",
)

def run_cmd(cmd, timeout=10, env=None, cwd=None):
    try:
        r = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
            check=False,
        )
        return r.returncode, r.stdout or "", r.stderr or ""
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 127, "", "unavailable_or_timeout"

def sanitize_text(s):
    if not s:
        return ""
    s = PEM_RE.sub("[REDACTED_PRIVATE_KEY]", str(s))
    s = URL_CRED_RE.sub(r"\1[REDACTED]@", s)
    s = FLAG_SECRET_RE.sub(r"\1[REDACTED]", s)
    return s.strip()

def sanitize_exec(cmd_str):
    if not cmd_str:
        return "unknown"
    s = sanitize_text(cmd_str)
    toks = s.split()
    out = []
    skip_next = False
    for tok in toks[:16]:
        if skip_next:
            out.append("[REDACTED]")
            skip_next = False
            continue
        if re.match(r"^--?(?:password|passwd|pass|token|secret|api[-_]?key|auth[-_]?token|private[-_]?key|access[-_]?key|dsn|requirepass)$", tok, re.I):
            out.append(tok)
            skip_next = True
            continue
        if "=" in tok and SECRET_KEY_RE.search(tok.split("=", 1)[0]):
            k = tok.split("=", 1)[0]
            out.append(k + "=[REDACTED]")
            continue
        out.append(tok)
    if len(toks) > 16:
        out.append("...")
    return " ".join(out)

def sha256_file(path, max_bytes=200 * 1024 * 1024):
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return "unknown"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "unknown"

def safe_read_text(path, limit=262144):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""

def classify_bind(bind_addr):
    b = (bind_addr or "").strip()
    if b.startswith("[") and b.endswith("]"):
        b = b[1:-1]
    if "%" in b:
        b = b.split("%", 1)[0]
    if b in ("", "*", "0.0.0.0", "::", ":::"):
        return "wildcard"
    try:
        ip = ipaddress.ip_address(b)
        if ip.is_loopback:
            return "localhost_only"
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return "vpn_private_overlay_only"
        if ip.version == 6 and ip in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
            return "vpn_private_overlay_only"
        if ip.is_private or ip.is_link_local:
            return "private_interface"
        return "public_ip"
    except ValueError:
        return "unknown"

CATEGORY_RULES = []
for _cat, _words in [
    ("identity_secret_service", ("keycloak", "authentik", "authelia", "ldap", "slapd", "freeipa", "vault", "bitwarden", "password", "passbolt", "oauth", "oidc", "sso", "step-ca", "identity", "secret")),
    ("database_datastore", ("postgres", "mysql", "mariadb", "redis", "valkey", "dragonfly", "mongo", "clickhouse", "elasticsearch", "opensearch", "memcached", "sqlite", "etcd", "rabbitmq", "nats", "kafka", "influx", "timescale", "cockroach", "cassandra")),
    ("reverse_proxy_web_cache", ("haproxy", "nginx", "caddy", "traefik", "apache", "httpd", "envoy", "vinyl", "varnish", "squid", "lighttpd", "angie", "openresty")),
    ("vpn_private_overlay", ("tailscale", "wireguard", "wg-quick", "headscale", "openvpn", "nebula", "zerotier", "netbird")),
    ("remote_access", ("sshd", "openssh", "xrdp", "vnc", "guacamole", "mosh", "dropbear", "cockpit")),
    ("container_runtime", ("dockerd", "containerd", "podman", "cri-o", "crio", "runc", "kubelet")),
    ("monitoring_logging", ("prometheus", "node_exporter", "grafana", "loki", "promtail", "alloy", "telegraf", "collectd", "zabbix", "fluent", "rsyslog", "syslog", "journald", "auditd", "vector", "datadog", "netdata", "otel", "exporter", "uptime", "alertmanager")),
    ("backup_agent", ("restic", "borg", "rclone", "kopia", "duplicity", "bacula", "barman", "wal-g", "velero", "backup")),
    ("ai_ml_service", ("ollama", "vllm", "litellm", "open-webui", "openwebui", "comfyui", "jupyter", "qdrant", "milvus", "chromadb", "weaviate", "llama-server", "llamacpp", "text-generation", "mcp", "n8n", "ray", "langflow", "flowise", "mlflow", "tritonserver", "gradio", "openclaw", "mcp-server", "fastmcp", "modelcontextprotocol")),
]:
    _alts = []
    for _w in _words:
        if len(_w) <= 4:
            _alts.append(rf"(?:^|[^a-z0-9]){re.escape(_w)}(?:[^a-z0-9]|$)")
        else:
            _alts.append(rf"(?:^|[^a-z0-9]){re.escape(_w)}")
    CATEGORY_RULES.append((_cat, re.compile(r"(?:" + "|".join(_alts) + r")")))

# Map keyword match lookup lazily only when a category matches.
CATEGORY_KEYWORDS = {
    cat: words for cat, words in [
        ("identity_secret_service", ("keycloak", "authentik", "authelia", "ldap", "slapd", "freeipa", "vault", "bitwarden", "password", "passbolt", "oauth", "oidc", "sso", "step-ca", "identity", "secret")),
        ("database_datastore", ("postgres", "mysql", "mariadb", "redis", "valkey", "dragonfly", "mongo", "clickhouse", "elasticsearch", "opensearch", "memcached", "sqlite", "etcd", "rabbitmq", "nats", "kafka", "influx", "timescale", "cockroach", "cassandra")),
        ("reverse_proxy_web_cache", ("haproxy", "nginx", "caddy", "traefik", "apache", "httpd", "envoy", "vinyl", "varnish", "squid", "lighttpd", "angie", "openresty")),
        ("vpn_private_overlay", ("tailscale", "wireguard", "wg-quick", "headscale", "openvpn", "nebula", "zerotier", "netbird")),
        ("remote_access", ("sshd", "openssh", "xrdp", "vnc", "guacamole", "mosh", "dropbear", "cockpit")),
        ("container_runtime", ("dockerd", "containerd", "podman", "cri-o", "crio", "runc", "kubelet")),
        ("monitoring_logging", ("prometheus", "node_exporter", "grafana", "loki", "promtail", "alloy", "telegraf", "collectd", "zabbix", "fluent", "rsyslog", "syslog", "journald", "auditd", "vector", "datadog", "netdata", "otel", "exporter", "uptime", "alertmanager")),
        ("backup_agent", ("restic", "borg", "rclone", "kopia", "duplicity", "bacula", "barman", "wal-g", "velero", "backup")),
        ("ai_ml_service", ("ollama", "vllm", "litellm", "open-webui", "openwebui", "comfyui", "jupyter", "qdrant", "milvus", "chromadb", "weaviate", "llama-server", "llamacpp", "text-generation", "mcp", "n8n", "ray", "langflow", "flowise", "mlflow", "tritonserver", "gradio", "openclaw", "mcp-server", "fastmcp", "modelcontextprotocol")),
    ]
}


def infer_category(name, image="", exe="", labels=None, unit_desc=""):
    text = " ".join([name or "", image or "", exe or "", unit_desc or ""]).lower()
    if labels:
        text += " " + " ".join(str(v) for v in labels.values()).lower()
    for cat, pat in CATEGORY_RULES:
        m = pat.search(text)
        if m:
            for w in CATEGORY_KEYWORDS[cat]:
                if w in m.group(0):
                    return cat, f"keyword_match:{w}"
            return cat, f"keyword_match:{m.group(0).strip()}"
    return "unknown", ""

def slugify(s):
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", (s or "").strip().lower()).strip("-")
    return s[:80] or "unknown"

def uid_to_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (ValueError, KeyError):
        return str(uid)

def gid_to_name(gid):
    try:
        return grp.getgrgid(int(gid)).gr_name
    except (ValueError, KeyError):
        return str(gid)

def parse_port_spec(addr_port):
    s = (addr_port or "").strip()
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", s)
        if m:
            host, p = m.group(1), m.group(2)
            return "ipv6", host, int(p) if p.isdigit() else None
    elif ":" in s:
        host, p = s.rsplit(":", 1)
        fam = "ipv6" if ":" in host else "ipv4"
        return fam, host, int(p) if p.isdigit() else None
    return "unknown", s, None

def read_proc_meta(pid):
    meta = {"exe": "unknown", "user": "unknown", "cap_eff": "unknown", "no_new_privs": "unknown", "unit": "", "container_id": ""}
    if not pid or pid <= 0:
        return meta
    pdir = f"/proc/{pid}"
    if not os.path.isdir(pdir):
        return meta
    try:
        meta["exe"] = os.readlink(os.path.join(pdir, "exe")).replace(" (deleted)", "")
    except OSError:
        pass
    st = safe_read_text(os.path.join(pdir, "status"), 8192)
    for line in st.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                meta["user"] = uid_to_name(parts[1])
        elif line.startswith("CapEff:"):
            meta["cap_eff"] = line.split(":", 1)[1].strip()
        elif line.startswith("NoNewPrivs:"):
            v = line.split(":", 1)[1].strip()
            meta["no_new_privs"] = "true" if v == "1" else ("false" if v == "0" else v)
    cg = safe_read_text(os.path.join(pdir, "cgroup"), 4096)
    unit_matches = re.findall(r"/([A-Za-z0-9@._:-]+\.service)(?=/|$|\s)", cg)
    if unit_matches:
        meta["unit"] = unit_matches[-1]
    m_ct = re.search(r"(?:docker-|libpod-payload-|libpod-|cri-containerd-|/docker/)([0-9a-f]{12,64})", cg)
    if m_ct:
        meta["container_id"] = m_ct.group(1)
    return meta

partial_coverage = []
findings = []

def add_partial(area, reason, detail=""):
    partial_coverage.append({"area": area, "reason": reason, "detail": sanitize_text(detail)})

def add_finding(level, fid, category, target, message, evidence="", risk="", recommendation="", fixability="manual", approval_required=False):
    findings.append({
        "level": level,
        "id": fid,
        "category": category,
        "target": target,
        "message": sanitize_text(message),
        "evidence": sanitize_text(evidence),
        "risk": sanitize_text(risk),
        "recommendation": sanitize_text(recommendation),
        "fixability": fixability,
        "approval_required": bool(approval_required),
    })

# 1. Listeners (TCP & UDP, IPv4 & IPv6)
listeners = []
proc_cache = {}
if shutil.which("ss"):
    rc, ss_out, _ = run_cmd(["ss", "-tulnp"], timeout=10)
    if rc != 0 or not ss_out.strip():
        rc, ss_out, _ = run_cmd(["ss", "-tunlp"], timeout=10)
    for line in ss_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        local_col = parts[4]
        fam, bind, port = parse_port_spec(local_col)
        if port is None:
            continue
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""
        pids = []
        pnames = []
        for m in re.finditer(r'\("([^"]+)",pid=(\d+)', proc_col):
            pnames.append(m.group(1))
            pids.append(int(m.group(2)))
        pid = pids[0] if pids else 0
        pname = pnames[0] if pnames else "unknown"
        if pid and pid not in proc_cache:
            proc_cache[pid] = read_proc_meta(pid)
        pm = proc_cache.get(pid, {})
        listeners.append({
            "proto": "udp" if proto.startswith("udp") else "tcp",
            "family": fam,
            "bind": bind,
            "port": port,
            "bind_class": classify_bind(bind),
            "pid": pid,
            "process_name": pname,
            "exe": pm.get("exe", "unknown"),
            "user": pm.get("user", "unknown"),
            "unit": pm.get("unit", ""),
            "container_id": pm.get("container_id", ""),
        })
else:
    add_partial("discovery", "missing_tool", "ss not installed; listeners omitted from inventory")

# 2. Systemd system and user units
SYSTEMD_PROPS = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,SourcePath,DropInPaths,ExecStart,User,Group,WorkingDirectory,EnvironmentFiles,Restart,NRestarts,MainPID,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp,PrivateDevices,DynamicUser,MemoryMax,CPUQuotaPerSecUSec,StandardOutput,StandardError,ProtectKernelTunables,ProtectKernelModules,ProtectKernelLogs,ProtectControlGroups,PrivateUsers,RestrictAddressFamilies,SystemCallFilter,IPAddressDeny,TasksMax,ProtectClock,ProtectHostname,LockPersonality,RestrictNamespaces,RestrictSUIDSGID"

def parse_env_files(raw):
    if not raw:
        return []
    out = []
    for m in re.finditer(r"(\S+)\s+\(ignore_errors=", raw):
        out.append(m.group(1).lstrip("-"))
    if not out:
        for tok in raw.split():
            if tok.startswith("/") or tok.startswith("-/"):
                out.append(tok.lstrip("-"))
    return sorted(set(out))

def collect_systemd_units(scope="system", run_prefix=None, env=None, cwd=None):
    base = list(run_prefix or []) + ["systemctl"]
    if scope != "system":
        base.append("--user")
    rc, out, _ = run_cmd(base + ["list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"], timeout=10, env=env, cwd=cwd)
    if rc != 0:
        return []
    candidate_names = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        uid_name, load_st, active_st, _sub_st = parts[0], parts[1], parts[2], parts[3]
        if load_st == "not-found":
            continue
        if active_st in ("active", "activating", "reloading", "deactivating", "failed"):
            candidate_names.append(uid_name)
    # Also include enabled custom/quadlet unit files
    skip_uf = False
    if scope.startswith("user:") and not candidate_names:
        uhome = (env or os.environ).get("HOME", "")
        if uhome and not os.path.isdir(os.path.join(uhome, ".config", "containers", "systemd")) and not os.path.isdir(os.path.join(uhome, ".config", "systemd", "user")):
            skip_uf = True
    if not skip_uf:
        rc2, uf_out, _ = run_cmd(base + ["list-unit-files", "--type=service", "--state=enabled", "--no-pager", "--no-legend", "--plain"], timeout=10, env=env, cwd=cwd)
        if rc2 == 0:
            for line in uf_out.splitlines():
                parts = line.split()
                if parts and "@" not in parts[0] and parts[0].endswith(".service"):
                    if parts[0] not in candidate_names:
                        candidate_names.append(parts[0])
    candidate_names = sorted(set(candidate_names))[:180]
    if not candidate_names:
        return []
    units = []
    for i in range(0, len(candidate_names), 200):
        chunk = candidate_names[i:i + 200]
        rc3, show_out, _ = run_cmd(base + ["show", f"--property={SYSTEMD_PROPS}"] + chunk, timeout=15, env=env, cwd=cwd)
        if rc3 != 0 or not show_out.strip():
            continue
        for block in show_out.strip().split("\n\n"):
            props = {}
            for line in block.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()
            uid_name = props.get("Id", "")
            if not uid_name:
                continue
            exec_raw = props.get("ExecStart", "")
            exec_path = "unknown"
            m_ep = re.search(r"path=([^;\s}]+)", exec_raw)
            if m_ep:
                exec_path = m_ep.group(1)
            m_av = re.search(r"argv\[\]=([^;}]+)", exec_raw)
            exec_san = sanitize_exec(m_av.group(1) if m_av else exec_raw)
            main_pid = 0
            try:
                main_pid = int(props.get("MainPID", "0") or 0)
            except ValueError:
                main_pid = 0
            n_restarts = 0
            try:
                n_restarts = int(props.get("NRestarts", "0") or 0)
            except ValueError:
                n_restarts = 0
            dropins = [x for x in props.get("DropInPaths", "").split() if x]
            frag = props.get("FragmentPath", "") or props.get("SourcePath", "")
            units.append({
                "id": uid_name,
                "scope": scope,
                "description": props.get("Description", ""),
                "active_state": props.get("ActiveState", "unknown"),
                "sub_state": props.get("SubState", "unknown"),
                "unit_file_state": props.get("UnitFileState", "unknown"),
                "fragment_path": frag or "unknown",
                "source_path": props.get("SourcePath", "") or "",
                "drop_in_paths": dropins,
                "exec_path": exec_path,
                "exec_start": exec_san,
                "user": props.get("User", "") or ("root" if scope == "system" else scope.replace("user:", "")),
                "group": props.get("Group", "") or "unknown",
                "working_directory": props.get("WorkingDirectory", "") or "",
                "environment_files": parse_env_files(props.get("EnvironmentFiles", "")),
                "restart": props.get("Restart", "unknown") or "unknown",
                "n_restarts": n_restarts,
                "main_pid": main_pid,
                "capability_bounding_set": props.get("CapabilityBoundingSet", "") or "unknown",
                "ambient_capabilities": props.get("AmbientCapabilities", "") or "",
                "no_new_privileges": props.get("NoNewPrivileges", "") or "unknown",
                "protect_system": props.get("ProtectSystem", "") or "unknown",
                "protect_home": props.get("ProtectHome", "") or "unknown",
                "private_tmp": props.get("PrivateTmp", "") or "unknown",
                "private_devices": props.get("PrivateDevices", "") or "unknown",
                "dynamic_user": props.get("DynamicUser", "") or "unknown",
                "memory_max": props.get("MemoryMax", "") or "unknown",
                "cpu_quota": props.get("CPUQuotaPerSecUSec", "") or "unknown",
                "stdout": props.get("StandardOutput", "") or "journal",
                "stderr": props.get("StandardError", "") or "journal",
                "protect_kernel_tunables": props.get("ProtectKernelTunables", "") or "unknown",
                "protect_kernel_modules": props.get("ProtectKernelModules", "") or "unknown",
                "protect_kernel_logs": props.get("ProtectKernelLogs", "") or "unknown",
                "protect_control_groups": props.get("ProtectControlGroups", "") or "unknown",
                "private_users": props.get("PrivateUsers", "") or "unknown",
                "restrict_address_families": props.get("RestrictAddressFamilies", "") or "",
                "system_call_filter": props.get("SystemCallFilter", "") or "",
                "ip_address_deny": props.get("IPAddressDeny", "") or "",
                "tasks_max": props.get("TasksMax", "") or "unknown",
                "protect_clock": props.get("ProtectClock", "") or "unknown",
                "protect_hostname": props.get("ProtectHostname", "") or "unknown",
                "lock_personality": props.get("LockPersonality", "") or "unknown",
                "restrict_namespaces": props.get("RestrictNamespaces", "") or "",
                "restrict_suid_sgid": props.get("RestrictSUIDSGID", "") or "unknown",
            })
    return units

systemd_units = []
if shutil.which("systemctl"):
    systemd_units.extend(collect_systemd_units("system"))
    if IS_ROOT and shutil.which("runuser"):
        for udir in sorted(glob.glob("/run/user/*")):
            bn = os.path.basename(udir)
            if not bn.isdigit() or int(bn) <= 0:
                continue
            uname = uid_to_name(int(bn))
            uenv = dict(os.environ)
            uenv["XDG_RUNTIME_DIR"] = udir
            uenv["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={udir}/bus"
            try:
                uenv["HOME"] = pwd.getpwnam(uname).pw_dir
            except KeyError:
                pass
            systemd_units.extend(collect_systemd_units(f"user:{uname}", ["runuser", "-u", uname, "--"], uenv, cwd="/"))
    elif not IS_ROOT and os.environ.get("XDG_RUNTIME_DIR"):
        me = uid_to_name(os.getuid())
        systemd_units.extend(collect_systemd_units(f"user:{me}"))

unit_by_key = {}
for u in systemd_units:
    unit_by_key[f"{u['scope']}:{u['id']}"] = u
    if u["scope"] == "system" or u["id"] not in unit_by_key:
        unit_by_key[u["id"]] = u

# 3. Docker & Podman containers (running and stopped; NEVER read Config.Env)
def safe_labels(raw_labels):
    if not isinstance(raw_labels, dict):
        return {}
    out = {}
    for k, v in raw_labels.items():
        ks = str(k)
        if SECRET_KEY_RE.search(ks):
            continue
        if any(ks.startswith(p) for p in OCI_LABEL_PREFIXES):
            out[ks] = sanitize_text(str(v))[:240]
    return out

def collect_containers(runtime, owner_label, run_prefix=None, env=None, cwd=None):
    base = list(run_prefix or []) + [runtime]
    rc, ids_out, _ = run_cmd(base + ["ps", "-a", "--no-trunc", "--format", "{{.ID}}"], timeout=10, env=env, cwd=cwd)
    if rc != 0:
        return []
    cids = [x.strip() for x in ids_out.splitlines() if x.strip()]
    if not cids:
        return []
    rc2, insp_out, _ = run_cmd(base + ["inspect"] + cids[:120], timeout=20, env=env, cwd=cwd)
    if rc2 != 0 or not insp_out.strip():
        add_partial("containers", "inspect_failed", f"{runtime} ({owner_label}) inspect failed")
        return []
    try:
        items = json.loads(insp_out)
    except ValueError:
        add_partial("containers", "inspect_parse_error", f"{runtime} ({owner_label}) invalid inspect JSON")
        return []
    img_ids = sorted(set(str(it.get("Image", "")) for it in items if it.get("Image")))
    img_map = {}
    if img_ids:
        rc3, iout, _ = run_cmd(base + ["image", "inspect"] + img_ids[:120], timeout=20, env=env, cwd=cwd)
        if rc3 == 0 and iout.strip():
            try:
                for im in json.loads(iout):
                    if isinstance(im, dict) and im.get("Id"):
                        img_map[im["Id"]] = im
            except ValueError:
                pass
    results = []
    for it in items:
        if not isinstance(it, dict):
            continue
        cfg = it.get("Config") or {}
        hc = it.get("HostConfig") or {}
        net = it.get("NetworkSettings") or {}
        st = it.get("State") or {}
        im = img_map.get(it.get("Image", ""), {})
        im_cfg = im.get("Config") or {}

        raw_name = str(it.get("Name", "")).lstrip("/") or str(it.get("Id", ""))[:12]
        image_ref = str(cfg.get("Image") or it.get("ImageName") or "unknown")
        repo_digests = im.get("RepoDigests") or []
        digest = "unknown"
        if repo_digests:
            d_cand = str(repo_digests[0])
            if "@sha256:" in d_cand:
                digest = "sha256:" + d_cand.split("@sha256:", 1)[1]
            else:
                digest = d_cand
        elif "@sha256:" in image_ref:
            digest = "sha256:" + image_ref.split("@sha256:", 1)[1]

        merged_labels = {}
        merged_labels.update(safe_labels(im_cfg.get("Labels") or {}))
        merged_labels.update(safe_labels(cfg.get("Labels") or {}))

        # Strictly avoid Config.Env; only take executable/arg names sanitized
        ep = cfg.get("Entrypoint") or []
        cm = cfg.get("Cmd") or []
        ep_s = sanitize_exec(" ".join(str(x) for x in (ep if isinstance(ep, list) else [ep]))) if ep else ""
        cm_s = sanitize_exec(" ".join(str(x) for x in (cm if isinstance(cm, list) else [cm]))) if cm else ""

        mounts = []
        for m in (it.get("Mounts") or []):
            if not isinstance(m, dict):
                continue
            mounts.append({
                "type": str(m.get("Type", "unknown")),
                "source": str(m.get("Source", "")),
                "destination": str(m.get("Destination", "")),
                "rw": bool(m.get("RW", False)),
                "mode": str(m.get("Mode", "")),
            })

        ports = []
        port_map = net.get("Ports") or {}
        if isinstance(port_map, dict):
            for cport, bindings in port_map.items():
                if not bindings:
                    continue
                for b in bindings:
                    if not isinstance(b, dict):
                        continue
                    hip = str(b.get("HostIp", "") or "0.0.0.0")
                    hport = str(b.get("HostPort", ""))
                    if hport:
                        ports.append({
                            "container_port": str(cport),
                            "host_ip": hip,
                            "host_port": int(hport) if hport.isdigit() else hport,
                            "bind_class": classify_bind(hip),
                        })

        hc_obj = st.get("Health") or {}
        hc_cfg = cfg.get("Healthcheck") or {}
        hc_status = str(hc_obj.get("Status", "none")) if hc_cfg else "not_configured"
        restart_obj = hc.get("RestartPolicy") or {}
        log_obj = hc.get("LogConfig") or {}

        owning_unit = merged_labels.get("PODMAN_SYSTEMD_UNIT", "")
        if not owning_unit and isinstance(cfg.get("Labels"), dict):
            owning_unit = str(cfg["Labels"].get("PODMAN_SYSTEMD_UNIT", "") or "")
        deploy_path = ""
        comp_files = merged_labels.get("com.docker.compose.project.config_files", "")
        matched_unit = None
        if owning_unit:
            matched_unit = unit_by_key.get(f"user:{owner_label}:{owning_unit}") or unit_by_key.get(owning_unit)
        if comp_files:
            deploy_path = comp_files
        elif matched_unit:
            deploy_path = matched_unit.get("source_path") or matched_unit.get("fragment_path", "")

        state_str = str(st.get("Status", "unknown"))
        if st.get("Running") is True and state_str == "unknown":
            state_str = "running"

        results.append({
            "id": str(it.get("Id", ""))[:64],
            "name": raw_name,
            "runtime": runtime,
            "runtime_owner": owner_label,
            "state": state_str,
            "running": bool(st.get("Running", False)),
            "image": image_ref,
            "image_digest": digest,
            "image_created": str(im.get("Created") or it.get("Created") or "unknown"),
            "oci_labels": merged_labels,
            "entrypoint": ep_s or "unknown",
            "cmd": cm_s or "unknown",
            "user": str(cfg.get("User") or "root (default)"),
            "privileged": bool(hc.get("Privileged", False)),
            "cap_add": list(hc.get("CapAdd") or []),
            "cap_drop": list(hc.get("CapDrop") or []),
            "security_opt": list(hc.get("SecurityOpt") or []),
            "devices": [str(d.get("PathOnHost")) for d in (hc.get("Devices") or []) if isinstance(d, dict) and d.get("PathOnHost")],
            "has_gpu_request": bool(hc.get("DeviceRequests")),
            "readonly_rootfs": bool(hc.get("ReadonlyRootfs", False)),
            "mounts": mounts,
            "network_mode": str(hc.get("NetworkMode") or "unknown"),
            "pid_mode": str(hc.get("PidMode") or ""),
            "ipc_mode": str(hc.get("IpcMode") or ""),
            "ports": ports,
            "healthcheck": {"configured": bool(hc_cfg), "status": hc_status},
            "restart_policy": str(restart_obj.get("Name") or "no"),
            "resource_limits": {
                "memory_bytes": int(hc.get("Memory") or 0),
                "nano_cpus": int(hc.get("NanoCpus") or 0),
                "pids_limit": int(hc.get("PidsLimit") or 0) if hc.get("PidsLimit") is not None else 0,
            },
            "log_driver": str(log_obj.get("Type") or "unknown"),
            "owning_unit": owning_unit or "",
            "deployment_definition": deploy_path or "",
            "state_pid": int(st.get("Pid") or 0) if str(st.get("Pid") or "").isdigit() else 0,
            "working_dir": str(cfg.get("WorkingDir") or ""),
        })
    return results

def collect_container_images(runtime, owner_label, run_prefix=None, env=None, cwd=None):
    base = list(run_prefix or []) + [runtime]
    rc, out, _ = run_cmd(base + ["images", "--no-trunc", "--format", "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Digest}}\t{{.CreatedAt}}"], timeout=10, env=env, cwd=cwd)
    if rc != 0 or not out.strip():
        return []
    imgs = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        imgs.append({
            "runtime": runtime,
            "runtime_owner": owner_label,
            "repository": parts[0].strip(),
            "tag": parts[1].strip(),
            "id": parts[2].strip()[:64],
            "digest": parts[3].strip() if len(parts) >= 4 else "unknown",
            "created": parts[4].strip() if len(parts) >= 5 else "unknown",
        })
    return imgs[:120]

containers = []
container_images = []
if shutil.which("docker"):
    rc_d, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "docker"], timeout=5)
    if rc_d == 0 or os.path.exists("/var/run/docker.sock"):
        containers.extend(collect_containers("docker", "root"))
        container_images.extend(collect_container_images("docker", "root"))
if shutil.which("podman"):
    if os.path.isdir("/var/lib/containers/storage"):
        containers.extend(collect_containers("podman", "root"))
        container_images.extend(collect_container_images("podman", "root"))
    if IS_ROOT and shutil.which("runuser"):
        for udir in sorted(glob.glob("/run/user/*")):
            bn = os.path.basename(udir)
            if not bn.isdigit() or int(bn) <= 0:
                continue
            uname = uid_to_name(int(bn))
            uenv = dict(os.environ)
            uenv["XDG_RUNTIME_DIR"] = udir
            uenv["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={udir}/bus"
            uhome = ""
            try:
                uhome = pwd.getpwnam(uname).pw_dir
                uenv["HOME"] = uhome
            except KeyError:
                pass
            if uhome and not os.path.isdir(os.path.join(uhome, ".local", "share", "containers", "storage")):
                continue
            found_ct = collect_containers("podman", uname, ["runuser", "-u", uname, "--"], uenv, cwd="/")
            containers.extend(found_ct)
            if found_ct or (uhome and os.path.isdir(os.path.join(uhome, ".local", "share", "containers", "storage"))):
                container_images.extend(collect_container_images("podman", uname, ["runuser", "-u", uname, "--"], uenv, cwd="/"))
    elif not IS_ROOT:
        other_users = [os.path.basename(p) for p in glob.glob("/run/user/*") if os.path.basename(p).isdigit() and int(os.path.basename(p)) != os.getuid() and int(os.path.basename(p)) > 0]
        if other_users:
            add_partial("containers", "requires_root", "rootless podman containers for other users require root")

# 4. Deployment definitions (Quadlet, Compose, Kubernetes static manifests; no secret values)
deploy_defs = []
quadlet_globs = [
    "/etc/containers/systemd/*.container",
    "/etc/containers/systemd/*.pod",
    "/etc/containers/systemd/*.kube",
    "/etc/containers/systemd/*.volume",
    "/etc/containers/systemd/*.network",
    "/etc/containers/systemd/*.image",
    "/etc/containers/systemd/*.build",
    "/root/.config/containers/systemd/*.container",
    "/root/.config/containers/systemd/*.pod",
    "/root/.config/containers/systemd/*.kube",
    "/root/.config/containers/systemd/*.volume",
    "/root/.config/containers/systemd/*.network",
    "/home/*/.config/containers/systemd/*.container",
    "/home/*/.config/containers/systemd/*.pod",
    "/home/*/.config/containers/systemd/*.kube",
    "/home/*/.config/containers/systemd/*.volume",
    "/home/*/.config/containers/systemd/*.network",
]
for pat in quadlet_globs:
    for p in sorted(glob.glob(pat)):
        if not os.path.isfile(p) or not os.access(p, os.R_OK):
            continue
        txt = safe_read_text(p, 65536)
        images = re.findall(r"^\s*Image\s*=\s*(\S+)", txt, re.M)
        deploy_defs.append({"type": "quadlet", "path": p, "images": sorted(set(images))[:10], "services": []})

def shallow_find(root, names, max_depth=2, max_files=50):
    found = []
    if not os.path.isdir(root):
        return found
    root = os.path.normpath(root)
    base_depth = root.count(os.sep)
    for cur, dirs, files in os.walk(root):
        depth = cur.count(os.sep) - base_depth
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", "venv", ".venv", "__pycache__", "proc", "sys", "dev")]
        for fn in sorted(files):
            if fn in names or any(fn.endswith(sfx) for sfx in (".spdx.json", ".cdx.json")) or ("sbom" in fn.lower() and fn.endswith(".json")):
                found.append(os.path.join(cur, fn))
                if len(found) >= max_files:
                    return found
    return found

COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
QUADLET_EXTS = (".container", ".pod", ".kube", ".volume", ".network", ".image", ".build")
compose_paths = set()
for c in containers:
    for p in (c.get("deployment_definition") or "").split(","):
        p = p.strip()
        if p and os.path.isfile(p) and not p.endswith(QUADLET_EXTS):
            compose_paths.add(p)
for root in ("/srv", "/opt"):
    for p in shallow_find(root, COMPOSE_NAMES, max_depth=2, max_files=30):
        compose_paths.add(p)
def has_hardcoded_compose_secret(txt):
    env_indent = None
    for raw_line in txt.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if re.match(r"^environment\s*:\s*$", stripped):
            env_indent = indent
            continue
        if env_indent is not None and indent <= env_indent:
            env_indent = None
        if env_indent is None:
            continue
        k = ""
        v = ""
        m_list = re.match(r"^-\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)['\"]?\s*$", stripped)
        if m_list:
            k, v = m_list.group(1), m_list.group(2).strip()
        else:
            m_map = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+?)\s*$", stripped)
            if m_map:
                k, v = m_map.group(1), m_map.group(2).strip()
        if not k or k.upper().endswith("_FILE"):
            continue
        if not SECRET_KEY_RE.search(k):
            continue
        if "#" in v and v[0] not in ("\"", "'"):
            v = v.split("#", 1)[0].strip()
        v = v.strip("\"'").strip()
        if not v or v.lower() in ("null", "~") or v.startswith("$"):
            continue
        return True
    return False

for p in sorted(compose_paths):
    if not os.access(p, os.R_OK):
        continue
    txt = safe_read_text(p, 65536)
    images = re.findall(r"^\s*image\s*:\s*['\"]?([^\s'\"]+)", txt, re.M)
    deploy_defs.append({"type": "compose", "path": p, "images": sorted(set(images))[:20], "services": []})
    try:
        cst = os.stat(p)
        if stat.S_ISREG(cst.st_mode) and (stat.S_IMODE(cst.st_mode) & 0o004) and has_hardcoded_compose_secret(txt):
            add_finding("WARN", f"containers.world_readable_compose_secrets.{slugify(p)}", "containers", p,
                        f"Compose file is world-readable and appears to contain hardcoded secret-like environment keys: {p}",
                        evidence=f"mode={oct(stat.S_IMODE(cst.st_mode))}",
                        risk="Local users can read hardcoded credentials from the compose file",
                        recommendation=f"Restrict permissions (chmod 0640 or 0600) and move secrets out of {p} into protected env/secret files",
                        fixability="manual", approval_required=True)
    except OSError:
        pass

for p in sorted(glob.glob("/etc/kubernetes/manifests/*.y*ml")):
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        continue
    txt = safe_read_text(p, 65536)
    images = re.findall(r"^\s*image\s*:\s*['\"]?([^\s'\"]+)", txt, re.M)
    deploy_defs.append({"type": "k8s_static_manifest", "path": p, "images": sorted(set(images))[:20], "services": []})

# 5. Reverse-proxy route correlation (read-only upstream targets)
proxy_routes = []  # {"proxy", "backend_host", "backend_port", "config_path"}
proxy_config_hashes = {}

def record_proxy_hash(path):
    if os.path.isfile(path) and os.access(path, os.R_OK):
        proxy_config_hashes[path] = sha256_file(path, 10 * 1024 * 1024)

def add_route(proxy, host, port_str, path):
    if port_str and port_str.isdigit():
        proxy_routes.append({"proxy": proxy, "backend_host": host, "backend_port": int(port_str), "config_path": path})

if os.path.isfile("/etc/haproxy/haproxy.cfg"):
    record_proxy_hash("/etc/haproxy/haproxy.cfg")
    txt = safe_read_text("/etc/haproxy/haproxy.cfg", 262144)
    for m in re.finditer(r"^\s*server\s+\S+\s+(\[[^\]]+\]|[^:\s]+):(\d+)", txt, re.M):
        add_route("haproxy", m.group(1).strip("[]"), m.group(2), "/etc/haproxy/haproxy.cfg")

nginx_files = []
for pat in ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"):
    nginx_files.extend(glob.glob(pat))
for p in sorted(set(nginx_files)):
    if not os.path.isfile(p):
        continue
    record_proxy_hash(p)
    txt = safe_read_text(p, 131072)
    for m in re.finditer(r"proxy_pass\s+https?://(\[[^\]]+\]|[^:/;\s]+):(\d+)", txt):
        add_route("nginx", m.group(1).strip("[]"), m.group(2), p)
    for m in re.finditer(r"^\s*server\s+(\[[^\]]+\]|[^:/;\s]+):(\d+)", txt, re.M):
        add_route("nginx", m.group(1).strip("[]"), m.group(2), p)

if os.path.isfile("/etc/caddy/Caddyfile"):
    record_proxy_hash("/etc/caddy/Caddyfile")
    txt = safe_read_text("/etc/caddy/Caddyfile", 131072)
    for m in re.finditer(r"reverse_proxy\s+(?:https?://)?(\[[^\]]+\]|[^:\s]+):(\d+)", txt):
        add_route("caddy", m.group(1).strip("[]"), m.group(2), "/etc/caddy/Caddyfile")

for p in sorted(glob.glob("/etc/traefik/**/*.*", recursive=True))[:40]:
    if os.path.isfile(p) and p.endswith((".yml", ".yaml", ".toml")):
        record_proxy_hash(p)
        txt = safe_read_text(p, 131072)
        for m in re.finditer(r"url\s*[:=]\s*['\"]?https?://(\[[^\]]+\]|[^:/'\"\s]+):(\d+)", txt):
            add_route("traefik", m.group(1).strip("[]"), m.group(2), p)

for pat in ("/etc/apache2/sites-enabled/*", "/etc/httpd/conf.d/*.conf"):
    for p in sorted(glob.glob(pat)):
        if not os.path.isfile(p):
            continue
        record_proxy_hash(p)
        txt = safe_read_text(p, 131072)
        for m in re.finditer(r"ProxyPass\s+\S+\s+https?://(\[[^\]]+\]|[^:/\s]+):(\d+)", txt, re.I):
            add_route("apache", m.group(1).strip("[]"), m.group(2), p)

def routes_for_ports(port_set):
    out = []
    seen = set()
    for r in proxy_routes:
        if r["backend_port"] in port_set:
            key = (r["proxy"], r["backend_host"], r["backend_port"])
            if key not in seen:
                seen.add(key)
                out.append(r)
    return out

# 6. Package ownership lookup
exec_candidates = set()
unit_frag_candidates = set()
for l in listeners:
    if l["exe"] and l["exe"] != "unknown" and os.path.isfile(l["exe"]):
        exec_candidates.add(l["exe"])
for u in systemd_units:
    ep = u.get("exec_path", "")
    if ep and ep != "unknown" and os.path.isfile(ep):
        exec_candidates.add(ep)
    fp = u.get("fragment_path", "")
    if fp and fp.startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/", "/usr/lib/systemd/user/", "/lib/systemd/user/")) and os.path.isfile(fp):
        unit_frag_candidates.add(fp)

pkg_owner_map = {}  # path -> {"package": name, "version": ver, "manager": mgr}

def resolve_packages(paths):
    plist = sorted(set(p for p in paths if os.path.isfile(p)))[:120]
    if not plist:
        return
    if shutil.which("dpkg") and shutil.which("dpkg-query"):
        rc, out, _ = run_cmd(["dpkg", "-S"] + plist, timeout=15)
        pkg_names = {}
        for line in out.splitlines():
            if ": " in line:
                left, right = line.split(": ", 1)
                pname = left.split(":", 1)[0].strip()
                pkg_names[right.strip()] = pname
        if pkg_names:
            uniq = sorted(set(pkg_names.values()))
            rc2, vout, _ = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"] + uniq, timeout=10)
            vers = {}
            for line in vout.splitlines():
                if "\t" in line:
                    p, v = line.split("\t", 1)
                    vers[p.strip()] = v.strip()
            for fpath, pname in pkg_names.items():
                pkg_owner_map[fpath] = {"package": pname, "version": vers.get(pname, "unknown"), "manager": "dpkg"}
    elif shutil.which("rpm"):
        rc, out, _ = run_cmd(["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"] + plist, timeout=15)
        # rpm prints per-file lines only on matching entries; query individually only if mismatch
        lines = out.splitlines()
        if len(lines) == len(plist):
            for fpath, line in zip(plist, lines):
                if "\t" in line and "not owned" not in line:
                    p, v = line.split("\t", 1)
                    pkg_owner_map[fpath] = {"package": p.strip(), "version": v.strip(), "manager": "rpm"}
        else:
            for fpath in plist[:40]:
                rc1, o1, _ = run_cmd(["rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", fpath], timeout=5)
                if rc1 == 0 and "\t" in o1:
                    p, v = o1.strip().split("\t", 1)
                    pkg_owner_map[fpath] = {"package": p, "version": v, "manager": "rpm"}
    elif shutil.which("apk"):
        rc, out, _ = run_cmd(["apk", "info", "--who-owns"] + plist, timeout=15)
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s+is owned by\s+(\S+)-([0-9][^-]*-r[0-9]+)$", line.strip())
            if m:
                pkg_owner_map[m.group(1)] = {"package": m.group(2), "version": m.group(3), "manager": "apk"}

resolve_packages(exec_candidates | unit_frag_candidates)

# 7. Cron jobs & systemd timers
schedules = []
if shutil.which("systemctl"):
    rc, tout, _ = run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"], timeout=10)
    if rc == 0:
        for line in tout.splitlines():
            line = line.strip()
            if not line:
                continue
            m = re.search(r"(\S+\.timer)\s+(\S+\.service)?$", line)
            if m:
                schedules.append({"type": "systemd_timer", "name": m.group(1), "target": m.group(2) or "", "schedule": sanitize_text(line[:80])})

def parse_cron_file(path, is_spool=False):
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        return
    txt = safe_read_text(path, 65536)
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Z_][A-Z0-9_]*=", s):
            continue
        schedules.append({"type": "cron_user" if is_spool else "cron_system", "name": path, "target": sanitize_exec(s), "schedule": sanitize_text(" ".join(s.split()[:5]))})

parse_cron_file("/etc/crontab")
for p in sorted(glob.glob("/etc/cron.d/*")):
    parse_cron_file(p)
if IS_ROOT:
    for p in sorted(glob.glob("/var/spool/cron/crontabs/*")):
        parse_cron_file(p, True)
for d in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            fp = os.path.join(d, fn)
            if os.path.isfile(fp):
                schedules.append({"type": "cron_periodic", "name": fp, "target": fp, "schedule": os.path.basename(d).replace("cron.", "")})

# 8. Custom binaries (with owner, perms, size, mtime, sha256, safe Go buildinfo)
def go_build_meta(path):
    if shutil.which("go"):
        rc, out, _ = run_cmd(["go", "version", "-m", path], timeout=5)
        if rc == 0 and out.strip():
            gv = "unknown"
            mod_ver = "unknown"
            for line in out.splitlines():
                if ": go" in line and gv == "unknown":
                    gv = line.split(":", 1)[1].strip()
                elif line.startswith("\tmod\t"):
                    parts = line.split("\t")
                    if len(parts) >= 4:
                        mod_ver = f"{parts[2]}@{parts[3]}"
            return {"toolchain": gv, "module": mod_ver}
    # Pure-Python safe scan for Go buildinfo magic ("\xff Go buildinf:")
    try:
        with open(path, "rb") as f:
            data = f.read(4 * 1024 * 1024)
        idx = data.find(b"\xff Go buildinf:")
        if idx != -1:
            chunk = data[idx + 14:idx + 256]
            m = re.search(rb"(go1\.[0-9]+\.[0-9]+)", chunk)
            if m:
                return {"toolchain": m.group(1).decode("ascii", "ignore"), "module": "unknown"}
    except OSError:
        pass
    return {}

custom_bin_paths = set()
for d in ("/usr/local/bin", "/usr/local/sbin"):
    if os.path.isdir(d):
        try:
            for fn in sorted(os.listdir(d)):
                fp = os.path.join(d, fn)
                if os.path.isfile(fp) and os.access(fp, os.X_OK):
                    custom_bin_paths.add(fp)
        except OSError:
            pass
for ep in exec_candidates:
    if ep not in pkg_owner_map and not ep.startswith(("/usr/bin/", "/usr/sbin/", "/usr/lib/", "/lib/", "/bin/", "/sbin/")):
        custom_bin_paths.add(ep)

def binary_info(path):
    pkg = pkg_owner_map.get(path)
    info_obj = {
        "path": path,
        "owner": "unknown",
        "group": "unknown",
        "permissions": "unknown",
        "size_bytes": 0,
        "mtime": "unknown",
        "sha256": "unknown",
        "package_name": pkg["package"] if pkg else "unknown",
        "package_version": pkg["version"] if pkg else "unknown",
        "package_manager": pkg["manager"] if pkg else "unknown",
        "build_metadata": {},
        "invoked_by": [],
    }
    try:
        st = os.stat(path)
        info_obj["owner"] = uid_to_name(st.st_uid)
        info_obj["group"] = gid_to_name(st.st_gid)
        info_obj["permissions"] = oct(stat.S_IMODE(st.st_mode))
        info_obj["size_bytes"] = int(st.st_size)
        info_obj["mtime"] = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OSError:
        return info_obj
    if path in custom_bin_paths or pkg is None:
        info_obj["sha256"] = sha256_file(path)
    if path in custom_bin_paths:
        info_obj["build_metadata"] = go_build_meta(path)
    bn = os.path.basename(path)
    invokers = []
    for u in systemd_units:
        if u.get("exec_path") == path:
            invokers.append(f"systemd:{u['id']}")
    for sc in schedules:
        if path in sc.get("target", "") or (bn and re.search(rf"(^|[\s/]){re.escape(bn)}(\s|$)", sc.get("target", ""))):
            invokers.append(f"{sc['type']}:{sc['name']}")
    info_obj["invoked_by"] = sorted(set(invokers))
    return info_obj

custom_binaries = [binary_info(p) for p in sorted(custom_bin_paths)[:80]]
custom_bin_map = {b["path"]: b for b in custom_binaries}

# 9. Language-ecosystem metadata, lockfiles, and SBOMs
LANG_FILES = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "poetry.lock": "python",
    "uv.lock": "python",
    "go.mod": "go",
    "Cargo.toml": "rust",
    "Cargo.lock": "rust",
    "composer.json": "php",
    "composer.lock": "php",
    "Gemfile.lock": "ruby",
}
scan_roots = set()
for u in systemd_units:
    wd = u.get("working_directory", "")
    if wd and os.path.isdir(wd) and wd not in ("/", "/root", "/tmp", "/var"):
        scan_roots.add(wd)
for c in containers:
    for m in c.get("mounts", []):
        src = m.get("source", "")
        if m.get("type") == "bind" and src and os.path.isdir(src) and src not in ("/", "/etc", "/var", "/run", "/proc", "/sys", "/dev"):
            scan_roots.add(src)
artifacts = []
seen_art = set()
for root in sorted(scan_roots)[:40]:
    for p in shallow_find(root, set(LANG_FILES.keys()), max_depth=2, max_files=25):
        if p in seen_art:
            continue
        seen_art.add(p)
        fn = os.path.basename(p)
        eco = LANG_FILES.get(fn, "sbom" if fn.endswith(".json") else "unknown")
        art = {"path": p, "ecosystem": eco, "name": "unknown", "version": "unknown"}
        if fn == "package.json" and os.access(p, os.R_OK):
            try:
                pj = json.loads(safe_read_text(p, 65536))
                if isinstance(pj, dict):
                    art["name"] = str(pj.get("name") or "unknown")
                    art["version"] = str(pj.get("version") or "unknown")
            except ValueError:
                pass
        elif fn == "pyproject.toml" and os.access(p, os.R_OK):
            txt = safe_read_text(p, 65536)
            mn = re.search(r'^\s*name\s*=\s*["\']([^"\']+)["\']', txt, re.M)
            mv = re.search(r'^\s*version\s*=\s*["\']([^"\']+)["\']', txt, re.M)
            if mn:
                art["name"] = mn.group(1)
            if mv:
                art["version"] = mv.group(1)
        elif fn == "go.mod" and os.access(p, os.R_OK):
            txt = safe_read_text(p, 32768)
            mn = re.search(r"^module\s+(\S+)", txt, re.M)
            if mn:
                art["name"] = mn.group(1)
        artifacts.append(art)

# 10. Assemble structured service records
services = []
used_units = set()
used_listeners = set()
used_custom_bins = set()

def determine_exposure(bind_classes, has_proxy_route, is_container_only=False):
    if has_proxy_route:
        return "public"
    if "wildcard" in bind_classes or "public_ip" in bind_classes:
        return "public"
    if "vpn_private_overlay_only" in bind_classes:
        return "vpn_private_overlay_only"
    if "private_interface" in bind_classes:
        return "vpn_private_overlay_only"
    if "localhost_only" in bind_classes:
        return "localhost_only"
    if is_container_only:
        return "container_network_only"
    if bind_classes:
        return "unknown"
    return "local_only"

def infer_update_mechanism(inst_src, ct=None, pkg=None):
    if inst_src == "container" and ct:
        labels = ct.get("oci_labels") or {}
        au = labels.get("io.containers.autoupdate", "")
        if au:
            return f"podman_auto_update:{au}", "automatic"
        return "container_image_pull", "manual"
    if inst_src == "distribution_package":
        return (pkg.get("manager", "distro_pkg") if pkg else "distro_pkg"), "manual_or_unattended"
    if inst_src == "custom_build":
        return "manual_binary_replace", "manual"
    return "unknown", "unknown"

# 10a. Container services
no_mem_limit_names = []
unpinned_tag_names = []
no_nnp_names = []
for c in containers:
    u = None
    if c["owning_unit"]:
        u = unit_by_key.get(f"user:{c['runtime_owner']}:{c['owning_unit']}") or unit_by_key.get(c["owning_unit"])
    if u:
        used_units.add(f"{u['scope']}:{u['id']}")
    matched_ls = []
    cid_prefix = c["id"][:12]
    for idx, l in enumerate(listeners):
        if cid_prefix and l["container_id"].startswith(cid_prefix):
            matched_ls.append(l)
            used_listeners.add(idx)
    port_set = {p["host_port"] for p in c["ports"] if isinstance(p["host_port"], int)}
    port_set.update(l["port"] for l in matched_ls)
    proutes = routes_for_ports(port_set)
    bclasses = {p["bind_class"] for p in c["ports"]}
    bclasses.update(l["bind_class"] for l in matched_ls)
    if not bclasses and c["network_mode"] not in ("host", "none", "unknown"):
        exposure = determine_exposure(bclasses, bool(proutes), is_container_only=True)
    else:
        exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)

    labels = c["oci_labels"]
    oci_ver = labels.get("org.opencontainers.image.version") or labels.get("org.label-schema.version") or ""
    oci_rev = labels.get("org.opencontainers.image.revision") or labels.get("org.label-schema.vcs-ref") or ""
    tag_ver = c["image"].rsplit(":", 1)[1] if (":" in c["image"].split("/")[-1] and "@sha256:" not in c["image"]) else ""
    if oci_ver:
        ver, vsrc = oci_ver, "oci_label:org.opencontainers.image.version"
    elif tag_ver and tag_ver not in ("latest", "stable", "main", "edge"):
        ver, vsrc = tag_ver, "container_image_tag"
    else:
        ver, vsrc = "unknown", "unknown"

    cat, cat_ev = infer_category(c["name"], c["image"], c["entrypoint"], labels, u["description"] if u else "")
    evidence = [f"container:{c['runtime']}:{c['runtime_owner']}:{c['name']}", f"image:{c['image']}"]
    if c["image_digest"] != "unknown":
        evidence.append(f"digest:{c['image_digest'][:24]}")
    if oci_ver:
        evidence.append(f"oci_version:{oci_ver}")
    if oci_rev:
        evidence.append(f"oci_revision:{oci_rev[:16]}")
    if c["owning_unit"]:
        evidence.append(f"systemd_unit:{c['owning_unit']}")
    if cat_ev:
        evidence.append(cat_ev)

    if oci_ver or labels.get("org.opencontainers.image.title") or labels.get("org.opencontainers.image.source"):
        conf = "high"
    elif cat != "unknown" and c["image"] != "unknown":
        conf = "medium"
    elif c["image"] != "unknown":
        conf = "low"
    else:
        conf = "unknown"

    if cat == "unknown" and (conf == "high" or (c["image"] != "unknown" and (c["owning_unit"] or c["deployment_definition"]))):
        cat = "application_service"
        evidence.append("classification:corroborated_container_app")
        if conf == "low":
            conf = "medium"

    um, um_mode = infer_update_mechanism("container", ct=c)
    cfg_locs = [c["deployment_definition"]] if c["deployment_definition"] else []
    data_locs = []
    for m in c["mounts"]:
        if m.get("source"):
            if m.get("rw"):
                data_locs.append(m["source"])
            else:
                cfg_locs.append(m["source"])

    sid = f"container:{c['runtime']}:{c['runtime_owner']}:{slugify(c['name'])}"
    services.append({
        "id": sid,
        "display_name": labels.get("org.opencontainers.image.title") or c["name"],
        "category": cat,
        "identity_evidence": evidence,
        "identity_confidence": conf,
        "installation_source": "container",
        "version": ver,
        "version_source": vsrc,
        "state": c["state"],
        "container": {
            "runtime": c["runtime"],
            "runtime_owner": c["runtime_owner"],
            "container_id": c["id"][:16],
            "name": c["name"],
            "image": c["image"],
            "image_digest": c["image_digest"],
            "image_created": c["image_created"],
            "oci_version": oci_ver or "unknown",
            "oci_revision": oci_rev or "unknown",
            "oci_labels": labels,
            "entrypoint": c["entrypoint"],
            "cmd": c["cmd"],
            "network_mode": c["network_mode"],
            "mounts": c["mounts"],
            "healthcheck": c["healthcheck"],
            "restart_policy": c["restart_policy"],
            "resource_limits": c["resource_limits"],
            "deployment_definition": c["deployment_definition"] or "unknown",
            "state_pid": c.get("state_pid", 0),
            "working_dir": c.get("working_dir", ""),
        },
        "binary": None,
        "unit": u["id"] if u else "none",
        "privilege": {
            "user": c["user"],
            "privileged": c["privileged"],
            "cap_add": c["cap_add"],
            "cap_drop": c["cap_drop"],
            "security_opt": c["security_opt"],
            "no_new_privileges": u["no_new_privileges"] if u else "unknown",
            "pid_mode": c["pid_mode"],
            "ipc_mode": c["ipc_mode"],
            "sandboxing": "systemd_managed" if u else "container_default",
        },
        "network": {
            "published_ports": c["ports"],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in matched_ls],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {
            "config": sorted(set(cfg_locs)),
            "data": sorted(set(data_locs)),
            "environment_files": u["environment_files"] if u else [],
        },
        "update_mechanism": {"mechanism": um, "mode": um_mode},
        "log_location": f"container_log_driver:{c['log_driver']}",
        "backup": {"relevance": "high" if data_locs else "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })

    if c["privileged"]:
        add_finding("WARN", f"containers.privileged.{slugify(c['name'])}", "containers", sid,
                    f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} runs privileged",
                    evidence="HostConfig.Privileged=true", risk="Host compromise on container escape",
                    recommendation="Remove privileged mode and grant minimal required capabilities", fixability="manual", approval_required=True)
    if c["state"] == "restarting" or (c["healthcheck"].get("configured") and c["healthcheck"].get("status") == "unhealthy"):
        add_finding("FAIL", f"containers.unhealthy_or_restarting.{slugify(c['name'])}", "containers", sid,
                    f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} is unhealthy or in a restart loop (state={c['state']}, health={c['healthcheck'].get('status')})",
                    evidence=f"state={c['state']},health={c['healthcheck'].get('status')}",
                    risk="Service outage or repeated crash loop",
                    recommendation="Inspect container logs and healthcheck status",
                    fixability="manual", approval_required=False)
    if c["running"]:
        if c["network_mode"] == "host":
            add_finding("WARN", f"containers.host_network.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} uses host networking (network_mode=host)",
                        evidence="HostConfig.NetworkMode=host",
                        risk="Container listeners bind directly to host interfaces, bypassing container network isolation",
                        recommendation="Use a bridge/user-defined network and publish only required ports on 127.0.0.1",
                        fixability="manual", approval_required=True)
        if c["restart_policy"] in ("", "no") and not c["owning_unit"] and (c["ports"] or proutes):
            add_finding("WARN", f"containers.no_restart_policy.{slugify(c['name'])}", "containers", sid,
                        f"Running container service ({c['runtime']}/{c['runtime_owner']}) {c['name']} has restart_policy=no and no owning systemd unit",
                        evidence=f"restart_policy={c['restart_policy'] or 'no'}",
                        risk="Service will not automatically recover after crash or host reboot",
                        recommendation="Configure restart policy (e.g. unless-stopped) or manage via systemd/Quadlet",
                        fixability="manual", approval_required=True)
        unit_mem = str((u or {}).get("memory_max") or "unknown").lower()
        has_unit_mem = unit_mem not in ("", "unknown", "infinity", "0")
        if (c.get("resource_limits") or {}).get("memory_bytes", 0) == 0 and not has_unit_mem:
            no_mem_limit_names.append(c["name"])
        img_ref = str(c.get("image") or "")
        img_tail = img_ref.split("/")[-1]
        if img_ref and "@sha256:" not in img_ref and (":" not in img_tail or img_tail.endswith(":latest")):
            unpinned_tag_names.append(c["name"])
    if c["running"]:
        sock_mounts = []
        sens_rw_mounts = []
        for m in c["mounts"]:
            raw_src = (m.get("source") or "").strip()
            if not raw_src:
                continue
            norm_src = os.path.normpath(raw_src)
            if norm_src.endswith(RUNTIME_SOCKET_SUFFIXES):
                sock_mounts.append(norm_src)
            if m.get("type") == "bind" and m.get("rw") is True and norm_src in SENSITIVE_HOST_MOUNTS:
                sens_rw_mounts.append(norm_src)
        if sock_mounts:
            add_finding("FAIL", f"containers.runtime_socket_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} mounts host container runtime socket",
                        evidence="mounts=" + ",".join(sorted(set(sock_mounts))),
                        risk="Container can control host container runtime and escalate to host root",
                        recommendation="Remove container runtime socket mount or isolate via a read-only proxy",
                        fixability="manual", approval_required=True)
        if sens_rw_mounts:
            sens_uniq = sorted(set(sens_rw_mounts))
            sens_lvl = "FAIL" if "/" in sens_uniq else "WARN"
            add_finding(sens_lvl, f"containers.sensitive_host_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} mounts sensitive host path(s) read-write",
                        evidence="mounts=" + ",".join(sens_uniq),
                        risk="Container write access to host system paths enables escape or persistence",
                        recommendation="Mount only minimal application subdirectories or use read-only mounts",
                        fixability="manual", approval_required=True)
        norm_caps = sorted({re.sub(r"^CAP_", "", str(cap).upper()) for cap in c["cap_add"] if cap})
        crit_hit = [cap for cap in norm_caps if cap in CRITICAL_CAPS]
        warn_hit = [cap for cap in norm_caps if cap in WARN_CAPS]
        if crit_hit:
            add_finding("FAIL", f"containers.dangerous_cap_add.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} grants critical capability {','.join(crit_hit)}",
                        evidence="cap_add=" + ",".join(norm_caps),
                        risk="Container can load kernel modules or bypass isolation",
                        recommendation="Drop unnecessary capabilities and run with cap_drop=ALL where possible",
                        fixability="manual", approval_required=True)
        elif warn_hit:
            add_finding("WARN", f"containers.dangerous_cap_add.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} grants elevated capability {','.join(warn_hit)}",
                        evidence="cap_add=" + ",".join(norm_caps),
                        risk="Elevated Linux capabilities increase container escape surface",
                        recommendation="Remove elevated capabilities unless strictly required by the workload",
                        fixability="manual", approval_required=True)
        unconfined = [str(opt) for opt in c["security_opt"] if re.search(r"(seccomp|apparmor)[=:]unconfined", str(opt), re.I)]
        if unconfined:
            add_finding("WARN", f"containers.unconfined_security_opt.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} disables confinement via security_opt",
                        evidence="security_opt=" + ",".join(unconfined),
                        risk="Disabled seccomp or AppArmor profile weakens container syscall boundary",
                        recommendation="Use default or custom restrictive seccomp/AppArmor profiles",
                        fixability="manual", approval_required=True)
        shared_ns = []
        if c["pid_mode"] == "host":
            shared_ns.append("pid=host")
        if c["ipc_mode"] == "host":
            shared_ns.append("ipc=host")
        if shared_ns:
            add_finding("WARN", f"containers.host_namespace.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} shares host namespace ({','.join(shared_ns)})",
                        evidence=",".join(shared_ns),
                        risk="Sharing host PID/IPC namespaces weakens isolation and exposes host processes or IPC",
                        recommendation="Remove host PID/IPC namespace sharing unless required",
                        fixability="manual", approval_required=True)
        devs = list(c.get("devices") or [])
        dang_devs = sorted({d for d in devs if d.startswith(DANGEROUS_DEVICE_PREFIXES)})
        elev_devs = sorted({d for d in devs if d in ELEVATED_DEVICES})
        gpu_devs = sorted({d for d in devs if d.startswith(GPU_DEVICE_PREFIXES)})
        if dang_devs:
            add_finding("FAIL", f"containers.dangerous_device_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} exposes dangerous host device(s): {','.join(dang_devs)}",
                        evidence="devices=" + ",".join(dang_devs),
                        risk="Direct host memory or raw block device access allows trivial container escape",
                        recommendation="Remove raw memory/disk device mappings from the container",
                        fixability="manual", approval_required=True)
        if elev_devs:
            add_finding("WARN", f"containers.elevated_device_mount.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} exposes elevated host device(s): {','.join(elev_devs)}",
                        evidence="devices=" + ",".join(elev_devs),
                        risk="Host virtualization, tunnel, or FUSE devices expand container escape surface",
                        recommendation="Verify host device access is strictly necessary and isolated",
                        fixability="manual", approval_required=True)
        if c.get("has_gpu_request") or gpu_devs:
            gpu_ev = ",".join(gpu_devs) if gpu_devs else "DeviceRequests"
            add_finding("INFO", f"containers.gpu_passthrough.{slugify(c['name'])}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} uses GPU/accelerator passthrough ({gpu_ev})",
                        evidence=gpu_ev,
                        risk="GPU runtimes (e.g. NVIDIA Container Toolkit) have had container escape CVEs; keep host runtime patched",
                        recommendation="Keep container GPU toolkit updated and avoid running untrusted workloads with GPU passthrough",
                        fixability="manual", approval_required=False)
        if not any(re.search(r"no-new-privileges[=:]true", str(opt), re.I) for opt in c["security_opt"]):
            no_nnp_names.append(c["name"])
    for p in c["ports"]:
        if p["bind_class"] == "wildcard" and p["host_port"] in DB_BROKER_PORTS:
            add_finding("WARN", f"containers.wildcard_db_port.{slugify(c['name'])}.{p['host_port']}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} publishes DB/broker port {p['host_port']} on wildcard address ({p['host_ip']})",
                        evidence=f"port={p['host_ip']}:{p['host_port']}->{p['container_port']}",
                        recommendation="Bind published database/broker port to 127.0.0.1 or restrict via DOCKER-USER/nftables",
                        fixability="manual", approval_required=True)
        elif p["bind_class"] == "wildcard" and p["host_port"] in AI_AGENT_PORTS:
            add_finding("WARN", f"containers.wildcard_ai_port.{slugify(c['name'])}.{p['host_port']}", "containers", sid,
                        f"Container ({c['runtime']}/{c['runtime_owner']}) {c['name']} publishes AI/agent/vector port {p['host_port']} on wildcard address ({p['host_ip']})",
                        evidence=f"port={p['host_ip']}:{p['host_port']}->{p['container_port']}",
                        recommendation="Bind AI/LLM/vector service port to 127.0.0.1 or VPN and require authentication",
                        fixability="manual", approval_required=True)
    if cat == "ai_ml_service" and c["running"] and exposure == "public":
        add_finding("WARN", f"discovery.exposed_ai_service.{slugify(c['name'])}", "discovery", sid,
                    f"Publicly exposed AI/ML container service: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]),
                    recommendation="Bind to loopback or VPN overlay and enforce authentication and rate limiting",
                    fixability="manual", approval_required=True)
        if str(c.get("user") or "").strip() in ("", "root", "0", "root (default)"):
            add_finding("WARN", f"discovery.exposed_root_ai_service.{slugify(c['name'])}", "discovery", sid,
                        f"Publicly exposed AI/ML container service runs as root: {c['name']} ({c['image']})",
                        evidence=f"user={c.get('user') or 'root'}",
                        recommendation="Run AI/ML/MCP containers as a non-root user and bind to loopback or VPN overlay",
                        fixability="manual", approval_required=True)
    if cat == "unknown" and c["running"] and exposure == "public":
        add_finding("WARN", f"discovery.unknown_public_service.{slugify(c['name'])}", "discovery", sid,
                    f"Publicly exposed container service has unknown classification: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]), recommendation="Confirm identity, upstream advisory source, auth, and exposure manually",
                    fixability="manual", approval_required=False)
    elif cat == "unknown" and c["running"]:
        add_finding("INFO", f"discovery.unknown_service.{slugify(c['name'])}", "discovery", sid,
                    f"Running container service has unknown classification: {c['name']} ({c['image']})",
                    evidence="; ".join(evidence[:5]), recommendation="Review identity and upstream update source",
                    fixability="manual", approval_required=False)

if no_mem_limit_names:
    sample_mem = ", ".join(no_mem_limit_names[:5])
    add_finding("INFO", "containers.no_memory_limit", "containers", "containers",
                f"{len(no_mem_limit_names)} running container(s) have no memory limit configured ({sample_mem})",
                recommendation="Consider setting memory limits so a single leaking container cannot trigger host OOM",
                fixability="manual", approval_required=False)
if unpinned_tag_names:
    sample_tag = ", ".join(unpinned_tag_names[:5])
    add_finding("INFO", "containers.unpinned_latest_tag", "containers", "containers",
                f"{len(unpinned_tag_names)} running container(s) use unpinned or :latest image tags ({sample_tag})",
                recommendation="Pin container images to explicit version tags or immutable digests for reproducible deployments",
                fixability="manual", approval_required=False)
if no_nnp_names:
    sample_nnp = ", ".join(no_nnp_names[:5])
    add_finding("INFO", "containers.missing_no_new_privileges", "containers", "containers",
                f"{len(no_nnp_names)} running container(s) do not set security_opt no-new-privileges:true ({sample_nnp})",
                recommendation="Set security_opt no-new-privileges:true to block privilege escalation via SUID/file capabilities inside containers",
                fixability="manual", approval_required=False)

# 10b. Non-container systemd services
for u in systemd_units:
    if f"{u['scope']}:{u['id']}" in used_units:
        continue
    if u["active_state"] not in ("active", "activating", "reloading", "failed") and u["unit_file_state"] != "enabled":
        continue
    matched_ls = []
    for idx, l in enumerate(listeners):
        if idx in used_listeners:
            continue
        if l["unit"] == u["id"] or (u["main_pid"] and l["pid"] == u["main_pid"]):
            matched_ls.append(l)
            used_listeners.add(idx)
    port_set = {l["port"] for l in matched_ls}
    proutes = routes_for_ports(port_set)
    bclasses = {l["bind_class"] for l in matched_ls}
    exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)

    ep = u["exec_path"]
    pkg = pkg_owner_map.get(ep) if ep != "unknown" else None
    if not pkg and u["fragment_path"] in pkg_owner_map:
        pkg = pkg_owner_map[u["fragment_path"]]
    bobj = custom_bin_map.get(ep) if ep in custom_bin_map else (binary_info(ep) if (ep != "unknown" and os.path.isfile(ep)) else None)
    if ep in custom_bin_map:
        used_custom_bins.add(ep)
    if pkg:
        inst_src, ver, vsrc = "distribution_package", pkg["version"], f"pkg:{pkg['manager']}:{pkg['package']}"
    elif ep in custom_bin_map:
        inst_src = "custom_build"
        bm = bobj.get("build_metadata") or {} if bobj else {}
        ver = bm.get("module") if bm.get("module") not in (None, "", "unknown") else "unknown"
        vsrc = "go_buildinfo" if ver != "unknown" else "unknown"
    else:
        inst_src, ver, vsrc = "unknown", "unknown", "unknown"

    cat, cat_ev = infer_category(u["id"], "", ep, None, u["description"])
    evidence = [f"systemd:{u['scope']}:{u['id']}"]
    if pkg:
        evidence.append(f"pkg:{pkg['manager']}:{pkg['package']}={pkg['version']}")
    elif ep != "unknown":
        evidence.append(f"exe:{ep}")
    if matched_ls:
        evidence.append("listeners:" + ",".join(f"{l['proto']}:{l['bind']}:{l['port']}" for l in matched_ls[:5]))
    if cat_ev:
        evidence.append(cat_ev)
    if SSH_TAILSCALE_ONLY and cat == "remote_access" and port_set == {22} and not proutes:
        exposure = "vpn_private_overlay_only"
        evidence.append("firewall:ssh_tailscale_only")

    if pkg and cat != "unknown":
        conf = "high"
    elif pkg or (cat != "unknown" and ep != "unknown"):
        conf = "medium"
    elif ep != "unknown":
        conf = "low"
    else:
        conf = "unknown"

    um, um_mode = infer_update_mechanism(inst_src, pkg=pkg)
    is_interesting = bool(matched_ls) or u["active_state"] == "failed" or ep in custom_bin_map or cat in (
        "identity_secret_service", "database_datastore", "reverse_proxy_web_cache", "remote_access",
        "vpn_private_overlay", "container_runtime", "monitoring_logging", "backup_agent", "ai_ml_service", "unknown",
    )
    if not is_interesting:
        continue

    sid = f"systemd:{u['scope']}:{slugify(u['id'])}"
    is_distro_sys = bool(pkg) and not u["id"].startswith(("custom-", "custom_", "app-", "app_")) and (not matched_ls or u["id"].startswith("systemd-") or pkg.get("package") == "systemd")
    if cat != "unknown":
        final_cat = cat
    elif is_distro_sys:
        final_cat = "system_service"
    elif pkg or (bobj and bobj.get("build_metadata")):
        final_cat = "application_service"
        evidence.append("classification:corroborated_app_service")
    else:
        final_cat = "unknown"
    sb_score = None
    sb_missing = []
    sb_has_meta_deny = False
    is_custom_unit = (u["scope"] == "system" and u["fragment_path"].startswith("/etc/systemd/system/"))
    if is_custom_unit and u["active_state"] in ("active", "activating", "reloading"):
        sb_score = 0
        if u.get("dynamic_user", "").lower() == "yes" or (u.get("user") not in ("", "root", "unknown")):
            sb_score += 15
        else:
            sb_missing.append("User/DynamicUser")
        if u.get("no_new_privileges", "").lower() == "yes":
            sb_score += 10
        else:
            sb_missing.append("NoNewPrivileges")
        _ps_v = u.get("protect_system", "").lower()
        if _ps_v == "strict":
            sb_score += 10
        elif _ps_v == "full":
            sb_score += 6
        else:
            sb_missing.append("ProtectSystem=strict")
        if u.get("protect_home", "").lower() in ("yes", "true", "read-only", "tmpfs"):
            sb_score += 5
        else:
            sb_missing.append("ProtectHome")
        if u.get("private_tmp", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("PrivateTmp")
        if u.get("private_devices", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("PrivateDevices")
        if u.get("protect_kernel_tunables", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("ProtectKernelTunables")
        if u.get("protect_kernel_modules", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("ProtectKernelModules")
        if u.get("protect_kernel_logs", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("ProtectKernelLogs")
        if u.get("protect_control_groups", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("ProtectControlGroups")
        if u.get("private_users", "").lower() == "yes":
            sb_score += 5
        else:
            sb_missing.append("PrivateUsers")
        if u.get("restrict_address_families", "").strip():
            sb_score += 5
        else:
            sb_missing.append("RestrictAddressFamilies")
        if u.get("system_call_filter", "").strip():
            sb_score += 10
        else:
            sb_missing.append("SystemCallFilter")
        _cb_v = u.get("capability_bounding_set", "").strip().lower()
        if _cb_v != "unknown" and ("cap_sys_admin" not in _cb_v or _cb_v == ""):
            sb_score += 5
        else:
            sb_missing.append("CapabilityBoundingSet")
        _ipd_v = u.get("ip_address_deny", "").strip().lower()
        sb_has_meta_deny = any(_t in _ipd_v for _t in ("169.254.169.254", "169.254.0.0/16", "link-local", "any"))
        if sb_has_meta_deny:
            sb_score += 5
        else:
            sb_missing.append("IPAddressDeny(metadata)")
    services.append({
        "id": sid,
        "display_name": u["id"],
        "category": final_cat,
        "identity_evidence": evidence,
        "identity_confidence": conf,
        "installation_source": inst_src,
        "version": ver,
        "version_source": vsrc,
        "state": u["active_state"],
        "container": None,
        "binary": bobj,
        "unit": {
            "id": u["id"],
            "scope": u["scope"],
            "fragment_path": u["fragment_path"],
            "drop_in_paths": u["drop_in_paths"],
            "exec_start": u["exec_start"],
            "working_directory": u["working_directory"],
            "restart": u["restart"],
            "sub_state": u["sub_state"],
            "unit_file_state": u["unit_file_state"],
        },
        "privilege": {
            "user": u["user"],
            "group": u["group"],
            "dynamic_user": u["dynamic_user"],
            "privileged": u["user"] == "root",
            "capability_bounding_set": u["capability_bounding_set"],
            "ambient_capabilities": u["ambient_capabilities"],
            "no_new_privileges": u["no_new_privileges"],
            "protect_system": u["protect_system"],
            "protect_home": u["protect_home"],
            "private_tmp": u["private_tmp"],
            "private_devices": u["private_devices"],
            "tasks_max": u["tasks_max"],
            "sandbox_score": sb_score,
            "missing_sandbox_controls": sb_missing,
        },
        "network": {
            "published_ports": [],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in matched_ls],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {
            "config": [u["fragment_path"]] + u["drop_in_paths"] if u["fragment_path"] != "unknown" else u["drop_in_paths"],
            "data": [u["working_directory"]] if u["working_directory"] else [],
            "environment_files": u["environment_files"],
        },
        "update_mechanism": {"mechanism": um, "mode": um_mode},
        "log_location": f"systemd:{u['stdout']}/{u['stderr']}",
        "backup": {"relevance": "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })
    if cat == "unknown" and matched_ls and exposure == "public":
        add_finding("WARN", f"discovery.unknown_public_service.{slugify(u['id'])}", "discovery", sid,
                    f"Publicly exposed systemd service has unknown classification: {u['id']}",
                    evidence="; ".join(evidence[:5]), recommendation="Confirm identity, version, update source, and exposure",
                    fixability="manual", approval_required=False)
    if final_cat == "ai_ml_service" and matched_ls and exposure == "public":
        add_finding("WARN", f"discovery.exposed_ai_service.{slugify(u['id'])}", "discovery", sid,
                    f"Publicly exposed AI/ML systemd service: {u['id']}",
                    evidence="; ".join(evidence[:5]),
                    recommendation="Bind to loopback or VPN overlay and enforce authentication and rate limiting",
                    fixability="manual", approval_required=True)
    if u["active_state"] in ("active", "activating", "reloading") and u.get("n_restarts", 0) >= 5:
        add_finding("WARN", f"systemd.frequent_restarts.{slugify(u['id'])}", "systemd", sid,
                    f"Systemd service {u['id']} has restarted {u['n_restarts']} times (possible crash loop)",
                    evidence=f"NRestarts={u['n_restarts']}",
                    risk="Repeated crashes may cause outages or mask configuration errors",
                    recommendation=f"Inspect logs with journalctl -u {u['id']} and resolve root cause",
                    fixability="manual", approval_required=False)
    if (
        u["scope"] == "system"
        and u["active_state"] == "active"
        and u["user"] == "root"
        and exposure == "public"
        and not pkg
        and u["fragment_path"].startswith("/etc/systemd/system/")
        and final_cat not in ("remote_access", "reverse_proxy_web_cache", "vpn_private_overlay", "container_runtime", "system_service")
        and u["no_new_privileges"].lower() != "yes"
        and u["protect_system"].lower() in ("", "no", "unknown")
    ):
        add_finding("WARN", f"systemd.unsandboxed_root_app.{slugify(u['id'])}", "systemd", sid,
                    f"Custom publicly exposed systemd service {u['id']} runs as root without basic sandboxing",
                    evidence=f"unit={u['fragment_path']},user=root,NoNewPrivileges={u['no_new_privileges']},ProtectSystem={u['protect_system']},sandbox_score={sb_score}",
                    risk="Remote compromise grants unrestricted host root access",
                    recommendation="Run as a dedicated non-root User= or DynamicUser=yes and enable NoNewPrivileges=yes and ProtectSystem=strict",
                    fixability="manual", approval_required=True)
    elif (
        sb_score is not None
        and final_cat not in ("remote_access", "container_runtime", "system_service")
    ):
        _miss_txt = ",".join(sb_missing[:6])
        if exposure == "public" and sb_score < 50:
            add_finding("WARN", f"systemd.weak_sandbox.{slugify(u['id'])}", "systemd", sid,
                        f"Custom exposed systemd service {u['id']} has weak sandboxing (score={sb_score}/100; missing: {_miss_txt})",
                        evidence=f"unit={u['fragment_path']},sandbox_score={sb_score}",
                        recommendation="Harden unit with ProtectKernel*, PrivateUsers, RestrictAddressFamilies, SystemCallFilter, and IPAddressDeny=link-local",
                        fixability="manual", approval_required=True)
        elif sb_score < 40:
            add_finding("INFO", f"systemd.custom_service_weak_sandbox.{slugify(u['id'])}", "systemd", sid,
                        f"Custom systemd service {u['id']} has low sandboxing score ({sb_score}/100; missing: {_miss_txt})",
                        evidence=f"unit={u['fragment_path']},sandbox_score={sb_score}",
                        approval_required=False)
        if exposure == "public" and not sb_has_meta_deny:
            add_finding("INFO", f"systemd.missing_metadata_ip_deny.{slugify(u['id'])}", "systemd", sid,
                        f"Custom exposed service {u['id']} lacks IPAddressDeny= for link-local metadata endpoints",
                        approval_required=False)
        _tmax = str(u.get("tasks_max") or "").strip().lower()
        if exposure == "public" and _tmax in ("", "unknown", "infinity", "18446744073709551615"):
            add_finding("INFO", f"systemd.unbounded_tasks_max.{slugify(u['id'])}", "systemd", sid,
                        f"Custom exposed service {u['id']} has unbounded TasksMax ({u.get('tasks_max')})",
                        approval_required=False)
    if (
        u["scope"] == "system"
        and u["active_state"] in ("active", "activating", "reloading")
        and u["user"] == "root"
        and u["dynamic_user"].lower() != "yes"
    ):
        bad_root_paths = []
        check_paths = []
        if u["exec_path"] not in ("", "unknown"):
            check_paths.append(u["exec_path"])
        if u["fragment_path"] not in ("", "unknown"):
            check_paths.append(u["fragment_path"])
        check_paths.extend(p for p in (u["drop_in_paths"] or []) if p and p != "unknown")
        for cp in sorted(set(check_paths)):
            try:
                cst = os.stat(cp)
                if not stat.S_ISREG(cst.st_mode):
                    continue
                cmode = stat.S_IMODE(cst.st_mode)
                if (cmode & 0o002) or cst.st_uid != 0:
                    bad_root_paths.append(f"{cp}(mode={oct(cmode)},uid={cst.st_uid})")
            except OSError:
                continue
        if bad_root_paths:
            add_finding("FAIL", f"systemd.root_service_writable_path.{slugify(u['id'])}", "systemd", sid,
                        f"Active root systemd service {u['id']} uses world-writable or non-root-owned file(s): {', '.join(bad_root_paths[:6])}",
                        evidence=",".join(bad_root_paths[:6]),
                        risk="Local non-root users can modify service unit or executable to gain host root",
                        recommendation="Restore root ownership (chown root:root) and remove world-write permissions (chmod o-w)",
                        fixability="manual", approval_required=True)
    for ef_path in u.get("environment_files") or []:
        try:
            ef_st = os.stat(ef_path)
            if stat.S_ISREG(ef_st.st_mode) and (stat.S_IMODE(ef_st.st_mode) & 0o004):
                if ef_path.startswith(("/etc/default/", "/etc/sysconfig/")):
                    # Avoid false positives on stock distro flag files unless secret-like key names are present.
                    has_secret_key = False
                    if os.access(ef_path, os.R_OK):
                        for raw_line in safe_read_text(ef_path, 32768).splitlines():
                            s_line = raw_line.strip()
                            if not s_line or s_line.startswith("#") or "=" not in s_line:
                                continue
                            k_name = s_line.split("=", 1)[0].strip()
                            if SECRET_KEY_RE.search(k_name):
                                has_secret_key = True
                                break
                    if not has_secret_key:
                        continue
                add_finding("WARN", f"systemd.world_readable_env_file.{slugify(u['id'])}", "accounts", sid,
                            f"Systemd EnvironmentFile is world-readable ({oct(stat.S_IMODE(ef_st.st_mode))}): {ef_path}",
                            evidence=f"unit={u['id']}, path={ef_path}",
                            risk="Local users can read service secrets or environment variables",
                            recommendation=f"Run chmod o-rwx {ef_path} (e.g. 0640 or 0600)",
                            fixability="manual", approval_required=True)
        except OSError:
            pass

# 10c. Standalone listeners not linked to a container or systemd unit
standalone_groups = {}
for idx, l in enumerate(listeners):
    if idx in used_listeners:
        continue
    key = (l["process_name"], l["exe"], l["user"])
    standalone_groups.setdefault(key, []).append(l)
for (pname, exe, user), llist in sorted(standalone_groups.items()):
    port_set = {l["port"] for l in llist}
    proutes = routes_for_ports(port_set)
    bclasses = {l["bind_class"] for l in llist}
    exposure = determine_exposure(bclasses, bool(proutes), is_container_only=False)
    pkg = pkg_owner_map.get(exe) if exe != "unknown" else None
    cat, cat_ev = infer_category(pname, "", exe)
    evidence = [f"listener_process:{pname}", f"user:{user}"]
    if exe != "unknown":
        evidence.append(f"exe:{exe}")
    if pkg:
        evidence.append(f"pkg:{pkg['manager']}:{pkg['package']}={pkg['version']}")
    if cat_ev:
        evidence.append(cat_ev)
    if SSH_TAILSCALE_ONLY and cat == "remote_access" and port_set == {22} and not proutes:
        exposure = "vpn_private_overlay_only"
        evidence.append("firewall:ssh_tailscale_only")
    sid = f"process:{slugify(pname)}:{min(port_set)}"
    services.append({
        "id": sid,
        "display_name": pname,
        "category": cat,
        "identity_evidence": evidence,
        "identity_confidence": "medium" if pkg else ("low" if exe != "unknown" else "unknown"),
        "installation_source": "distribution_package" if pkg else ("custom_build" if exe in custom_bin_map else "unknown"),
        "version": pkg["version"] if pkg else "unknown",
        "version_source": f"pkg:{pkg['manager']}:{pkg['package']}" if pkg else "unknown",
        "state": "listening",
        "container": None,
        "binary": custom_bin_map.get(exe) if exe in custom_bin_map else (binary_info(exe) if (exe != "unknown" and os.path.isfile(exe)) else None),
        "unit": "none",
        "privilege": {"user": user, "privileged": user == "root", "sandboxing": "unknown"},
        "network": {
            "published_ports": [],
            "listeners": [{"proto": l["proto"], "family": l["family"], "bind": l["bind"], "port": l["port"]} for l in llist],
            "proxy_routes": proutes,
            "exposure": exposure,
        },
        "locations": {"config": [], "data": [], "environment_files": []},
        "update_mechanism": {"mechanism": "unknown", "mode": "unknown"},
        "log_location": "unknown",
        "backup": {"relevance": "unknown", "last_backup": "unknown", "last_restore_test": "unknown"},
    })
    if cat == "unknown" and exposure == "public":
        if not IS_ROOT and pname == "unknown" and exe == "unknown":
            add_partial("network", "requires_root", f"listener process ownership unavailable as non-root for port(s) {sorted(port_set)}")
        else:
            add_finding("WARN", f"discovery.unknown_public_listener.{slugify(pname)}.{min(port_set)}", "discovery", sid,
                        f"Publicly exposed listener has unknown service identity: {pname} on port(s) {sorted(port_set)}",
                        evidence="; ".join(evidence[:5]), recommendation="Identify owning process, package, and intended exposure",
                        fixability="manual", approval_required=False)

# 11. Host snapshot for state change detection (zero secrets)
users_snap = []
if os.path.isfile("/etc/passwd") and os.access("/etc/passwd", os.R_OK):
    for line in safe_read_text("/etc/passwd", 131072).splitlines():
        parts = line.split(":")
        if len(parts) >= 7:
            users_snap.append({"name": parts[0], "uid": parts[2], "gid": parts[3], "shell": parts[6]})

sudo_hash = "unknown"
if IS_ROOT:
    sudo_lines = []
    for sp in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        if not os.path.isfile(sp) or sp.endswith("/README") or ".dpkg-" in sp:
            continue
        for line in safe_read_text(sp, 65536).splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                sudo_lines.append(f"{sp}:{s}")
    sudo_hash = hashlib.sha256("\n".join(sudo_lines).encode("utf-8")).hexdigest()

ssh_fps = []
if IS_ROOT and shutil.which("ssh-keygen"):
    for ak in sorted(["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys")):
        if not os.path.isfile(ak):
            continue
        owner = ak.split("/")[2] if ak.startswith("/home/") else "root"
        rc_k, out_k, _ = run_cmd(["ssh-keygen", "-lf", ak], timeout=5)
        if rc_k == 0:
            for line in out_k.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    kt = re.search(r"\(([^)]+)\)$", line)
                    ssh_fps.append(f"{owner}:{kt.group(1) if kt else 'unknown'}:{parts[0]}:{parts[1]}")

ssh_host_fps = []
if shutil.which("ssh-keygen"):
    for hk_pub in sorted(glob.glob("/etc/ssh/ssh_host_*_key.pub")):
        if not os.path.isfile(hk_pub) or not os.access(hk_pub, os.R_OK):
            continue
        rc_hk, out_hk, _ = run_cmd(["ssh-keygen", "-lf", hk_pub], timeout=5)
        if rc_hk == 0 and out_hk.strip():
            line_hk = out_hk.splitlines()[0]
            parts_hk = line_hk.split()
            if len(parts_hk) >= 2:
                kt_hk = re.search(r"\(([^)]+)\)$", line_hk)
                ssh_host_fps.append(f"{os.path.basename(hk_pub)}:{kt_hk.group(1) if kt_hk else 'unknown'}:{parts_hk[0]}:{parts_hk[1]}")

fw_hash = "unknown"
if IS_ROOT:
    if shutil.which("nft"):
        rc_f, o_f, _ = run_cmd(["nft", "list", "ruleset"], timeout=8)
        if rc_f == 0 and o_f:
            fw_hash = hashlib.sha256(o_f.encode("utf-8")).hexdigest()
    if fw_hash == "unknown" and shutil.which("ufw"):
        rc_f, o_f, _ = run_cmd(["ufw", "status", "verbose"], timeout=8)
        if rc_f == 0 and o_f:
            fw_hash = hashlib.sha256(o_f.encode("utf-8")).hexdigest()
    if fw_hash == "unknown" and shutil.which("firewall-cmd"):
        rc_f, o_f, _ = run_cmd(["firewall-cmd", "--list-all"], timeout=8)
        if rc_f == 0 and o_f:
            fw_hash = hashlib.sha256(o_f.encode("utf-8")).hexdigest()
    if fw_hash == "unknown" and shutil.which("iptables"):
        parts_fw = []
        rc_4, o_4, _ = run_cmd(["iptables", "-S"], timeout=8)
        if rc_4 == 0 and o_4:
            parts_fw.append(o_4)
        if shutil.which("ip6tables"):
            rc_6, o_6, _ = run_cmd(["ip6tables", "-S"], timeout=8)
            if rc_6 == 0 and o_6:
                parts_fw.append(o_6)
        if parts_fw:
            fw_hash = hashlib.sha256("\n".join(parts_fw).encode("utf-8")).hexdigest()

# 12. Priority 9: File capabilities, sensitive ACLs, SUID/SGID, and sensitive dir permissions
DANGEROUS_FILE_CAPS = {
    "cap_sys_admin", "cap_sys_module", "cap_sys_ptrace", "cap_dac_override",
    "cap_dac_read_search", "cap_setuid", "cap_setgid",
}
CAP_SEARCH_DIRS = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin", "/opt"]
SENSITIVE_ACL_TARGETS = [
    "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh", "/etc/ssh/sshd_config", "/root", "/root/.ssh",
    "/etc/systemd/system", "/etc/cron.d", "/etc/nftables.conf",
    "/etc/ssl/private", "/etc/letsencrypt/archive",
]
SENSITIVE_DIR_PERM_TARGETS = [
    "/etc/ssh", "/etc/sudoers.d", "/etc/systemd/system", "/etc/cron.d",
    "/etc/ssl/private", "/etc/letsencrypt/archive", "/root", "/root/.ssh",
    "/etc/audit", "/var/log/audit", "/var/lib/aide",
    "/usr/local/bin", "/usr/local/sbin",
]
ROOT_OWNED_SENSITIVE_DIRS = {
    "/etc/ssh", "/etc/sudoers.d", "/etc/systemd/system", "/etc/cron.d",
    "/etc/ssl/private", "/root", "/root/.ssh", "/etc/audit",
    "/usr/local/bin", "/usr/local/sbin",
}
PRIVATE_SENSITIVE_DIRS = {"/root/.ssh", "/etc/ssl/private", "/etc/letsencrypt/archive"}

dedup_search_dirs = []
seen_real_dirs = set()
for d in CAP_SEARCH_DIRS:
    if os.path.isdir(d):
        rp = os.path.realpath(d)
        if rp not in seen_real_dirs:
            seen_real_dirs.add(rp)
            dedup_search_dirs.append(d)

file_capabilities = {}
cap_coverage = "unverified"
if shutil.which("getcap"):
    cap_ok = False
    dangerous_cap_hits = []
    if dedup_search_dirs:
        rc_c, out_c, _ = run_cmd(["getcap", "-r"] + dedup_search_dirs, timeout=15)
        if rc_c in (0, 1):
            cap_ok = True
            cap_lines = out_c.splitlines()
        else:
            cap_lines = []
            for sd in dedup_search_dirs:
                rc_s, out_s, _ = run_cmd(["getcap", "-r", sd], timeout=12)
                if rc_s in (0, 1):
                    cap_ok = True
                    cap_lines.extend(out_s.splitlines())
        for raw in cap_lines:
            line = raw.strip()
            if not line:
                continue
            if " = " in line:
                fpath, capval = line.split(" = ", 1)
            elif " " in line:
                fpath, capval = line.split(None, 1)
            else:
                continue
            fpath = fpath.strip()
            capval = capval.strip()
            file_capabilities[fpath] = capval
            low_cap = capval.lower()
            is_custom = fpath not in pkg_owner_map and (fpath.startswith(("/usr/local/", "/opt/")) or "+ep" in low_cap)
            if is_custom and any(dc in low_cap for dc in DANGEROUS_FILE_CAPS):
                dangerous_cap_hits.append(f"{fpath}({capval})")
    if cap_ok:
        cap_coverage = "verified"
    else:
        cap_coverage = "partial"
        add_partial("capabilities", "command_failed", "getcap returned errors on searched directories")
    if dangerous_cap_hits:
        add_finding("WARN", "accounts.file_cap_dangerous", "file_capabilities", "file_capabilities",
                    f"Custom or unpackaged binary has elevated Linux file capabilities: {', '.join(sorted(set(dangerous_cap_hits))[:8])}",
                    evidence=",".join(sorted(set(dangerous_cap_hits))[:8]),
                    risk="Elevated file capabilities can allow privilege escalation",
                    recommendation="Verify capability necessity and remove unused capabilities with setcap -r",
                    fixability="manual", approval_required=True)
else:
    cap_coverage = "partial"
    add_partial("capabilities", "missing_tool", "getcap not installed; file capability inventory unavailable")

sensitive_acls = {}
acl_coverage = "unverified"
if shutil.which("getfacl"):
    acl_checked = 0
    acl_unreadable = 0
    acl_need_getfacl = []
    use_listxattr = hasattr(os, "listxattr")
    for target in SENSITIVE_ACL_TARGETS:
        if not os.path.exists(target):
            continue
        if not os.access(target, os.R_OK):
            acl_unreadable += 1
            continue
        if use_listxattr:
            try:
                xattrs = os.listxattr(target)
                acl_checked += 1
                if "system.posix_acl_access" in xattrs or "system.posix_acl_default" in xattrs:
                    acl_need_getfacl.append(target)
            except OSError as exc:
                if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                    use_listxattr = False
                    acl_need_getfacl.append(target)
                else:
                    acl_unreadable += 1
        else:
            acl_need_getfacl.append(target)
    extra_acl_hits = []
    if acl_need_getfacl:
        rc_a, out_a, _ = run_cmd(["getfacl", "-p", "-c", "--skip-base"] + acl_need_getfacl, timeout=10)
        if rc_a == 0:
            if not use_listxattr:
                acl_checked += len(acl_need_getfacl)
            cur_target = None
            cur_entries = []
            for raw_ln in out_a.splitlines() + [""]:
                ln = raw_ln.strip()
                if not ln:
                    if cur_target and cur_entries:
                        sensitive_acls[cur_target] = sorted(set(cur_entries))
                        if cur_target in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh", "/etc/ssh/sshd_config", "/root/.ssh", "/etc/ssl/private"):
                            extra_acl_hits.append(cur_target)
                    cur_target = None
                    cur_entries = []
                elif ln.startswith("# file:"):
                    cur_target = ln.split(":", 1)[1].strip()
                    cur_entries = []
                elif not ln.startswith("#"):
                    cur_entries.append(ln)
    if acl_checked > 0 and acl_unreadable == 0:
        acl_coverage = "verified"
    elif acl_checked > 0:
        acl_coverage = "partial"
        add_partial("acls", "requires_root", f"{acl_unreadable} sensitive ACL target(s) unreadable in current context")
    else:
        acl_coverage = "partial"
        add_partial("acls", "requires_root", "No sensitive ACL targets readable in current context")
    if extra_acl_hits:
        add_finding("WARN", "accounts.sensitive_acl_present", "sensitive_acls", "sensitive_acls",
                    f"Extended POSIX ACL entries present on sensitive path(s): {', '.join(sorted(set(extra_acl_hits)))}",
                    risk="Extended ACLs can bypass standard Unix permission checks",
                    recommendation="Review ACL grants with getfacl and remove unnecessary entries",
                    fixability="manual", approval_required=True)
else:
    acl_coverage = "partial"
    add_partial("acls", "missing_tool", "getfacl not installed; ACL inventory unavailable")

suid_sgid_files = []
suid_roots = list(dedup_search_dirs)
for extra_r in ("/srv", "/var/www"):
    if os.path.isdir(extra_r) and os.path.realpath(extra_r) not in seen_real_dirs:
        suid_roots.append(extra_r)
for sr in suid_roots:
    if not os.path.isdir(sr):
        continue
    base_d = os.path.normpath(sr).count(os.sep)
    try:
        for cur, dirs, files in os.walk(sr):
            if cur.count(os.sep) - base_d >= 4:
                dirs[:] = []
            else:
                dirs[:] = [d for d in sorted(dirs) if d not in (".git", "node_modules", "proc", "sys", "dev")]
            for fn in files:
                fp = os.path.join(cur, fn)
                try:
                    st = os.lstat(fp)
                    if stat.S_ISREG(st.st_mode) and (st.st_mode & (stat.S_ISUID | stat.S_ISGID)):
                        suid_sgid_files.append(fp)
                        if len(suid_sgid_files) >= 300:
                            break
                except OSError:
                    continue
            if len(suid_sgid_files) >= 300:
                break
    except OSError:
        continue
suid_sgid_files = sorted(set(suid_sgid_files))

sensitive_dir_perms = {}
for dp in SENSITIVE_DIR_PERM_TARGETS:
    if not os.path.isdir(dp):
        continue
    try:
        st = os.stat(dp)
        mode = stat.S_IMODE(st.st_mode)
        owner = uid_to_name(st.st_uid)
        group = gid_to_name(st.st_gid)
        sensitive_dir_perms[dp] = f"{oct(mode)}:{owner}:{group}"
        if mode & 0o002:
            add_finding("FAIL", f"accounts.sensitive_dir_world_writable.{slugify(dp)}", "accounts", dp,
                        f"Sensitive directory is world-writable ({oct(mode)}): {dp}",
                        evidence=f"mode={oct(mode)},owner={owner}:{group}",
                        risk="Local non-root users can tamper with, replace, or plant files in a critical system directory",
                        recommendation=f"Run chmod o-w {dp} (typically chmod 0755 {dp})",
                        fixability="manual", approval_required=True)
        if dp in ROOT_OWNED_SENSITIVE_DIRS and st.st_uid != 0:
            add_finding("FAIL", f"accounts.sensitive_dir_bad_owner.{slugify(dp)}", "accounts", dp,
                        f"Sensitive directory is not owned by root (owner={owner}:{group}): {dp}",
                        evidence=f"mode={oct(mode)},owner={owner}:{group}",
                        risk="Non-root owner can alter critical system configuration or binaries",
                        recommendation=f"Restore ownership with chown root:root {dp}",
                        fixability="manual", approval_required=True)
        if dp in PRIVATE_SENSITIVE_DIRS and (mode & 0o007) != 0:
            add_finding("FAIL", f"accounts.sensitive_dir_world_accessible.{slugify(dp)}", "accounts", dp,
                        f"Private directory is accessible to other users ({oct(mode)}): {dp}",
                        evidence=f"mode={oct(mode)},owner={owner}:{group}",
                        risk="Local users may inspect private key or SSH configuration metadata",
                        recommendation=f"Restrict permissions on {dp} (e.g. chmod 0700 {dp})",
                        fixability="manual", approval_required=True)
    except OSError:
        continue

payload = {
    "services": services,
    "listeners": listeners,
    "custom_binaries": custom_binaries,
    "container_images": container_images,
    "deployment_definitions": deploy_defs,
    "language_artifacts_and_sboms": artifacts,
    "schedules": schedules,
    "proxy_routes": proxy_routes,
    "host_snapshot": {
        "users": users_snap,
        "sudo_rules_hash": sudo_hash,
        "ssh_authorized_keys_fingerprints": sorted(set(ssh_fps)),
        "ssh_host_key_fingerprints": sorted(set(ssh_host_fps)),
        "firewall_hash": fw_hash,
        "proxy_config_hashes": proxy_config_hashes,
        "file_capabilities": file_capabilities,
        "sensitive_acls": sensitive_acls,
        "suid_sgid_files": suid_sgid_files,
        "sensitive_dir_perms": sensitive_dir_perms,
    },
    "coverage": {
        "capabilities": cap_coverage,
        "acls": acl_coverage,
    },
    "findings": findings,
    "partial_coverage": partial_coverage,
}
print(json.dumps(payload))
