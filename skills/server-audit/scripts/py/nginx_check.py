import re, sys

text = sys.stdin.read()

def strip_comment(line):
    in_sq = False
    in_dq = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "\"" and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            return line[:i]
    return line

loc_re = re.compile(r"^location\s+(?:(=|~\*|~|\^~)\s+)?(\S+)\s*\{$")
alias_re = re.compile(r"^alias\s+([^;\s]+)\s*;$")
autoindex_re = re.compile(r"^autoindex\s+on\s*;$", re.I)
stub_re = re.compile(r"^stub_status(?:\s+on)?\s*;$", re.I)
allow_lo_re = re.compile(r"^allow\s+(?:127\.0\.0\.1(?:/\d+)?|::1(?:/\d+)?)\s*;$", re.I)
deny_all_re = re.compile(r"^deny\s+all\s*;$", re.I)
root_re = re.compile(r"^root\s+[^;\s]+\s*;$", re.I)
ssl_cert_re = re.compile(r"^ssl_certificate\s+[^;\s]+\s*;$", re.I)
ssl_early_data_re = re.compile(r"^ssl_early_data\s+on\s*;$", re.I)
ssl_sess_timeout_re = re.compile(r"^ssl_session_timeout\s+(\S+)\s*;$", re.I)
client_hdr_buf_re = re.compile(r"^client_header_buffer_size\s+(\S+)\s*;$", re.I)
large_hdr_buf_re = re.compile(r"^large_client_header_buffers\s+(\d+)\s+(\S+)\s*;$", re.I)
client_max_body_re = re.compile(r"^client_max_body_size\s+(\S+)\s*;$", re.I)
client_timeout_re = re.compile(r"^(client_header_timeout|client_body_timeout)\s+(\S+)\s*;$", re.I)
limit_req_re = re.compile(r"^limit_req\s+", re.I)
limit_conn_re = re.compile(r"^limit_conn\s+", re.I)
hsts_re = re.compile(r"^add_header\s+['\"]?Strict-Transport-Security['\"]?\s+", re.I)
csp_re = re.compile(r"^add_header\s+['\"]?Content-Security-Policy['\"]?\s+", re.I)
admin_loc_re = re.compile(r"^/(?:metrics|admin|actuator|swagger|pprof|debug)(?:/|$|\b)", re.I)
auth_loc_re = re.compile(r"^/(?:login|signin|auth|wp-login\.php|api/auth|admin)(?:/|$|\b)", re.I)


def parse_size_bytes(val):
    m = re.match(r"^(\d+)([kKmMgG]?)$", (val or "").strip())
    if not m:
        return None
    n = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "k":
        return n * 1024
    if unit == "m":
        return n * 1024 * 1024
    if unit == "g":
        return n * 1024 * 1024 * 1024
    return n


def parse_duration_seconds(val):
    s = (val or "").strip().lower()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    total = 0
    matched = False
    for num, unit in re.findall(r"(\d+)(ms|s|m|h|d|w)", s):
        matched = True
        n = int(num)
        if unit == "ms":
            total += n // 1000
        elif unit == "s":
            total += n
        elif unit == "m":
            total += n * 60
        elif unit == "h":
            total += n * 3600
        elif unit == "d":
            total += n * 86400
        elif unit == "w":
            total += n * 604800
    return total if matched else None

tokens = []
for raw_line in text.splitlines():
    cleaned = strip_comment(raw_line).strip()
    if not cleaned:
        continue
    # Split lines containing braces or semicolons into simple statements
    buf = []
    in_sq = False
    in_dq = False
    esc = False
    for ch in cleaned:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\":
            buf.append(ch)
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == "\"" and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq and ch == "{":
            buf.append("{")
            stmt = "".join(buf).strip()
            if stmt:
                tokens.append(stmt)
            buf = []
        elif not in_sq and not in_dq and ch == "}":
            stmt = "".join(buf).strip()
            if stmt:
                tokens.append(stmt)
            tokens.append("}")
            buf = []
        elif not in_sq and not in_dq and ch == ";":
            buf.append(";")
            stmt = "".join(buf).strip()
            if stmt:
                tokens.append(stmt)
            buf = []
        else:
            buf.append(ch)
    rem = "".join(buf).strip()
    if rem:
        tokens.append(rem)

stack = []
findings = []
has_root = False
has_dotfile_deny = False
autoindex_seen = False
has_any_ssl = False
has_hsts = False
has_csp = False
has_early_data = False
has_long_sess_timeout = False
has_small_hdr_buf = False
has_unlimited_body = False
high_timeout_detail = ""
has_any_limit_conn = False
has_any_limit_req = False
auth_locs_missing_rl = []

for tok in tokens:
    if tok == "}":
        if stack:
            frame = stack.pop()
            if frame["type"] == "location":
                if frame["has_stub_status"] and not frame["has_guard"]:
                    findings.append(("stub_status_exposed", frame["path"]))
                elif frame["is_admin_metrics"] and not frame["has_guard"]:
                    findings.append(("admin_metrics_exposed", frame["path"]))
                if frame["is_auth_loc"] and not frame["has_limit_req"] and not (frame["has_allow_lo"] and frame["has_deny_all"]):
                    auth_locs_missing_rl.append(frame["path"])
        continue
    m_loc = loc_re.match(tok)
    if m_loc:
        mod = m_loc.group(1) or ""
        path = m_loc.group(2)
        if "/\\." in path or "/." in path:
            has_dotfile_deny = True
        stack.append({
            "type": "location",
            "modifier": mod,
            "path": path,
            "has_stub_status": False,
            "has_guard": False,
            "has_allow_lo": False,
            "has_deny_all": False,
            "is_admin_metrics": bool(admin_loc_re.match(path)),
            "is_auth_loc": bool(auth_loc_re.match(path)),
            "has_limit_req": False,
        })
        continue
    if tok.endswith("{"):
        stack.append({"type": "other"})
        continue
    if autoindex_re.match(tok) and not autoindex_seen:
        autoindex_seen = True
        findings.append(("autoindex_on", "autoindex on"))
    if root_re.match(tok):
        has_root = True
    if ssl_cert_re.match(tok):
        has_any_ssl = True
    if ssl_early_data_re.match(tok):
        has_early_data = True
    m_sst = ssl_sess_timeout_re.match(tok)
    if m_sst:
        sec = parse_duration_seconds(m_sst.group(1))
        if sec is not None and sec > 86400:
            has_long_sess_timeout = True
    m_chb = client_hdr_buf_re.match(tok)
    if m_chb:
        sz = parse_size_bytes(m_chb.group(1))
        if sz is not None and sz < 1024:
            has_small_hdr_buf = True
    m_lhb = large_hdr_buf_re.match(tok)
    if m_lhb:
        sz = parse_size_bytes(m_lhb.group(2))
        if sz is not None and sz < 4096:
            has_small_hdr_buf = True
    m_cmb = client_max_body_re.match(tok)
    if m_cmb and m_cmb.group(1).strip() == "0":
        has_unlimited_body = True
    m_ct = client_timeout_re.match(tok)
    if m_ct:
        sec = parse_duration_seconds(m_ct.group(2))
        if sec is not None and sec > 60 and not high_timeout_detail:
            high_timeout_detail = f"{m_ct.group(1)}={m_ct.group(2)}"
    if limit_conn_re.match(tok):
        has_any_limit_conn = True
    if limit_req_re.match(tok):
        has_any_limit_req = True
    if hsts_re.match(tok):
        has_hsts = True
    if csp_re.match(tok):
        has_csp = True
    cur_loc = None
    for fr in reversed(stack):
        if fr["type"] == "location":
            cur_loc = fr
            break
    if cur_loc is not None:
        m_al = alias_re.match(tok)
        if m_al:
            target = m_al.group(1)
            lp = cur_loc["path"]
            if cur_loc["modifier"] in ("", "^~") and lp.startswith("/") and lp != "/" and not lp.endswith("/") and target.endswith("/"):
                findings.append(("alias_traversal", f"{lp} -> {target}"))
        if stub_re.match(tok):
            cur_loc["has_stub_status"] = True
        if allow_lo_re.match(tok):
            cur_loc["has_allow_lo"] = True
            cur_loc["has_guard"] = True
        if deny_all_re.match(tok):
            cur_loc["has_deny_all"] = True
            cur_loc["has_guard"] = True
        if re.match(r"^(?:auth_basic\s+(?!off\b)\S+|auth_request\s+\S+)\s*;$", tok, re.I):
            cur_loc["has_guard"] = True
        if limit_req_re.match(tok):
            cur_loc["has_limit_req"] = True

if has_root and not has_dotfile_deny:
    findings.append(("dotfiles_unblocked", "root configured without dotfile deny rule"))
if has_any_ssl and not has_hsts:
    findings.append(("missing_hsts", "TLS server configured without Strict-Transport-Security header"))
if has_any_ssl and not has_csp:
    findings.append(("missing_csp", "TLS server configured without Content-Security-Policy header"))
if has_early_data:
    findings.append(("ssl_early_data_on", "ssl_early_data on (TLS 1.3 0-RTT replay risk)"))
if has_long_sess_timeout:
    findings.append(("long_session_ticket", "ssl_session_timeout > 24h"))
if has_small_hdr_buf:
    findings.append(("small_header_buffers", "header buffers tight for PQ ClientHello/headers"))
if has_unlimited_body:
    findings.append(("unlimited_body_size", "client_max_body_size 0"))
if high_timeout_detail:
    findings.append(("high_slowloris_timeout", high_timeout_detail))
if auth_locs_missing_rl and not has_any_limit_req:
    findings.append(("no_rate_limit_auth", ",".join(sorted(set(auth_locs_missing_rl))[:5])))
if has_any_ssl and not has_any_limit_conn:
    findings.append(("no_conn_limit", "TLS server configured without limit_conn"))

for code, detail in findings:
    print(f"{code}\t{detail}")
