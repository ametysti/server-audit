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
guard_re = re.compile(r"^(?:deny\s+all|allow\s+(?:127\.0\.0\.1(?:/\d+)?|::1(?:/\d+)?)|auth_basic\s+(?!off\b)\S+|auth_request\s+\S+)\s*;$", re.I)
root_re = re.compile(r"^root\s+[^;\s]+\s*;$", re.I)
ssl_cert_re = re.compile(r"^ssl_certificate\s+[^;\s]+\s*;$", re.I)
hsts_re = re.compile(r"^add_header\s+['\"]?Strict-Transport-Security['\"]?\s+", re.I)
csp_re = re.compile(r"^add_header\s+['\"]?Content-Security-Policy['\"]?\s+", re.I)
admin_loc_re = re.compile(r"^/(?:metrics|admin|actuator|swagger|pprof|debug)(?:/|$|\b)", re.I)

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

for tok in tokens:
    if tok == "}":
        if stack:
            frame = stack.pop()
            if frame["type"] == "location":
                if frame["has_stub_status"] and not frame["has_guard"]:
                    findings.append(("stub_status_exposed", frame["path"]))
                elif frame["is_admin_metrics"] and not frame["has_guard"]:
                    findings.append(("admin_metrics_exposed", frame["path"]))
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
            "is_admin_metrics": bool(admin_loc_re.match(path)),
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
        if guard_re.match(tok):
            cur_loc["has_guard"] = True

if has_root and not has_dotfile_deny:
    findings.append(("dotfiles_unblocked", "root configured without dotfile deny rule"))
if has_any_ssl and not has_hsts:
    findings.append(("missing_hsts", "TLS server configured without Strict-Transport-Security header"))
if has_any_ssl and not has_csp:
    findings.append(("missing_csp", "TLS server configured without Content-Security-Policy header"))

for code, detail in findings:
    print(f"{code}\t{detail}")
