import os, re, sys

BOOL_TRUE = {"true", "1", "yes", "on"}
RULES = {
    "APP_DEBUG": BOOL_TRUE,
    "DEBUG": BOOL_TRUE,
    "FLASK_DEBUG": BOOL_TRUE,
    "NODE_ENV": {"development", "dev"},
    "APP_ENV": {"local", "dev", "development"},
    "RAILS_ENV": {"development"},
}

paths = sys.argv[1:] if len(sys.argv) > 1 else [ln.strip() for ln in sys.stdin if ln.strip()]

def clean_val(raw):
    raw = raw.strip()
    if not raw:
        return ""
    if raw[0] in ("\"", "'"):
        q = raw[0]
        end = raw.find(q, 1)
        return raw[1:end].strip() if end != -1 else raw[1:].strip()
    if "#" in raw:
        raw = raw.split("#", 1)[0]
    return raw.strip()

for p in paths:
    if not os.path.isfile(p) or not os.access(p, os.R_OK):
        continue
    try:
        with open(p, "rb") as f:
            txt = f.read(65536).decode("utf-8", "ignore")
    except OSError:
        continue
    hits = []
    seen = set()
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[7:].strip()
        if "=" not in s:
            continue
        key, val = s.split("=", 1)
        key = key.strip()
        if key not in RULES:
            continue
        nval = clean_val(val).lower()
        if nval in RULES[key] and key not in seen:
            seen.add(key)
            hits.append(f"{key}={nval}")
    if hits:
        print(p + "\t" + ",".join(hits))
