import argparse
import datetime
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

BACKUP_TOOLS = (
    "restic", "borg", "kopia", "barman", "wal-g", "duplicity", "rclone",
    "rsnapshot", "pgbackrest", "mariabackup", "xtrabackup", "btrfs", "zfs", "velero",
)
BACKUP_NAME_RE = re.compile(r"(backup|restic|borg|kopia|barman|wal-g|pgbackrest|duplicity|rclone|rsnapshot)", re.I)
SECRET_TRACKED_RE = re.compile(r"(?:^|/)(?:\.env(?:\.[^/]+)?|id_rsa|id_ed25519|id_ecdsa|.*\.(?:key|pem|p12|pfx))$", re.I)
CONFIG_KEY_NAME_RE = re.compile(r"(?:\.conf|\.cfg|\.ya?ml|\.json|\.env|\.key|\.pem|dump|backup|sql)", re.I)


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def rpath(root, abs_path):
    return os.path.join(root, abs_path.lstrip("/"))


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


def parse_iso_dt(val):
    if not val or str(val).lower() in ("unknown", "none", ""):
        return None
    s = str(val).strip().replace("Z", "+00:00")
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except ValueError:
        pass
    try:
        return datetime.datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def find_git_root(path):
    cur = os.path.dirname(path) if os.path.isfile(path) else path
    seen = set()
    while cur and cur not in seen:
        seen.add(cur)
        if os.path.isdir(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return ""


def verify_backup_archive(archive_path, add_finding):
    # Extract strictly into a temporary 0700 directory, check structure & metadata only,
    # NEVER print file contents, and delete the temp copy unconditionally.
    tmp_dir = None
    try:
        tmp_dir = tempfile.mkdtemp(prefix="sa_restore_verify_")
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        low = archive_path.lower()
        file_count = 0
        non_empty = 0
        config_or_key_hits = 0

        if low.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            with tarfile.open(archive_path, "r:*") as tf:
                members = tf.getmembers()
                for m in members[:5000]:
                    name = m.name
                    if name.startswith("/") or ".." in name.split("/") or os.path.isabs(name):
                        add_finding(
                            "FAIL",
                            "backup.archive_verify_failed",
                            "backups",
                            archive_path,
                            f"Backup archive contains unsafe traversal path entry and was rejected: {archive_path}",
                            recommendation="Inspect backup creation tooling and recreate the archive without absolute or '..' paths",
                        )
                        return {"verified": False, "reason": "unsafe_path"}
                    if m.issym() or m.islnk():
                        continue
                    dest = os.path.realpath(os.path.join(tmp_dir, name))
                    if not dest.startswith(os.path.realpath(tmp_dir) + os.sep) and dest != os.path.realpath(tmp_dir):
                        add_finding(
                            "FAIL",
                            "backup.archive_verify_failed",
                            "backups",
                            archive_path,
                            f"Backup archive member escapes temp extraction root: {archive_path}",
                        )
                        return {"verified": False, "reason": "path_escape"}
                    if m.isfile():
                        file_count += 1
                        if m.size > 0:
                            non_empty += 1
                        if CONFIG_KEY_NAME_RE.search(os.path.basename(name)):
                            config_or_key_hits += 1
                        f_in = tf.extractfile(m)
                        if f_in is not None:
                            out_p = os.path.join(tmp_dir, f"entry_{file_count}")
                            with open(out_p, "wb") as f_out:
                                shutil.copyfileobj(f_in, f_out, length=65536)
        elif low.endswith(".zip"):
            with zipfile.ZipFile(archive_path, "r") as zf:
                bad = zf.testzip()
                if bad is not None:
                    add_finding(
                        "FAIL",
                        "backup.archive_verify_failed",
                        "backups",
                        archive_path,
                        f"Backup ZIP archive failed integrity CRC check on an entry: {archive_path}",
                    )
                    return {"verified": False, "reason": "crc_error"}
                for zi in zf.infolist()[:5000]:
                    name = zi.filename
                    if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
                        add_finding(
                            "FAIL",
                            "backup.archive_verify_failed",
                            "backups",
                            archive_path,
                            f"Backup ZIP archive contains unsafe traversal path entry: {archive_path}",
                        )
                        return {"verified": False, "reason": "unsafe_path"}
                    if not zi.is_dir():
                        file_count += 1
                        if zi.file_size > 0:
                            non_empty += 1
                        if CONFIG_KEY_NAME_RE.search(os.path.basename(name)):
                            config_or_key_hits += 1
                        out_p = os.path.join(tmp_dir, f"entry_{file_count}")
                        with zf.open(zi, "r") as f_in, open(out_p, "wb") as f_out:
                            shutil.copyfileobj(f_in, f_out, length=65536)
        else:
            add_finding(
                "WARN",
                "backup.archive_verify_unsupported",
                "backups",
                archive_path,
                f"Unsupported backup archive format for isolated restore verification: {archive_path}",
                recommendation="Use .tar, .tar.gz, .tgz, .tar.xz, or .zip for built-in verification",
            )
            return {"verified": False, "reason": "unsupported_format"}

        if file_count == 0 or non_empty == 0:
            add_finding(
                "FAIL",
                "backup.archive_verify_failed",
                "backups",
                archive_path,
                f"Backup archive is empty or contains no non-empty files (files={file_count}): {archive_path}",
            )
            return {"verified": False, "reason": "empty_archive", "files": file_count}

        add_finding(
            "PASS",
            "backup.archive_verify_passed",
            "backups",
            archive_path,
            f"Isolated backup archive restore test passed (files={file_count}, non_empty={non_empty}, config_or_key_entries={config_or_key_hits}; temp dir deleted, no contents printed)",
            approval_required=False,
        )
        return {
            "verified": True,
            "files": file_count,
            "non_empty": non_empty,
            "config_or_key_entries": config_or_key_hits,
            "temp_cleaned": True,
        }
    except Exception as e:
        add_finding(
            "FAIL",
            "backup.archive_verify_failed",
            "backups",
            archive_path,
            f"Isolated backup archive verification failed ({type(e).__name__}): {archive_path}",
            recommendation="Verify archive integrity and encryption/compression format",
        )
        return {"verified": False, "reason": type(e).__name__}
    finally:
        if tmp_dir and os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Backup evidence, rollback readiness, and operational recoverability checks.")
    parser.add_argument("--root", default="/", help="Root filesystem prefix (for fixture testing).")
    parser.add_argument("--backup-evidence", default="", help="Optional backup evidence JSON path.")
    parser.add_argument("--verify-backup-archive", default="", help="Optional archive path for isolated restore test.")
    args = parser.parse_args()

    root = args.root or "/"
    ev_path = args.backup_evidence or os.environ.get("SA_BACKUP_EVIDENCE", "")
    arch_path = args.verify_backup_archive or os.environ.get("SA_VERIFY_BACKUP_ARCHIVE", "")

    raw_in = sys.stdin.read().strip()
    try:
        inventory = json.loads(raw_in) if raw_in else {}
    except ValueError:
        inventory = {}

    evidence = {}
    if ev_path and os.path.isfile(ev_path) and os.access(ev_path, os.R_OK):
        try:
            loaded = json.loads(read_text(ev_path, 65536))
            if isinstance(loaded, dict):
                evidence = loaded
        except ValueError:
            evidence = {}

    findings = []
    partial_coverage = []

    def add_finding(level, fid, category, target, message, evidence_txt="", risk="", recommendation="", fixability="manual", approval_required=True):
        findings.append({
            "level": level,
            "id": fid,
            "category": category,
            "target": target,
            "message": message,
            "evidence": evidence_txt,
            "risk": risk,
            "recommendation": recommendation,
            "fixability": fixability,
            "approval_required": bool(approval_required),
        })

    def add_partial(area, reason, detail=""):
        partial_coverage.append({"area": area, "reason": reason, "detail": detail})

    services = inventory.get("services") or []
    container_images = inventory.get("container_images") or []
    deploy_defs = inventory.get("deployment_definitions") or []

    # Identify stateful services generically
    stateful_services = []
    for s in services:
        if not isinstance(s, dict):
            continue
        cat = s.get("category", "")
        inst = s.get("installation_source", "")
        is_stateful = False
        if cat == "database_datastore":
            is_stateful = True
        elif inst == "container":
            mounts = (s.get("container") or {}).get("mounts") or []
            if any(isinstance(m, dict) and m.get("rw") for m in mounts):
                is_stateful = True
        elif (s.get("backup") or {}).get("relevance") == "high":
            is_stateful = True
        if is_stateful:
            stateful_services.append(s)

    # P2: Backup tools, schedules, target type, encryption, retention, age
    found_tools = []
    if root == "/":
        for t in BACKUP_TOOLS:
            if shutil.which(t):
                found_tools.append(t)

    cron_backup_hits = []
    for cpat in ("/etc/crontab",):
        fp = rpath(root, cpat)
        if os.path.isfile(fp) and os.access(fp, os.R_OK):
            txt = read_text(fp, 65536)
            if BACKUP_NAME_RE.search(txt):
                cron_backup_hits.append(cpat)
    for cdir in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly"):
        dp = rpath(root, cdir)
        if os.path.isdir(dp) and os.access(dp, os.R_OK):
            for fn in sorted(os.listdir(dp)):
                fp = os.path.join(dp, fn)
                if not os.path.isfile(fp) or not os.access(fp, os.R_OK):
                    continue
                if BACKUP_NAME_RE.search(fn) or BACKUP_NAME_RE.search(read_text(fp, 16384)):
                    cron_backup_hits.append(f"{cdir}/{fn}")

    backup_schedules = []
    for sc in (inventory.get("schedules") or []):
        if isinstance(sc, dict) and BACKUP_NAME_RE.search(f"{sc.get('name', '')} {sc.get('target', '')}"):
            backup_schedules.append(sc.get("name", "unknown"))

    # Local staging directory freshness (distinct from authoritative remote snapshot age)
    local_staging_age_hours = None
    local_staging_path = ""
    for sd_rel in ("/var/backups", "/backup"):
        sd = rpath(root, sd_rel)
        if os.path.isdir(sd) and os.access(sd, os.R_OK):
            newest_mtime = None
            try:
                for fn in os.listdir(sd):
                    fp = os.path.join(sd, fn)
                    if os.path.isfile(fp):
                        mt = os.stat(fp).st_mtime
                        if newest_mtime is None or mt > newest_mtime:
                            newest_mtime = mt
            except OSError:
                pass
            if newest_mtime is not None:
                age_h = max(0.0, (time.time() - newest_mtime) / 3600.0)
                if local_staging_age_hours is None or age_h < local_staging_age_hours:
                    local_staging_age_hours = round(age_h, 1)
                    local_staging_path = sd_rel

    # Check backup staging disk space (P11)
    for sd_rel in ("/var/backups", "/backup"):
        sd = rpath(root, sd_rel)
        if os.path.isdir(sd) and hasattr(os, "statvfs"):
            try:
                sv = os.statvfs(sd)
                total = sv.f_blocks * sv.f_frsize
                avail = sv.f_bavail * sv.f_frsize
                if total > 0:
                    free_pct = (avail * 100.0) / total
                    avail_gib = avail / (1024 ** 3)
                    if free_pct < 15.0 or avail_gib < 1.0:
                        add_finding(
                            "WARN",
                            "resources.backup_staging_low_space",
                            "resources",
                            sd_rel,
                            f"Backup staging directory {sd_rel} is low on free space ({avail_gib:.1f} GiB free, {free_pct:.1f}%)",
                            recommendation="Expand backup staging volume or adjust retention before backups fail",
                        )
            except OSError:
                pass

    now_dt = datetime.datetime.now(datetime.timezone.utc)
    remote_age_str = "unknown"
    remote_verified = bool(evidence.get("remote_verified", False))
    last_snap_dt = parse_iso_dt(evidence.get("last_successful_snapshot_at"))
    snap_loc_type = str(evidence.get("snapshot_location_type") or "unknown")
    if last_snap_dt is not None:
        age_h = max(0.0, (now_dt - last_snap_dt).total_seconds() / 3600.0)
        if snap_loc_type == "remote" or remote_verified:
            remote_age_str = f"{age_h:.1f}h"
        if age_h > 48.0:
            add_finding(
                "WARN",
                "backup.snapshot_stale",
                "backups",
                "backups",
                f"Latest attested backup snapshot is {age_h:.1f} hours old (>48h)",
                recommendation="Investigate backup schedule failures and confirm recent snapshot completion",
            )
    else:
        add_finding(
            "WARN" if stateful_services else "INFO",
            "backup.age_unknown",
            "backups",
            "backups",
            "Authoritative remote backup snapshot age is unknown (local staging archive presence alone does not prove remote backup freshness)",
            recommendation="Verify remote snapshot freshness and optionally attest it via --backup-evidence <path>",
            approval_required=False,
        )

    last_rt_at = str(evidence.get("last_restore_test_at") or "unknown")
    last_rt_res = str(evidence.get("last_restore_test_result") or "unknown").lower()
    rt_dt = parse_iso_dt(last_rt_at)
    if last_rt_res == "failed":
        add_finding(
            "FAIL",
            "backup.restore_test_failed",
            "backups",
            "backups",
            f"Last attested backup restore test FAILED (date={last_rt_at})",
            recommendation="Investigate and resolve backup restore failure before relying on backups for recovery",
        )
    elif last_rt_res in ("passed", "pass", "ok") and rt_dt is not None:
        rt_age_days = max(0, (now_dt - rt_dt).days)
        if rt_age_days > 90:
            add_finding(
                "WARN",
                "backup.restore_test_stale",
                "backups",
                "backups",
                f"Last attested backup restore test is {rt_age_days} days old (>90 days; date={last_rt_at})",
                recommendation="Perform an isolated restore test to confirm recovery still works",
            )
    else:
        add_finding(
            "WARN" if stateful_services else "INFO",
            "backup.restore_test_unknown",
            "backups",
            "backups",
            "Last backup restore-test date and result are unknown",
            recommendation="Run an isolated restore test in a temporary location (or pass --verify-backup-archive <path>) and record the result",
            approval_required=False,
        )

    archive_verify_meta = None
    if arch_path and os.path.isfile(arch_path):
        archive_verify_meta = verify_backup_archive(arch_path, add_finding)

    # P4: Rollback readiness across all discovered stateful services and containers
    repo_image_counts = {}
    for im in container_images:
        if isinstance(im, dict):
            repo = im.get("repository", "")
            if repo and repo != "<none>":
                repo_image_counts[repo] = repo_image_counts.get(repo, 0) + 1

    unpinned_count = 0
    missing_hc_count = 0
    missing_pre_snap_count = 0
    auto_update_stateful = []

    pre_snap_verified = bool(evidence.get("pre_update_snapshots_verified", False))
    rollback_tested = bool(evidence.get("rollback_tested", False))

    for s in services:
        if not isinstance(s, dict):
            continue
        sid = s.get("id", "unknown")
        if s.get("installation_source") == "container":
            ct = s.get("container") or {}
            img_ref = str(ct.get("image") or "")
            img_tail = img_ref.split("/")[-1]
            repo = img_ref.split("@")[0].rsplit(":", 1)[0] if ":" in img_tail else img_ref.split("@")[0]
            has_digest = "@sha256:" in img_ref
            is_floating = img_ref and not has_digest and (":" not in img_tail or img_tail.endswith((":latest", ":stable", ":main", ":edge")))
            labels = ct.get("oci_labels") or {}
            is_auto = bool(labels.get("io.containers.autoupdate")) or ("auto_update" in str((s.get("update_mechanism") or {}).get("mechanism", "")))
            is_stateful = s in stateful_services

            if is_floating:
                unpinned_count += 1
                add_finding(
                    "WARN",
                    "rollback.container_unpinned_tag",
                    "rollback",
                    sid,
                    f"Container {ct.get('name', sid)} uses floating/unpinned image tag ({img_ref}); rollback to exact version is unreliable",
                    recommendation="Pin image by explicit version tag and preferably immutable @sha256 digest",
                )
            elif img_ref and not has_digest:
                add_finding(
                    "INFO",
                    "rollback.container_tag_no_digest",
                    "rollback",
                    sid,
                    f"Container {ct.get('name', sid)} pins version tag without @sha256 digest ({img_ref})",
                    recommendation="Add immutable @sha256 digest alongside version tag for reproducible rollbacks",
                    approval_required=False,
                )

            if container_images and repo and repo_image_counts.get(repo, 0) <= 1:
                add_finding(
                    "WARN" if is_auto else "INFO",
                    "rollback.no_previous_image_retained",
                    "rollback",
                    sid,
                    f"Only {repo_image_counts.get(repo, 0)} local image retained for {repo}; no previous image available for instant rollback",
                    recommendation="Retain the previous known-good image version before updating",
                    approval_required=False,
                )

            hc = ct.get("healthcheck") or {}
            if s.get("state") == "running" and not hc.get("configured") and (is_stateful or (s.get("network") or {}).get("exposure") == "public"):
                missing_hc_count += 1
                add_finding(
                    "WARN",
                    "rollback.no_healthcheck",
                    "rollback",
                    sid,
                    f"Running container {ct.get('name', sid)} has no healthcheck configured for pre/post-update verification",
                    recommendation="Define a container healthcheck so failed updates can be detected before accepting traffic",
                )

            if is_auto and is_stateful:
                auto_update_stateful.append(sid)
                if not pre_snap_verified:
                    add_finding(
                        "WARN",
                        "rollback.auto_update_stateful_risk",
                        "rollback",
                        sid,
                        f"Stateful container {ct.get('name', sid)} has automatic updates enabled without verified pre-update data snapshot and failure-data preservation",
                        recommendation="Snapshot stateful data before auto-updating, preserve failed version logs/data for diagnosis, and verify tested rollback",
                    )

    if stateful_services and not pre_snap_verified:
        missing_pre_snap_count = len(stateful_services)
        add_finding(
            "WARN" if auto_update_stateful else "INFO",
            "rollback.missing_pre_update_snapshot",
            "rollback",
            "stateful_services",
            f"Pre-update verified data snapshots are not attested for {len(stateful_services)} discovered stateful service(s)",
            recommendation="Create and verify a pre-update backup/snapshot before restarting stateful services on a new version",
            approval_required=False,
        )
    if stateful_services and not evidence.get("snapshot_verified", False) and last_snap_dt is not None:
        add_finding(
            "INFO",
            "rollback.unverified_snapshot",
            "rollback",
            "stateful_services",
            "Snapshot exists in backup evidence, but automated pre-update snapshot verification is unconfirmed",
            approval_required=False,
        )
    if stateful_services and not pre_snap_verified and not any(v > 1 for v in repo_image_counts.values()):
        add_finding(
            "WARN",
            "rollback.missing_rollback_artifact",
            "rollback",
            "stateful_services",
            "Stateful service(s) lack both retained previous container image and attested pre-update data snapshot",
            recommendation="Retain previous release artifacts and create verified data snapshots before updates",
        )
    if stateful_services and not rollback_tested:
        add_finding(
            "INFO",
            "rollback.untested_restore_path",
            "rollback",
            "stateful_services",
            "Rollback and restore path for stateful services has not been attested as tested",
            recommendation="Test rolling back both application artifact and pre-update data snapshot in staging without overwriting production data",
            approval_required=False,
        )

    # Check VCS tracking for deployment definitions and /etc (P4 + P11)
    git_roots_checked = set()
    untracked_defs = []
    etc_is_git = os.path.isdir(rpath(root, "/etc/.git"))
    for dd in deploy_defs:
        if not isinstance(dd, dict):
            continue
        dp = dd.get("path", "")
        if not dp:
            continue
        gr = find_git_root(dp)
        if not gr:
            untracked_defs.append(dp)
        elif gr not in git_roots_checked and shutil.which("git"):
            git_roots_checked.add(gr)
            rc_g, ls_out = run_cmd(["git", "-C", gr, "ls-files"], timeout=5)
            if rc_g == 0:
                tracked_secrets = [
                    ln.strip() for ln in ls_out.splitlines()
                    if ln.strip() and SECRET_TRACKED_RE.search(ln.strip())
                    and not ln.strip().endswith((".example", ".sample", ".template"))
                ]
                if tracked_secrets:
                    add_finding(
                        "FAIL",
                        "ops.vcs_tracks_secret_file",
                        "ops",
                        gr,
                        f"Version-controlled deployment repo tracks secret-like filename(s): {', '.join(tracked_secrets[:8])}",
                        risk="Committed secrets or private keys risk permanent exposure in Git history",
                        recommendation="Remove secret files from Git tracking, rotate exposed credentials, and ignore them in .gitignore",
                    )
    if deploy_defs and untracked_defs and not etc_is_git:
        add_finding(
            "INFO",
            "rollback.deploy_def_not_version_controlled",
            "rollback",
            "deployment_definitions",
            f"{len(untracked_defs)} deployment definition(s) do not appear to be inside a Git repository (reproducibility unverified)",
            recommendation="Store non-secret deployment definitions and host configuration in version control",
            approval_required=False,
        )

    # Auto-update timer alert path check
    for sc in (inventory.get("schedules") or []):
        if isinstance(sc, dict) and sc.get("type") == "systemd_timer" and re.search(r"(auto-update|unattended)", sc.get("name", ""), re.I):
            svc_name = sc.get("target") or sc.get("name", "").replace(".timer", ".service")
            for udir in ("/etc/systemd/system", "/usr/lib/systemd/system"):
                up = rpath(root, f"{udir}/{svc_name}")
                if os.path.isfile(up) and os.access(up, os.R_OK):
                    utxt = read_text(up, 16384)
                    if not re.search(r"^\s*OnFailure\s*=", utxt, re.M):
                        add_finding(
                            "INFO",
                            "rollback.auto_update_no_alert_path",
                            "rollback",
                            svc_name,
                            f"Automatic update service {svc_name} lacks an OnFailure= alert handler",
                            recommendation="Configure OnFailure= notification so failed automatic updates alert an operator",
                            approval_required=False,
                        )
                    break

    # P11: Deletion protection / immutability / separate creds / runbooks / break-glass
    if not (evidence.get("immutability_enabled") or evidence.get("deletion_protection") or evidence.get("separate_credentials")):
        add_finding(
            "INFO",
            "ops.backup_deletion_protection_unverified",
            "ops",
            "backups",
            "Backup deletion protection, immutability/object-lock, and separate backup credentials are unverified (compromised host could potentially delete backups)",
            recommendation="Use append-only/immutable remote repositories with separate credentials and record status in --backup-evidence",
            approval_required=False,
        )
    if not evidence.get("recovery_runbooks"):
        add_finding(
            "INFO",
            "ops.recovery_runbooks_unverified",
            "ops",
            "readiness",
            "Recovery objectives (RPO/RTO) and runbooks for whole-VM loss, service restore, secret rotation, VPN/SSH revocation, provider-rule changes, and alert-recipient changes are unverified",
            approval_required=False,
        )
    if not evidence.get("break_glass_verified") and not evidence.get("revocation_reviewed_at"):
        add_finding(
            "INFO",
            "ops.break_glass_revocation_unverified",
            "ops",
            "readiness",
            "Break-glass access existence (without exposing credentials) and former admin/device/key/token revocation review are unverified",
            approval_required=False,
        )

    backup_cov = "verified" if (last_snap_dt is not None and rt_dt is not None and last_rt_res in ("passed", "pass", "ok")) else "partial"
    rollback_cov = "verified" if (stateful_services and pre_snap_verified and rollback_tested and unpinned_count == 0) else ("partial" if services else "unverified")

    print(json.dumps({
        "findings": findings,
        "partial_coverage": partial_coverage,
        "coverage": {
            "backups": backup_cov,
            "rollback": rollback_cov,
        },
        "meta": {
            "backup_evidence": {
                "tools": sorted(set(found_tools)),
                "schedules": sorted(set(backup_schedules + cron_backup_hits))[:20],
                "remote_snapshot_age": remote_age_str,
                "local_staging_age": f"{local_staging_age_hours}h" if local_staging_age_hours is not None else "unknown",
                "local_staging_path": local_staging_path or "unknown",
                "snapshot_location_type": snap_loc_type,
                "last_restore_test_at": last_rt_at,
                "last_restore_test_result": last_rt_res,
                "archive_verification": archive_verify_meta,
            },
            "rollback_readiness": {
                "stateful_services_count": len(stateful_services),
                "unpinned_containers": unpinned_count,
                "missing_healthchecks": missing_hc_count,
                "missing_pre_update_snapshots": missing_pre_snap_count,
                "auto_update_stateful_count": len(auto_update_stateful),
                "untracked_deploy_defs": len(untracked_defs),
            },
        },
    }))


if __name__ == "__main__":
    main()
