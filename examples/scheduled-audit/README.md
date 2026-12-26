# Optional Scheduled Audit Examples

Scheduling is strictly optional. Never install these units automatically or without operator approval. Never run `--fix` from a scheduler.

## Included examples

- `server-audit-daily.service` / `server-audit-daily.timer`: daily lightweight read-only audit with `--state-file` and `--changes-only`.
- `server-audit-weekly.service` / `server-audit-weekly.timer`: weekly full read-only audit with `--check-cves --check-kev-epss --check-upstream`.
- `server-audit-alert.sh`: example alert handler invoked on unit failure or non-zero exit codes (`1` FAIL, `2` error, `3` new WARN, `4` partial coverage).

## Permissions and state safety

Create the state and report directories with restrictive permissions before enabling timers:

```bash
sudo install -d -m 0700 -o root -g root /var/lib/server-audit /var/log/server-audit
```

`audit.sh` writes `--state-file`, `--json-out`, and `--markdown-out` atomically with mode `0600`.

## Installing (operator-approved only)

```bash
sudo install -m 0644 server-audit-daily.service server-audit-daily.timer /etc/systemd/system/
sudo install -m 0644 server-audit-weekly.service server-audit-weekly.timer /etc/systemd/system/
sudo install -m 0750 server-audit-alert.sh /usr/local/sbin/server-audit-alert.sh
sudo systemctl daemon-reload
sudo systemctl enable --now server-audit-daily.timer server-audit-weekly.timer
```

## Scheduler failure detection

Both service units configure `OnFailure=server-audit-alert@%n.service`. Pair this with an external dead-man switch / heartbeat check (for example alerting if `/var/lib/server-audit/last-success` is older than 36 hours for daily or 10 days for weekly) so silent scheduler failures are caught.

## Cron equivalent (if systemd timers are not used)

```cron
15 3 * * * root umask 077 && /usr/local/sbin/audit.sh --state-file /var/lib/server-audit/state.json --changes-only --json-out /var/log/server-audit/daily.json; rc=$?; [ "$rc" -ne 0 ] && /usr/local/sbin/server-audit-alert.sh "daily" "$rc"
30 4 * * 0 root umask 077 && /usr/local/sbin/audit.sh --check-cves --check-kev-epss --check-upstream --state-file /var/lib/server-audit/state.json --changes-only --json-out /var/log/server-audit/weekly.json; rc=$?; [ "$rc" -ne 0 ] && /usr/local/sbin/server-audit-alert.sh "weekly" "$rc"
```
