#!/bin/bash
set -euo pipefail

# Example alert handler for scheduled server-audit runs.
# Customize delivery (mail, syslog, webhook) with operator approval.
# Never include secrets or raw report contents in alert subjects/messages.

JOB_NAME="${1:-server-audit}"
EXIT_CODE="${2:-unknown}"

case "$EXIT_CODE" in
    0)
        exit 0
        ;;
    1)
        REASON="FAIL findings (critical/high or exploited CVE) detected"
        ;;
    2)
        REASON="Audit runtime or scheduler error"
        ;;
    3)
        REASON="New/changed WARN findings detected"
        ;;
    4)
        REASON="Partial audit coverage detected (no FAIL findings)"
        ;;
    *)
        REASON="Scheduled audit unit failed (check journalctl -u ${JOB_NAME})"
        ;;
esac

logger -t server-audit-alert "job=${JOB_NAME} exit=${EXIT_CODE} reason=${REASON}"

# Optional mail delivery example (uncomment and configure operator address):
# printf 'server-audit alert: job=%s exit=%s\n%s\n' "$JOB_NAME" "$EXIT_CODE" "$REASON" | mail -s "server-audit alert (${JOB_NAME}, exit ${EXIT_CODE})" ops@example.invalid
