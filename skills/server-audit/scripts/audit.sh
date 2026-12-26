#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=core.sh
source "$SCRIPT_DIR/core.sh"
# shellcheck source=helpers_py.sh
source "$SCRIPT_DIR/helpers_py.sh"
# shellcheck source=checks/databases.sh
source "$SCRIPT_DIR/checks/databases.sh"
# shellcheck source=checks/os_resources.sh
source "$SCRIPT_DIR/checks/os_resources.sh"
# shellcheck source=checks/accounts_cron.sh
source "$SCRIPT_DIR/checks/accounts_cron.sh"
# shellcheck source=checks/kernel_mac.sh
source "$SCRIPT_DIR/checks/kernel_mac.sh"
# shellcheck source=checks/vpn_firewall.sh
source "$SCRIPT_DIR/checks/vpn_firewall.sh"
# shellcheck source=checks/ssh.sh
source "$SCRIPT_DIR/checks/ssh.sh"
# shellcheck source=checks/network_proxy.sh
source "$SCRIPT_DIR/checks/network_proxy.sh"
# shellcheck source=checks/apps.sh
source "$SCRIPT_DIR/checks/apps.sh"
# shellcheck source=checks/containers_logging.sh
source "$SCRIPT_DIR/checks/containers_logging.sh"
# shellcheck source=report.sh
source "$SCRIPT_DIR/report.sh"

parse_cli_args "$@"
run_audit_main
