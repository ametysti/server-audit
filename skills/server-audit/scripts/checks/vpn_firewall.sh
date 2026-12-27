parse_wg_preshared_keys() {
    # Reads `wg show <if> preshared-keys` on stdin.
    # Strictly outputs ONLY counts: total<TAB>with_psk<TAB>without_psk.
    # NEVER prints peer public keys or PSK values.
    awk '
        BEGIN { total=0; with_psk=0; without_psk=0 }
        NF >= 2 {
            total++
            if ($2 == "(none)" || $2 == "none" || $2 == "") {
                without_psk++
            } else {
                with_psk++
            }
        }
        END { printf "%d\t%d\t%d\n", total, with_psk, without_psk }
    '
}

check_metadata_fw_rules() {
    # Inspects firewall rules text for OUTPUT/FORWARD drops targeting cloud metadata endpoints.
    # Args: backend rules_text
    local backend="${1:-unknown}"
    local rules="${2:-}"
    local ipv4_blocked="false" ipv6_blocked="false" ali_blocked="false" fwd_blocked="false"

    case "$backend" in
        nftables)
            local nft_out="" nft_fwd=""
            nft_out="$(awk '
                BEGIN { d=0; in_ch=0; ch_d=0 }
                {
                    if (!in_ch && $0 ~ /hook[ \t]+output([ \t]|$)/) {
                        in_ch=1
                        ch_d=(d > 0 ? d : 1)
                    }
                    if (in_ch) print $0
                    t=$0; o=gsub(/\{/, "", t); c=gsub(/\}/, "", t); d += o - c
                    if (in_ch && d < ch_d) { in_ch=0 }
                    if (d < 0) d=0
                }
            ' <<< "$rules")"
            nft_fwd="$(awk '
                BEGIN { d=0; in_ch=0; ch_d=0 }
                {
                    if (!in_ch && $0 ~ /hook[ \t]+forward([ \t]|$)/) {
                        in_ch=1
                        ch_d=(d > 0 ? d : 1)
                    }
                    if (in_ch) print $0
                    t=$0; o=gsub(/\{/, "", t); c=gsub(/\}/, "", t); d += o - c
                    if (in_ch && d < ch_d) { in_ch=0 }
                    if (d < 0) d=0
                }
            ' <<< "$rules")"
            local scope="${nft_out}"$'\n'"${nft_fwd}"
            if grep -qE '(169\.254\.169\.254|169\.254\.42\.42|169\.254\.0\.0/16).*\b(drop|reject)\b' <<< "$scope"; then
                ipv4_blocked="true"
            fi
            if grep -qiE 'fd00:ec2::254.*\b(drop|reject)\b' <<< "$scope"; then
                ipv6_blocked="true"
            fi
            if grep -qE '100\.100\.100\.200.*\b(drop|reject)\b' <<< "$scope"; then
                ali_blocked="true"
            fi
            if grep -qE '(169\.254\.169\.254|169\.254\.42\.42|169\.254\.0\.0/16|fd00:ec2::254|100\.100\.100\.200).*\b(drop|reject)\b' <<< "$nft_fwd"; then
                fwd_blocked="true"
            fi
            ;;
        iptables)
            local ipt_scope="" ipt_fwd=""
            ipt_scope="$(grep -E '^-A (OUTPUT|FORWARD|DOCKER-USER) .*-j (DROP|REJECT)' <<< "$rules" || true)"
            ipt_fwd="$(grep -E '^-A (FORWARD|DOCKER-USER) .*-j (DROP|REJECT)' <<< "$rules" || true)"
            if grep -qE -- '-d (169\.254\.169\.254(/32)?|169\.254\.42\.42(/32)?|169\.254\.0\.0/16)\b' <<< "$ipt_scope"; then
                ipv4_blocked="true"
            fi
            if grep -qiE -- '-d fd00:ec2::254(/128)?\b' <<< "$ipt_scope"; then
                ipv6_blocked="true"
            fi
            if grep -qE -- '-d 100\.100\.100\.200(/32)?\b' <<< "$ipt_scope"; then
                ali_blocked="true"
            fi
            if grep -qE -- '-d (169\.254\.169\.254(/32)?|169\.254\.42\.42(/32)?|169\.254\.0\.0/16|fd00:ec2::254(/128)?|100\.100\.100\.200(/32)?)\b' <<< "$ipt_fwd"; then
                fwd_blocked="true"
            fi
            ;;
        ufw)
            local ufw_out=""
            ufw_out="$(grep -iE 'OUT.*(DENY|REJECT)' <<< "$rules" || true)"
            if grep -qE '169\.254\.169\.254|169\.254\.42\.42|169\.254\.0\.0/16' <<< "$ufw_out"; then
                ipv4_blocked="true"
            fi
            if grep -qiE 'fd00:ec2::254' <<< "$ufw_out"; then
                ipv6_blocked="true"
            fi
            if grep -qE '100\.100\.100\.200' <<< "$ufw_out"; then
                ali_blocked="true"
            fi
            ;;
    esac

    printf 'ipv4_blocked=%s;ipv6_blocked=%s;ali_blocked=%s;forward_blocked=%s' \
        "$ipv4_blocked" "$ipv6_blocked" "$ali_blocked" "$fwd_blocked"
}

run_vpn_firewall_checks() {
    # VPN, intrusion prevention, and firewall (evaluated before OpenSSH so SSH_TAILSCALE_ONLY is accurate)
    set_category "vpn"
    HAS_TAILSCALE="false"
    HAS_VPN="false"
    if command -v tailscale >/dev/null 2>&1; then
        HAS_TAILSCALE="true"
        HAS_VPN="true"
        TS_VER_RAW="$(tailscale version 2>/dev/null || true)"
        TS_CLI_VER=""
        TS_DAEMON_VER=""
        while IFS= read -r _ts_line; do
            [[ -z "$_ts_line" ]] && continue
            if [[ -z "$TS_CLI_VER" ]]; then
                TS_CLI_VER="$_ts_line"
            elif [[ "$_ts_line" =~ [Dd]aemon[[:space:]]+[Vv]ersion:[[:space:]]*([^[:space:]]+) ]]; then
                TS_DAEMON_VER="${BASH_REMATCH[1]}"
            fi
        done <<< "$TS_VER_RAW"
        TS_CHECK_VER="${TS_DAEMON_VER:-$TS_CLI_VER}"

        TS_ACTIVE="false"
        if command -v systemctl >/dev/null 2>&1 || command -v rc-service >/dev/null 2>&1; then
            svc_is_active tailscaled && TS_ACTIVE="true"
        elif command -v pgrep >/dev/null 2>&1 && pgrep -x tailscaled >/dev/null 2>&1; then
            TS_ACTIVE="true"
        fi

        TS_STATUS_OK="false"
        TS_BACKEND_STATE=""
        TS_ACTIVE_PEERS=0
        TS_PQ_PEERS=0
        TS_CLASSICAL_PEERS=0
        if [[ "$TS_ACTIVE" == "true" ]]; then
            TS_STATUS_JSON="$(tailscale status --json 2>/dev/null || true)"
            if [[ "$HAS_PYTHON3" == "true" && -n "$TS_STATUS_JSON" ]]; then
                TS_PARSE_OUT="$(printf '%s\n' "$TS_STATUS_JSON" | run_py_module tailscale_parse.py 2>/dev/null || true)"
                if [[ -n "$TS_PARSE_OUT" ]]; then
                    IFS=$'\t' read -r _ts_jver _ts_jstate _ts_jact _ts_jpq _ts_jcl <<< "$TS_PARSE_OUT"
                    [[ -n "${_ts_jver:-}" ]] && TS_CHECK_VER="$_ts_jver"
                    TS_BACKEND_STATE="${_ts_jstate:-}"
                    TS_ACTIVE_PEERS="${_ts_jact:-0}"
                    TS_PQ_PEERS="${_ts_jpq:-0}"
                    TS_CLASSICAL_PEERS="${_ts_jcl:-0}"
                    TS_STATUS_OK="true"
                fi
            fi
            if [[ "$TS_STATUS_OK" != "true" ]] || [[ "$TS_ACTIVE_PEERS" -gt 0 && "$TS_PQ_PEERS" -eq 0 ]]; then
                TS_STATUS_VERBOSE="$(tailscale status --verbose 2>/dev/null || true)"
                if [[ "$HAS_PYTHON3" == "true" && -n "$TS_STATUS_JSON" && -n "$TS_STATUS_VERBOSE" ]]; then
                    TS_PARSE_OUT="$(printf '%s\n@@SA_TS_VERBOSE@@\n%s\n' "$TS_STATUS_JSON" "$TS_STATUS_VERBOSE" | run_py_module tailscale_parse.py 2>/dev/null || true)"
                    if [[ -n "$TS_PARSE_OUT" ]]; then
                        IFS=$'\t' read -r _ts_jver _ts_jstate _ts_jact _ts_jpq _ts_jcl <<< "$TS_PARSE_OUT"
                        [[ -n "${_ts_jver:-}" ]] && TS_CHECK_VER="$_ts_jver"
                        TS_BACKEND_STATE="${_ts_jstate:-}"
                        TS_ACTIVE_PEERS="${_ts_jact:-0}"
                        TS_PQ_PEERS="${_ts_jpq:-0}"
                        TS_CLASSICAL_PEERS="${_ts_jcl:-0}"
                        TS_STATUS_OK="true"
                    fi
                elif [[ "$TS_STATUS_OK" != "true" && -n "$TS_STATUS_VERBOSE" ]]; then
                    while IFS= read -r _ts_vline; do
                        [[ "$_ts_vline" == *"active;"* ]] || continue
                        TS_ACTIVE_PEERS=$((TS_ACTIVE_PEERS + 1))
                        if [[ "${_ts_vline,,}" == *"hybrid-pq"* ]]; then
                            TS_PQ_PEERS=$((TS_PQ_PEERS + 1))
                        else
                            TS_CLASSICAL_PEERS=$((TS_CLASSICAL_PEERS + 1))
                        fi
                    done <<< "$TS_STATUS_VERBOSE"
                    TS_STATUS_OK="true"
                fi
            fi
        fi

        info "Tailscale: ${TS_CHECK_VER:-unknown}"
        if [[ "$TS_ACTIVE" == "true" ]]; then
            pass "tailscaled is active"
        else
            warn "tailscaled is not active"
        fi

        if [[ -z "$TS_CHECK_VER" || "$TS_CHECK_VER" == "unknown" ]]; then
            info "Could not determine Tailscale version to verify hybrid-pq (1.106+) support" "vpn.tailscale.pq_unknown" "tailscale"
        elif ! is_tailscale_pq_capable "$TS_CHECK_VER"; then
            warn "Tailscale ${TS_CHECK_VER} lacks native post-quantum key exchange (requires 1.106+ for ML-KEM-768 + X25519 hybrid-pq)" "vpn.tailscale.pq_unsupported" "tailscale" "Upgrade Tailscale to 1.106+ on this host and peers for native hybrid-pq tunnels" "manual" "true"
        elif [[ "$TS_ACTIVE" != "true" ]]; then
            info "Tailscale ${TS_CHECK_VER} supports native hybrid-pq (ML-KEM-768 + X25519), but tailscaled is not active" "vpn.tailscale.pq_inactive" "tailscale"
        elif [[ "$TS_STATUS_OK" != "true" ]]; then
            pass "Tailscale ${TS_CHECK_VER} supports native hybrid-pq (ML-KEM-768 + X25519)" "vpn.tailscale.pq_capable" "tailscale"
            info "Could not inspect live Tailscale peer status for hybrid-pq negotiation (verify with: tailscale status --verbose)"
            record_partial "vpn" "tailscale_status_unavailable" "Unable to read tailscale status to verify live hybrid-pq peer handshakes"
        elif [[ -n "$TS_BACKEND_STATE" && "$TS_BACKEND_STATE" != "Running" ]]; then
            info "Tailscale ${TS_CHECK_VER} supports native hybrid-pq (ML-KEM-768 + X25519), but backend state is ${TS_BACKEND_STATE}" "vpn.tailscale.pq_not_running" "tailscale"
        elif [[ "$TS_ACTIVE_PEERS" -eq 0 ]]; then
            pass "Tailscale ${TS_CHECK_VER} supports native hybrid-pq (ML-KEM-768 + X25519); no active peer tunnels at audit time" "vpn.tailscale.pq_capable_idle" "tailscale"
        elif [[ "$TS_CLASSICAL_PEERS" -eq 0 && "$TS_PQ_PEERS" -gt 0 ]]; then
            pass "Tailscale ${TS_CHECK_VER} uses hybrid-pq (ML-KEM-768 + X25519) on all ${TS_PQ_PEERS}/${TS_ACTIVE_PEERS} active peer tunnel(s)" "vpn.tailscale.pq_active" "tailscale"
        else
            warn "Tailscale ${TS_CHECK_VER} has ${TS_CLASSICAL_PEERS}/${TS_ACTIVE_PEERS} active peer tunnel(s) falling back to classical WireGuard (${TS_PQ_PEERS} hybrid-pq)" "vpn.tailscale.pq_fallback" "tailscale" "Upgrade remaining peers to Tailscale 1.106+ so all active tunnels negotiate ML-KEM-768 + X25519 hybrid-pq" "manual" "true"
        fi

        if [[ -f /etc/default/tailscaled ]] && grep -q '^TS_SSH_DISABLE_FORWARDING=1$' /etc/default/tailscaled; then
            pass "TS_SSH_DISABLE_FORWARDING=1 set"
        elif [[ "$DO_FIX" == "true" ]]; then
            mkdir -p /etc/default
            if [[ ! -f /etc/default/tailscaled ]]; then
                printf 'PORT="41641"\nFLAGS=""\nTS_SSH_DISABLE_FORWARDING=1\n' > /etc/default/tailscaled
            else
                printf '\nTS_SSH_DISABLE_FORWARDING=1\n' >> /etc/default/tailscaled
            fi
            chmod 0644 /etc/default/tailscaled
            systemctl restart tailscaled 2>/dev/null || true
            pass "Enabled TS_SSH_DISABLE_FORWARDING=1 and restarted tailscaled"
        else
            warn "TS_SSH_DISABLE_FORWARDING=1 missing from /etc/default/tailscaled"
        fi
    fi

    SA_WG_SUMMARY=""
    WG_TOTAL_IFACES=0
    WG_TOTAL_PEERS=0
    WG_PSK_PEERS=0
    WG_NOPSK_PEERS=0
    HAS_ROSENPASS="false"
    if command -v rosenpass >/dev/null 2>&1 || command -v rp >/dev/null 2>&1 || [[ -d /etc/rosenpass ]]; then
        if svc_is_active rosenpass || (command -v pgrep >/dev/null 2>&1 && pgrep -x rosenpass >/dev/null 2>&1); then
            HAS_ROSENPASS="true"
            pass "Rosenpass daemon active (rotates WireGuard PSKs for PQ forward secrecy)" "vpn.rosenpass.active" "rosenpass"
        else
            info "Rosenpass installed/configured but daemon is not active" "vpn.rosenpass.inactive" "rosenpass"
        fi
    fi

    if command -v wg >/dev/null 2>&1; then
        WG_IFACES="$(wg show interfaces 2>/dev/null || true)"
        if [[ -n "$WG_IFACES" ]]; then
            HAS_VPN="true"
            info "WireGuard active interface(s): $WG_IFACES"
            for _wgi in $WG_IFACES; do
                WG_TOTAL_IFACES=$((WG_TOTAL_IFACES + 1))
                if [[ "$IS_ROOT" == "true" ]]; then
                    _wg_counts="$(wg show "$_wgi" preshared-keys 2>/dev/null | parse_wg_preshared_keys || true)"
                    if [[ -n "$_wg_counts" ]]; then
                        IFS=$'\t' read -r _wt _wp _wn <<< "$_wg_counts"
                        WG_TOTAL_PEERS=$((WG_TOTAL_PEERS + ${_wt:-0}))
                        WG_PSK_PEERS=$((WG_PSK_PEERS + ${_wp:-0}))
                        WG_NOPSK_PEERS=$((WG_NOPSK_PEERS + ${_wn:-0}))
                    fi
                fi
            done
            if [[ "$IS_ROOT" != "true" ]]; then
                record_skipped "wireguard_psk" "requires root privileges"
                record_partial "vpn" "requires_root" "wg show preshared-keys requires root"
            elif [[ "$WG_TOTAL_PEERS" -gt 0 && "$WG_NOPSK_PEERS" -eq 0 ]]; then
                if [[ "$HAS_ROSENPASS" == "true" ]]; then
                    pass "WireGuard configures PresharedKey on all ${WG_PSK_PEERS}/${WG_TOTAL_PEERS} peer(s) with Rosenpass rotation (HNDL-resistant + PQ forward secrecy)" "vpn.wireguard.psk_all_rotating" "wireguard"
                else
                    pass "WireGuard configures 256-bit PresharedKey on all ${WG_PSK_PEERS}/${WG_TOTAL_PEERS} peer(s) (provides HNDL resistance; static PSKs lack PQ forward secrecy compared to Rosenpass rotating PSKs)" "vpn.wireguard.psk_all" "wireguard"
                fi
            elif [[ "$WG_NOPSK_PEERS" -gt 0 ]]; then
                warn "WireGuard has ${WG_NOPSK_PEERS}/${WG_TOTAL_PEERS} peer(s) without PresharedKey (${WG_PSK_PEERS} with PSK); add 256-bit PSKs for HNDL resistance or Rosenpass for rotating PQ PSKs" "vpn.wireguard.psk_missing" "wireguard" "Configure WireGuard PresharedKey per peer or deploy Rosenpass for automated PQ PSK rotation" "manual" "true"
            else
                info "WireGuard interface(s) active with 0 configured peers" "vpn.wireguard.no_peers" "wireguard"
            fi
        fi
    fi
    SA_WG_SUMMARY="ifaces=${WG_TOTAL_IFACES};peers=${WG_TOTAL_PEERS};psk=${WG_PSK_PEERS};rosenpass=${HAS_ROSENPASS}"

    # NetBird (check Rosenpass / ML-KEM mode; never print peer names or IPs)
    if command -v netbird >/dev/null 2>&1 || [[ -f /etc/netbird/config.json ]]; then
        HAS_VPN="true"
        NB_VER="$(netbird version 2>/dev/null | head -n 1 || echo unknown)"
        info "NetBird: ${NB_VER}"
        NB_RP="unknown"
        if [[ -r /etc/netbird/config.json ]]; then
            _nb_cfg="$(cat /etc/netbird/config.json 2>/dev/null || true)"
            if grep -qiE '"RosenpassEnabled"[[:space:]]*:[[:space:]]*true' <<< "$_nb_cfg"; then
                NB_RP="true"
            elif grep -qiE '"RosenpassEnabled"[[:space:]]*:[[:space:]]*false' <<< "$_nb_cfg"; then
                NB_RP="false"
            fi
        fi
        if [[ "$NB_RP" == "true" ]]; then
            pass "NetBird Rosenpass/ML-KEM mode is enabled" "vpn.netbird.rosenpass_enabled" "netbird"
        elif [[ "$NB_RP" == "false" ]]; then
            warn "NetBird Rosenpass/ML-KEM mode is disabled (classical WireGuard only)" "vpn.netbird.rosenpass_disabled" "netbird" "Enable --enable-rosenpass in NetBird for PQ PSK rotation" "manual" "true"
        else
            info "NetBird Rosenpass/ML-KEM status could not be determined from /etc/netbird/config.json" "vpn.netbird.rosenpass_unknown" "netbird"
        fi
    fi

    # Headscale coordination server
    if command -v headscale >/dev/null 2>&1 || svc_is_active headscale; then
        HS_VER="$(headscale version 2>/dev/null | head -n 1 || echo unknown)"
        info "Headscale: ${HS_VER} (tunnel PQ depends on Tailscale 1.106+ client peers)" "vpn.headscale.present" "headscale"
    fi

    # OpenVPN
    if command -v openvpn >/dev/null 2>&1 || [[ -d /etc/openvpn/server ]]; then
        HAS_VPN="true"
        OVPN_VER_RAW="$(openvpn --version 2>/dev/null | head -n 3 || true)"
        OVPN_VER="$(head -n 1 <<< "$OVPN_VER_RAW" || echo unknown)"
        OVPN_OSSL="$(grep -oE 'OpenSSL [0-9]+\.[0-9]+\.[0-9]+' <<< "$OVPN_VER_RAW" | head -n 1 || echo "$OPENSSL_VER")"
        info "OpenVPN: ${OVPN_VER} (TLS: ${OVPN_OSSL:-unknown})"
        OVPN_CONFS=()
        for _oc in /etc/openvpn/*.conf /etc/openvpn/server/*.conf; do
            [[ -f "$_oc" && -r "$_oc" ]] && OVPN_CONFS+=("$_oc")
        done
        if [[ "${#OVPN_CONFS[@]}" -gt 0 ]]; then
            _ovpn_body="$(grep -hE -v '^[[:space:]]*(#|;|$)' "${OVPN_CONFS[@]}" 2>/dev/null || true)"
            if grep -qE '^[[:space:]]*tls-crypt-v2([[:space:]]|$)' <<< "$_ovpn_body"; then
                pass "OpenVPN configures tls-crypt-v2 (control-channel PQ-hardened obfuscation/auth)" "vpn.openvpn.tls_crypt_v2" "openvpn"
            elif grep -qE '^[[:space:]]*(tls-crypt|tls-auth)([[:space:]]|$)' <<< "$_ovpn_body"; then
                info "OpenVPN uses tls-crypt/tls-auth (consider tls-crypt-v2 for per-client wrapping)" "vpn.openvpn.tls_crypt" "openvpn"
            else
                warn "OpenVPN config lacks tls-crypt-v2 / tls-crypt / tls-auth" "vpn.openvpn.no_tls_crypt" "openvpn" "Enable tls-crypt-v2 to authenticate and obfuscate control channel packets" "manual" "true"
            fi
            if grep -qE '^[[:space:]]*tls-version-min[[:space:]]+1\.[01]\b' <<< "$_ovpn_body"; then
                fail "OpenVPN allows deprecated TLS 1.0/1.1 (tls-version-min)" "vpn.openvpn.legacy_tls" "openvpn" "Set tls-version-min 1.3 (or 1.2 minimum)" "manual" "true"
            elif is_openssl_35_plus "${OVPN_OSSL:-}"; then
                if grep -qE '^[[:space:]]*tls-version-min[[:space:]]+1\.3\b' <<< "$_ovpn_body"; then
                    pass "OpenVPN enforces TLS 1.3 with OpenSSL 3.5+ (ML-KEM capable)" "vpn.openvpn.tls13_pq" "openvpn"
                else
                    info "OpenVPN linked OpenSSL 3.5+ supports TLS 1.3 ML-KEM; verify tls-version-min and negotiated group" "vpn.openvpn.pq_verify" "openvpn"
                fi
            else
                info "OpenVPN TLS library lacks OpenSSL 3.5+ X25519MLKEM768 support" "vpn.openvpn.classical_tls" "openvpn"
            fi
        fi
    fi

    # strongSwan IKEv2 (RFC 9370 additional key exchange)
    if command -v swanctl >/dev/null 2>&1 || command -v ipsec >/dev/null 2>&1 || [[ -f /etc/swanctl/swanctl.conf || -f /etc/ipsec.conf ]]; then
        HAS_VPN="true"
        SSWAN_VER="$(swanctl --version 2>/dev/null | head -n 1 || ipsec --version 2>/dev/null | head -n 1 || echo unknown)"
        info "strongSwan: ${SSWAN_VER}"
        SSWAN_BODY=""
        for _sc in /etc/swanctl/swanctl.conf /etc/swanctl/conf.d/*.conf /etc/ipsec.conf; do
            [[ -f "$_sc" && -r "$_sc" ]] && SSWAN_BODY+="$(grep -vE '^[[:space:]]*(#|$)' "$_sc" 2>/dev/null || true)"$'\n'
        done
        if [[ -n "$SSWAN_BODY" ]]; then
            if grep -qiE 'ke[0-9]*_?mlkem|mlkem(512|768|1024)' <<< "$SSWAN_BODY"; then
                pass "strongSwan IKEv2 configures RFC 9370 additional key exchange with ML-KEM" "vpn.strongswan.rfc9370_mlkem" "strongswan"
            else
                info "strongSwan IKEv2 appears classical-only (no RFC 9370 ML-KEM additional key exchange configured)" "vpn.strongswan.classical_only" "strongswan"
            fi
        fi
    fi

    # Nebula / ZeroTier (classical-only INFO)
    if command -v nebula >/dev/null 2>&1 || svc_is_active nebula; then
        HAS_VPN="true"
        info "Nebula overlay detected (classical-only Noise/X25519 key exchange; no native PQ KEM)" "vpn.nebula.classical_only" "nebula"
    fi
    if command -v zerotier-cli >/dev/null 2>&1 || command -v zerotier-one >/dev/null 2>&1 || svc_is_active zerotier-one; then
        HAS_VPN="true"
        info "ZeroTier overlay detected (classical-only key exchange; no native PQ KEM)" "vpn.zerotier.classical_only" "zerotier"
    fi

    HAS_IPS="false"
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet fail2ban 2>/dev/null; then
            HAS_IPS="true"
            pass "fail2ban is active"
        elif systemctl is-active --quiet crowdsec 2>/dev/null; then
            HAS_IPS="true"
            pass "crowdsec is active"
        fi
    fi

    # Firewall auto-detection and conflict checks (read-only even with --fix)
    set_category "firewall"
    FW_DEFAULT_DROP="false"
    HAS_CDN_SETS="false"
    FW_CDN_RESTRICTED="false"
    FW_OPEN_WEB="false"
    FW_PUBLIC_SSH="false"
    FW_TS_SSH="false"
    IP6_ADDRS="$(ip -6 addr show scope global 2>/dev/null || true)"

    FW_SYS_UNITS=""
    if command -v systemctl >/dev/null 2>&1; then
        FW_SYS_UNITS="$(systemctl list-unit-files nftables.service iptables.service ip6tables.service netfilter-persistent.service 2>/dev/null || true)"
    fi

    FW_NFT_INSTALLED="false"
    FW_NFT_ENABLED="false"
    FW_NFT_ACTIVE="false"
    if command -v nft >/dev/null 2>&1; then
        if grep -qE '^nftables\.service[[:space:]]' <<< "$FW_SYS_UNITS" || [[ -f /etc/init.d/nftables || -f /etc/nftables.conf ]]; then
            FW_NFT_INSTALLED="true"
        fi
        svc_is_enabled nftables && FW_NFT_ENABLED="true"
        svc_is_active nftables && FW_NFT_ACTIVE="true"
    fi

    FW_UFW_INSTALLED="false"
    FW_UFW_ENABLED="false"
    FW_UFW_ACTIVE="false"
    if command -v ufw >/dev/null 2>&1; then
        FW_UFW_INSTALLED="true"
        svc_is_enabled ufw && FW_UFW_ENABLED="true"
        if [[ "$IS_ROOT" == "true" ]]; then
            UFW_PROBE_OUT="$(ufw status 2>/dev/null || true)"
            if grep -qi '^Status: active' <<< "$UFW_PROBE_OUT"; then
                FW_UFW_ACTIVE="true"
            fi
        elif svc_is_active ufw; then
            if [[ -r /etc/ufw/ufw.conf ]]; then
                UFW_CONF_RAW="$(cat /etc/ufw/ufw.conf 2>/dev/null || true)"
                if grep -qiE '^ENABLED=yes' <<< "$UFW_CONF_RAW"; then
                    FW_UFW_ACTIVE="true"
                fi
            else
                FW_UFW_ACTIVE="true"
            fi
        fi
    fi

    FW_FWD_INSTALLED="false"
    FW_FWD_ENABLED="false"
    FW_FWD_ACTIVE="false"
    if command -v firewall-cmd >/dev/null 2>&1; then
        FW_FWD_INSTALLED="true"
        svc_is_enabled firewalld && FW_FWD_ENABLED="true"
        svc_is_active firewalld && FW_FWD_ACTIVE="true"
    fi

    FW_IPT_INSTALLED="false"
    FW_IPT_ENABLED="false"
    FW_IPT_ACTIVE="false"
    FW_IPT_BACKEND="unknown"
    if command -v netfilter-persistent >/dev/null 2>&1 || [[ -f /usr/share/netfilter-persistent/plugins.d/15-ip4tables || -f /etc/init.d/iptables ]] || grep -qE '^(iptables|ip6tables|netfilter-persistent)\.service[[:space:]]' <<< "$FW_SYS_UNITS"; then
        FW_IPT_INSTALLED="true"
    fi
    if svc_is_enabled netfilter-persistent || svc_is_enabled iptables || svc_is_enabled ip6tables; then
        FW_IPT_ENABLED="true"
    fi
    if svc_is_active netfilter-persistent || svc_is_active iptables || svc_is_active ip6tables; then
        FW_IPT_ACTIVE="true"
    fi
    if command -v iptables >/dev/null 2>&1; then
        IPT_VER_RAW="$(iptables --version 2>/dev/null || true)"
        if grep -qi 'nf_tables' <<< "$IPT_VER_RAW"; then
            FW_IPT_BACKEND="nf_tables"
        elif grep -qi 'legacy' <<< "$IPT_VER_RAW"; then
            FW_IPT_BACKEND="legacy"
        fi
        if [[ "$IS_ROOT" == "true" && "$FW_NFT_ACTIVE" != "true" && "$FW_UFW_ACTIVE" != "true" && "$FW_FWD_ACTIVE" != "true" && "$FW_IPT_ACTIVE" != "true" ]]; then
            IPT_PROBE="$(iptables -S INPUT 2>/dev/null || true)"
            IP6T_PROBE="$(ip6tables -S INPUT 2>/dev/null || true)"
            if grep -qE '^-P INPUT (DROP|REJECT)|^-A INPUT ' <<< "$IPT_PROBE"$'\n'"$IP6T_PROBE"; then
                FW_IPT_ACTIVE="true"
            fi
        fi
    fi

    FW_OTHER_INSTALLED=()
    FW_OTHER_ENABLED=()
    FW_OTHER_ACTIVE=()
    for _fw_mgr in shorewall ferm csf firehol arno-iptables-firewall awall; do
        _fw_inst="false"
        _fw_en="false"
        _fw_act="false"
        if command -v "$_fw_mgr" >/dev/null 2>&1 || [[ "$_fw_mgr" == "csf" && -f /etc/csf/csf.conf ]]; then
            _fw_inst="true"
        fi
        if [[ "$_fw_inst" == "true" && "$_fw_mgr" != "awall" ]]; then
            if svc_is_enabled "$_fw_mgr" || ([[ "$_fw_mgr" == "shorewall" ]] && svc_is_enabled shorewall6); then
                _fw_en="true"
            fi
            if svc_is_active "$_fw_mgr" || ([[ "$_fw_mgr" == "shorewall" ]] && svc_is_active shorewall6); then
                _fw_act="true"
            fi
        fi
        [[ "$_fw_inst" == "true" ]] && FW_OTHER_INSTALLED+=("$_fw_mgr")
        [[ "$_fw_en" == "true" ]] && FW_OTHER_ENABLED+=("$_fw_mgr")
        [[ "$_fw_act" == "true" ]] && FW_OTHER_ACTIVE+=("$_fw_mgr")
    done

    FW_ACTIVE_LIST=()
    [[ "$FW_NFT_ACTIVE" == "true" ]] && FW_ACTIVE_LIST+=("nftables")
    [[ "$FW_UFW_ACTIVE" == "true" ]] && FW_ACTIVE_LIST+=("ufw")
    [[ "$FW_FWD_ACTIVE" == "true" ]] && FW_ACTIVE_LIST+=("firewalld")
    [[ "$FW_IPT_ACTIVE" == "true" ]] && FW_ACTIVE_LIST+=("iptables")
    for _fw_m in "${FW_OTHER_ACTIVE[@]}"; do
        FW_ACTIVE_LIST+=("$_fw_m")
    done

    FW_ENABLED_LIST=()
    [[ "$FW_NFT_ENABLED" == "true" ]] && FW_ENABLED_LIST+=("nftables")
    [[ "$FW_UFW_ENABLED" == "true" ]] && FW_ENABLED_LIST+=("ufw")
    [[ "$FW_FWD_ENABLED" == "true" ]] && FW_ENABLED_LIST+=("firewalld")
    [[ "$FW_IPT_ENABLED" == "true" ]] && FW_ENABLED_LIST+=("iptables")
    for _fw_m in "${FW_OTHER_ENABLED[@]}"; do
        FW_ENABLED_LIST+=("$_fw_m")
    done

    FW_PRIMARY="none"
    if [[ "${#FW_ACTIVE_LIST[@]}" -gt 0 ]]; then
        FW_PRIMARY="${FW_ACTIVE_LIST[0]}"
    fi

    FW_EXTRA_INSTALLED=()
    if [[ "$FW_NFT_INSTALLED" == "true" && "$FW_NFT_ACTIVE" != "true" ]]; then
        # firewalld depends on the nftables package with nftables.service disabled
        if ! [[ "$FW_FWD_ACTIVE" == "true" && "$FW_NFT_ENABLED" != "true" && "${#FW_ACTIVE_LIST[@]}" -eq 1 ]]; then
            FW_EXTRA_INSTALLED+=("nftables")
        fi
    fi
    [[ "$FW_UFW_INSTALLED" == "true" && "$FW_UFW_ACTIVE" != "true" ]] && FW_EXTRA_INSTALLED+=("ufw")
    [[ "$FW_FWD_INSTALLED" == "true" && "$FW_FWD_ACTIVE" != "true" ]] && FW_EXTRA_INSTALLED+=("firewalld")
    [[ "$FW_IPT_INSTALLED" == "true" && "$FW_IPT_ACTIVE" != "true" ]] && FW_EXTRA_INSTALLED+=("iptables")
    for _fw_m in "${FW_OTHER_INSTALLED[@]}"; do
        _fw_is_act="false"
        for _fw_a in "${FW_OTHER_ACTIVE[@]}"; do
            [[ "$_fw_m" == "$_fw_a" ]] && _fw_is_act="true"
        done
        [[ "$_fw_is_act" != "true" ]] && FW_EXTRA_INSTALLED+=("$_fw_m")
    done

    FW_LEGACY_CONFLICT="false"
    if [[ "${#FW_ACTIVE_LIST[@]}" -gt 1 ]]; then
        _fw_joined="${FW_ACTIVE_LIST[*]}"
        _fw_joined="${_fw_joined// /, }"
        fail "Multiple active firewall managers detected (${_fw_joined}); conflicting rulesets can drop or bypass traffic" "firewall.manager_conflict.active" "firewall" "Keep a single firewall manager (nftables recommended) and disable/remove the others" "manual" "true"
    fi
    if [[ "${#FW_ENABLED_LIST[@]}" -gt 1 ]]; then
        _fw_joined="${FW_ENABLED_LIST[*]}"
        _fw_joined="${_fw_joined// /, }"
        fail "Multiple firewall managers enabled at boot (${_fw_joined}); reboot may cause race conditions or flushed rules" "firewall.manager_conflict.enabled" "firewall" "Disable unused firewall services so only one starts at boot (nftables recommended)" "manual" "true"
    fi
    if [[ "$FW_NFT_ACTIVE" == "true" && "$IS_ROOT" == "true" ]]; then
        _leg_rules=""
        if command -v iptables-legacy >/dev/null 2>&1; then
            _leg_rules+="$(iptables-legacy -S 2>/dev/null || true)"$'\n'
        elif [[ "$FW_IPT_BACKEND" == "legacy" ]]; then
            _leg_rules+="$(iptables -S 2>/dev/null || true)"$'\n'
        fi
        if command -v ip6tables-legacy >/dev/null 2>&1; then
            _leg_rules+="$(ip6tables-legacy -S 2>/dev/null || true)"$'\n'
        elif command -v ip6tables >/dev/null 2>&1; then
            _ip6t_ver="$(ip6tables --version 2>/dev/null || true)"
            if grep -qi 'legacy' <<< "$_ip6t_ver"; then
                _leg_rules+="$(ip6tables -S 2>/dev/null || true)"$'\n'
            fi
        fi
        if grep -qE '^-P (INPUT|FORWARD|OUTPUT) (DROP|REJECT)$|^-A ' <<< "$_leg_rules"; then
            FW_LEGACY_CONFLICT="true"
            fail "Active iptables-legacy rules detected alongside nftables; packets traverse both legacy xtables and nftables hooks independently" "firewall.iptables_legacy_conflict" "firewall" "Migrate legacy iptables rules into nftables and flush/remove legacy iptables rules" "manual" "true"
        fi
    fi
    if [[ "${#FW_ACTIVE_LIST[@]}" -ge 1 && "${#FW_EXTRA_INSTALLED[@]}" -gt 0 ]]; then
        _fw_extra="${FW_EXTRA_INSTALLED[*]}"
        _fw_extra="${_fw_extra// /, }"
        warn "Additional firewall manager(s) installed alongside ${FW_PRIMARY} (${_fw_extra}); remove unused managers to prevent accidental conflicts" "firewall.manager_conflict.installed" "firewall" "Remove unused firewall manager packages and keep only ${FW_PRIMARY}" "manual" "true"
    fi
    if [[ "${#FW_ACTIVE_LIST[@]}" -eq 1 && "${#FW_ENABLED_LIST[@]}" -le 1 && "${#FW_EXTRA_INSTALLED[@]}" -eq 0 && "$FW_LEGACY_CONFLICT" != "true" ]]; then
        pass "Single firewall manager active (${FW_PRIMARY}); no conflicting firewall managers detected" "firewall.manager.single" "firewall"
    fi

    if [[ "$FW_NFT_ACTIVE" == "true" ]]; then
        pass "nftables service is active"
        if [[ "$IS_ROOT" != "true" ]]; then
            info "Skipping nft ruleset inspection (run as root to inspect nftables)"
            record_skipped "nftables_ruleset" "requires root privileges"
            record_partial "firewall" "requires_root" "nftables active but ruleset inspection requires root"
        else
            NFT_RULESET="$(nft list ruleset 2>/dev/null || true)"
            NFT_CDN_LIST="$(awk '
                BEGIN { d=0; in_set=0; has_el=0; sname="" }
                {
                    line=$0
                    if (d==0 && line ~ /^table[ \t]+/) { tbl_fam=$2; tbl_name=$3 }
                    else if (d==1 && line ~ /^[ \t]+set[ \t]+/) { in_set=1; has_el=0; sname=$2 }
                    if (in_set && line ~ /elements[ \t]*=[ \t]*\{/) { has_el=1 }
                    tmp=line; o=gsub(/\{/, "", tmp); c=gsub(/\}/, "", tmp); d += o - c
                    if (in_set && d<=1) {
                        if (tolower(sname) ~ /(cf|cloudflare|bunny|fastly|cloudfront|cdn|akamai)/) {
                            print tbl_fam, tbl_name, sname, has_el
                        }
                        in_set=0; has_el=0; sname=""
                    }
                    if (d<0) d=0
                }
            ' <<< "$NFT_RULESET" || true)"
            if [[ -n "$NFT_CDN_LIST" ]]; then
                local_fam="" local_tbl="" local_sname="" local_has_el=""
                while read -r local_fam local_tbl local_sname local_has_el; do
                    [[ -z "$local_sname" ]] && continue
                    HAS_CDN_SETS="true"
                    if [[ "$local_has_el" == "1" ]]; then
                        pass "nftables CDN set ${local_sname} is populated"
                    else
                        warn "nftables CDN set ${local_sname} is empty"
                    fi
                done <<< "$NFT_CDN_LIST"
            fi

            extract_nft_inet_fw_chain() {
                local target_chain="$1"
                awk -v ch="$target_chain" '
                    BEGIN { d=0; in_fw=0; in_ch=0 }
                    {
                        line=$0
                        if (d==0 && line ~ /^table[ \t]+inet[ \t]+firewall([ \t]|$)/) { in_fw=1 }
                        else if (d==0 && line ~ /^table[ \t]+/) { in_fw=0 }
                        if (in_fw && d==1 && line ~ ("^[ \t]+chain[ \t]+" ch "([ \t{]|$)")) { in_ch=1 }
                        if (in_ch) { print line }
                        tmp=line; o=gsub(/\{/, "", tmp); c=gsub(/\}/, "", tmp); d += o - c
                        if (in_ch && d<=1) { in_ch=0 }
                        if (d<0) d=0
                    }
                ' <<< "$NFT_RULESET"
            }

            NFT_IN="$(extract_nft_inet_fw_chain input)"
            NFT_WEB_SCOPE="$NFT_IN"
            if [[ -n "$NFT_IN" ]]; then
                if grep -q 'policy drop;' <<< "$NFT_IN"; then
                    FW_DEFAULT_DROP="true"
                    pass "nftables inet firewall input policy is drop"
                else
                    fail "nftables inet firewall input policy is not drop"
                fi
                if grep -q 'ct state invalid drop' <<< "$NFT_IN"; then
                    pass "nftables drops invalid conntrack state"
                else
                    warn "nftables missing 'ct state invalid drop'"
                fi
                if [[ "$HAS_TAILSCALE" == "true" ]]; then
                    if grep -qE 'iifname "tailscale0" accept$' <<< "$NFT_IN"; then
                        warn "nftables allows blanket traffic on tailscale0"
                    else
                        pass "nftables restricts tailscale0 traffic"
                    fi
                fi
                if grep -q 'inet6 ' <<< "$IP6_ADDRS"; then
                    if grep -q 'nd-neighbor-solicit' <<< "$NFT_IN"; then
                        pass "nftables includes IPv6 NDP rules"
                    else
                        warn "Global IPv6 present but nftables input chain lacks nd-neighbor-solicit"
                    fi
                fi
                NFT_FWD="$(extract_nft_inet_fw_chain forward)"
                if [[ -n "$NFT_FWD" ]]; then
                    if grep -q 'policy drop;' <<< "$NFT_FWD"; then
                        pass "nftables inet firewall forward policy is drop"
                    else
                        warn "nftables inet firewall forward policy is not drop"
                    fi
                else
                    info "nftables inet firewall forward chain not defined"
                fi
            else
                NFT_WEB_SCOPE="$NFT_RULESET"
                if grep -qE 'hook input .*policy drop;' <<< "$NFT_RULESET"; then
                    FW_DEFAULT_DROP="true"
                    pass "nftables has an input chain with policy drop"
                else
                    warn "nftables active but no input chain with policy drop found"
                fi
            fi

            # Check CDN-only HTTP/HTTPS ingress and SSH exposure
            while IFS= read -r rule_line; do
                [[ -z "$rule_line" ]] && continue
                grep -qE '\baccept\b' <<< "$rule_line" || continue
                if grep -qE 'tcp dport (\{[^}]*\b22\b|22\b)' <<< "$rule_line"; then
                    if grep -qE 'iif(name)? "tailscale0"' <<< "$rule_line"; then
                        FW_TS_SSH="true"
                    elif ! grep -qE 'iif(name)? "(lo|wg[0-9]*)"' <<< "$rule_line"; then
                        FW_PUBLIC_SSH="true"
                    fi
                fi
                grep -qE 'iif(name)? "(lo|tailscale0|wg[0-9]*)"' <<< "$rule_line" && continue
                if grep -qE 'tcp dport (\{[^}]*\b(80|443)\b|(80|443)\b)' <<< "$rule_line"; then
                    if grep -qE '(ip|ip6) saddr ' <<< "$rule_line"; then
                        FW_CDN_RESTRICTED="true"
                    else
                        FW_OPEN_WEB="true"
                    fi
                fi
            done <<< "$NFT_WEB_SCOPE"

            if [[ "$HAS_CDN_SETS" == "true" && "$FW_OPEN_WEB" == "true" ]]; then
                fail "CDN bypass in nftables: unrestricted port 80/443 accept rule exists alongside CDN sets"
            elif [[ "$HAS_CDN_SETS" == "true" && "$FW_CDN_RESTRICTED" == "true" && "$FW_OPEN_WEB" == "false" ]]; then
                pass "nftables restricts HTTP/HTTPS ingress strictly to source IP sets (no open 80/443 bypass)"
            fi
            if grep -q 'inet6 ' <<< "$IP6_ADDRS"; then
                if ! grep -qE 'table (inet|ip6) ' <<< "$NFT_RULESET" || ! awk '/^table (inet|ip6) /{in6=1} /^table ip /{in6=0} in6 && /hook input .*policy drop;/{found=1} END{exit(found?0:1)}' <<< "$NFT_RULESET"; then
                    fail "Global IPv6 present but nftables lacks an inet or ip6 input chain with policy drop (IPv6 traffic is unfiltered)" "firewall.nftables_ipv6_unfiltered" "firewall" "Use a dual-stack table inet firewall input chain with policy drop" "manual" "true"
                fi
            fi
        fi
    elif [[ "$FW_UFW_ACTIVE" == "true" ]]; then
        if [[ "$IS_ROOT" != "true" ]]; then
            info "ufw installed; run as root to inspect rules"
            record_skipped "ufw_rules" "requires root privileges"
            record_partial "firewall" "requires_root" "ufw active but rules inspection requires root"
        else
            UFW_OUT="$(ufw status verbose 2>/dev/null || true)"
            if grep -qi '^Status: active' <<< "$UFW_OUT"; then
                pass "ufw is active"
                if grep -qiE '^Default: (deny|reject) \(incoming\)' <<< "$UFW_OUT"; then
                    FW_DEFAULT_DROP="true"
                    pass "ufw defaults to deny/reject incoming"
                else
                    warn "ufw default incoming policy is not deny/reject"
                fi
                if grep -q 'inet6 ' <<< "$IP6_ADDRS" && [[ -r /etc/default/ufw ]] && grep -q '^IPV6=no' /etc/default/ufw; then
                    fail "Global IPv6 present but ufw has IPV6=no in /etc/default/ufw (IPv6 traffic is unfiltered)" "firewall.ufw_ipv6_disabled" "/etc/default/ufw" "Set IPV6=yes in /etc/default/ufw and reload ufw" "manual" "true"
                fi
                if grep -qiE '^22(/tcp)?[[:space:]]+ALLOW[[:space:]]+Anywhere' <<< "$UFW_OUT"; then
                    FW_PUBLIC_SSH="true"
                fi
            else
                warn "ufw service is running but ufw status is inactive"
            fi
        fi
    elif [[ "$FW_FWD_ACTIVE" == "true" ]]; then
        pass "firewalld is active"
        DEF_ZONE="$(firewall-cmd --get-default-zone 2>/dev/null || echo unknown)"
        info "firewalld default zone: $DEF_ZONE"
    elif [[ "$FW_IPT_ACTIVE" == "true" ]]; then
        info "iptables firewall active (backend: ${FW_IPT_BACKEND})"
        if [[ "$IS_ROOT" != "true" ]]; then
            info "Skipping iptables rule inspection (run as root to inspect iptables)"
            record_skipped "iptables_rules" "requires root privileges"
            record_partial "firewall" "requires_root" "iptables active but rules inspection requires root"
        else
            IPT_RULES="$(iptables -S 2>/dev/null || true)"
            IP6T_RULES=""
            if command -v ip6tables >/dev/null 2>&1; then
                IP6T_RULES="$(ip6tables -S 2>/dev/null || true)"
            fi
            if grep -qE '^-P INPUT (DROP|REJECT)$' <<< "$IPT_RULES"; then
                FW_DEFAULT_DROP="true"
                pass "iptables INPUT policy is DROP/REJECT"
            else
                warn "iptables INPUT policy is not DROP/REJECT"
            fi
            if [[ -n "$IP6T_RULES" ]] && grep -q 'inet6 ' <<< "$IP6_ADDRS"; then
                if grep -qE '^-P INPUT (DROP|REJECT)$' <<< "$IP6T_RULES"; then
                    pass "ip6tables INPUT policy is DROP/REJECT"
                else
                    warn "Global IPv6 present but ip6tables INPUT policy is not DROP/REJECT"
                fi
            fi
            while IFS= read -r ipt_line; do
                [[ -z "$ipt_line" ]] && continue
                grep -qE '^-A INPUT .* -j ACCEPT$' <<< "$ipt_line" || continue
                if grep -qE '(--dport[[:space:]]+22\b|--dports[[:space:]]+[^[:space:]]*\b22\b)' <<< "$ipt_line"; then
                    if grep -qE -- '-i[[:space:]]+tailscale0\b' <<< "$ipt_line"; then
                        FW_TS_SSH="true"
                    elif ! grep -qE -- '-i[[:space:]]+(lo|wg[0-9]*)\b' <<< "$ipt_line"; then
                        FW_PUBLIC_SSH="true"
                    fi
                fi
            done <<< "$IPT_RULES"$'\n'"$IP6T_RULES"
        fi
    elif [[ "${#FW_OTHER_ACTIVE[@]}" -gt 0 ]]; then
        info "Host firewall manager active: ${FW_PRIMARY} (ruleset inspection not implemented)"
    else
        warn "No active host firewall detected (nftables/ufw/firewalld/iptables); verify cloud security group rules"
    fi

    if [[ "$FW_PRIMARY" != "none" ]]; then
        if [[ -n "$PREFER_FIREWALL" ]]; then
            if [[ "$FW_PRIMARY" == "$PREFER_FIREWALL" ]]; then
                pass "Active host firewall matches preferred manager (${PREFER_FIREWALL})" "firewall.preference.matched" "firewall"
            else
                warn "Active host firewall (${FW_PRIMARY}) does not match preferred manager (${PREFER_FIREWALL})" "firewall.preference.mismatch" "firewall" "Migrate host firewall to ${PREFER_FIREWALL} or update --prefer-firewall" "manual" "true"
            fi
        else
            case "$FW_PRIMARY" in
                nftables)
                    pass "Using nftables as host firewall (recommended native netfilter backend)" "firewall.manager.preferred" "firewall"
                    ;;
                iptables)
                    if [[ "$FW_IPT_BACKEND" == "legacy" ]]; then
                        warn "Using legacy iptables (iptables-legacy); migrate to native nftables for atomic rulesets, sets, and unified IPv4/IPv6 filtering (or pass --prefer-firewall iptables)" "firewall.manager.legacy_iptables" "firewall" "Migrate to native nftables" "manual" "true"
                    else
                        info "Using iptables (nf_tables backend); native nftables is preferred for atomic updates and unified IPv4/IPv6 rules (pass --prefer-firewall iptables to suppress)" "firewall.manager.non_nftables" "firewall"
                    fi
                    ;;
                ufw|firewalld)
                    info "Using ${FW_PRIMARY}; native nftables is preferred for direct atomic rulesets without wrapper overhead (pass --prefer-firewall ${FW_PRIMARY} to match preference)" "firewall.manager.non_nftables" "firewall"
                    ;;
                *)
                    info "Using ${FW_PRIMARY}; native nftables is preferred for simpler, lower-overhead host firewalling" "firewall.manager.non_nftables" "firewall"
                    ;;
            esac
        fi
    fi

    SSH_TAILSCALE_ONLY="false"
    if [[ "$HAS_TAILSCALE" == "true" && "$FW_DEFAULT_DROP" == "true" && "$FW_PUBLIC_SSH" == "false" ]]; then
        SSH_TAILSCALE_ONLY="true"
    fi

    # Priority 11: Egress / outbound firewall policy (read-only; never treats normal traffic as suspicious)
    if [[ "$IS_ROOT" == "true" && "$FW_PRIMARY" != "none" ]]; then
        FW_EGRESS_RESTRICTED="false"
        if [[ "$FW_NFT_ACTIVE" == "true" && -n "${NFT_RULESET:-}" ]]; then
            if grep -qE 'hook output .*policy (drop|reject);' <<< "$NFT_RULESET"; then
                FW_EGRESS_RESTRICTED="true"
            fi
        elif [[ "$FW_UFW_ACTIVE" == "true" && -n "${UFW_OUT:-}" ]]; then
            if grep -qiE '^Default: (deny|reject) \(outgoing\)' <<< "$UFW_OUT"; then
                FW_EGRESS_RESTRICTED="true"
            fi
        elif [[ "$FW_IPT_ACTIVE" == "true" ]]; then
            IPT_OUT_POL="$(iptables -S OUTPUT 2>/dev/null || true)"
            if grep -qE '^-P OUTPUT (DROP|REJECT)$' <<< "$IPT_OUT_POL"; then
                FW_EGRESS_RESTRICTED="true"
            fi
        fi
        if [[ "$FW_EGRESS_RESTRICTED" == "true" ]]; then
            pass "Host firewall enforces default-deny/restricted egress policy" "firewall.egress_restricted" "firewall"
        else
            info "Host firewall allows unrestricted outbound egress by default (normal for package/DNS/NTP/backup traffic; restrict if high-sensitivity host)" "firewall.egress_unrestricted" "firewall"
        fi
    fi

    # Cloud metadata / SSRF egress firewall rule inspection (read-only)
    PROVIDER_VENDOR="unknown"
    PROVIDER_PRODUCT="unknown"
    if [[ -r /sys/class/dmi/id/sys_vendor ]]; then
        PROVIDER_VENDOR="$(head -n 1 /sys/class/dmi/id/sys_vendor 2>/dev/null | tr -d '\r\n' || echo unknown)"
    fi
    if [[ -r /sys/class/dmi/id/product_name ]]; then
        PROVIDER_PRODUCT="$(head -n 1 /sys/class/dmi/id/product_name 2>/dev/null | tr -d '\r\n' || echo unknown)"
    fi
    IS_CLOUD_HINT="false"
    if grep -qiE '(amazon|ec2|google|microsoft|azure|digitalocean|hetzner|scaleway|vultr|linode|akamai|oracle|alibaba|openstack|qemu|kvm)' <<< "${PROVIDER_VENDOR} ${PROVIDER_PRODUCT}"; then
        IS_CLOUD_HINT="true"
    fi
    HAS_CONTAINER_RT="false"
    if (command -v docker >/dev/null 2>&1 && svc_is_active docker) || (command -v podman >/dev/null 2>&1); then
        HAS_CONTAINER_RT="true"
    fi
    if [[ "$IS_ROOT" == "true" && "$FW_PRIMARY" != "none" ]]; then
        META_FW_RES=""
        if [[ "$FW_NFT_ACTIVE" == "true" && -n "${NFT_RULESET:-}" ]]; then
            META_FW_RES="$(check_metadata_fw_rules nftables "$NFT_RULESET")"
        elif [[ "$FW_IPT_ACTIVE" == "true" ]]; then
            META_FW_RES="$(check_metadata_fw_rules iptables "${IPT_RULES:-}"$'\n'"${IP6T_RULES:-}")"
        elif [[ "$FW_UFW_ACTIVE" == "true" && -n "${UFW_OUT:-}" ]]; then
            META_FW_RES="$(check_metadata_fw_rules ufw "$UFW_OUT")"
        fi
        if [[ -n "$META_FW_RES" ]]; then
            if grep -q 'ipv4_blocked=true' <<< "$META_FW_RES"; then
                pass "Host firewall blocks egress to cloud metadata endpoint 169.254.169.254 (${META_FW_RES})" "firewall.metadata_egress_blocked" "firewall"
            elif [[ "${FW_EGRESS_RESTRICTED:-false}" == "true" ]]; then
                pass "Host firewall default-deny egress policy restricts cloud metadata endpoints" "firewall.metadata_egress_blocked" "firewall"
            elif [[ "$IS_CLOUD_HINT" == "true" || "$HAS_CONTAINER_RT" == "true" ]]; then
                warn "No host firewall OUTPUT/FORWARD block for cloud metadata endpoints (169.254.169.254, 169.254.42.42, fd00:ec2::254, 100.100.100.200); containers and local apps may reach instance metadata (vendor_hint=${PROVIDER_VENDOR})" "firewall.metadata_egress_unblocked" "firewall" "Add OUTPUT/FORWARD drop rules for 169.254.169.254, 169.254.42.42, fd00:ec2::254, and 100.100.100.200 for untrusted app/container users (or enforce IMDSv2 hop-limit=1)" "manual" "true"
            else
                info "No host firewall OUTPUT/FORWARD block for cloud metadata endpoints (169.254.169.254, 169.254.42.42, fd00:ec2::254, 100.100.100.200)" "firewall.metadata_egress_unblocked" "firewall"
            fi
        fi
    fi

    # Priority 7: Provider boundary verification (always unverified without approved provider API)
    info "Provider/cloud boundary firewall rules are unverified without approved provider API access (vendor_hint=${PROVIDER_VENDOR}); review manual checklist" "firewall.provider_boundary_unverified" "provider_boundary"
    if [[ "$FW_PRIMARY" == "none" ]]; then
        record_partial "provider_boundary" "unverified_no_host_firewall" "No active host firewall and provider security groups cannot be verified without API access"
    fi
    PROVIDER_BOUNDARY_JSON='{"findings":[],"partial_coverage":[],"coverage":{"provider_boundary":"unverified"},"meta":{"checklist":["Confirm provider firewall/security group default inbound policy is deny/drop","Verify SSH source ranges match operator VPN/bastion only (no unintended 0.0.0.0/0 or ::/0)","Verify HTTP/HTTPS 80/443 source ranges match CDN/LB ranges when origin is fronted","Confirm outbound/egress rules and stateless vs stateful behavior (ephemeral return ports)","Review provider firewall change audit log and alert on drift","Confirm provider API keys are never stored on the host or in audit reports"]}}'
}
