#!/bin/sh
# net-down.sh — undo scripts/net-up.sh for one instance. Idempotent: missing pieces are fine.
#
# USAGE
#   scripts/net-down.sh <id> [--bridge NAME] [--tap NAME] [--subnet CIDR] [--share-port N] [--nat]
set -eu
[ $# -ge 1 ] || { echo "usage: net-down.sh <id> [--bridge ..] [--tap ..] [--subnet ..] [--nat]" >&2; exit 1; }
ID="$1"; shift
BRIDGE="br-ee${ID}"
TAP="ee${ID}tap"
if printf '%s' "$ID" | grep -qE '^[0-9]+$'; then OCT=$(( ID % 250 + 1 )); else OCT=$(( $(printf '%s' "$ID" | cksum | awk '{print $1}') % 250 + 1 )); fi
SUBNET="172.30.${OCT}.0/24"
DO_NAT=0
while [ $# -gt 0 ]; do
    case "$1" in
        --bridge) BRIDGE="$2"; shift 2;;
        --tap) TAP="$2"; shift 2;;
        --subnet) SUBNET="$2"; shift 2;;
        --share-port) shift 2;;
        --nat) DO_NAT=1; shift;;
        *) shift;;
    esac
done
NET_BASE="${SUBNET%/*}"; MASK="${SUBNET#*/}"

# dnsmasq
if [ -f "/tmp/ee-dnsmasq-${ID}.pid" ]; then
    kill "$(cat "/tmp/ee-dnsmasq-${ID}.pid")" 2>/dev/null || true
    rm -f "/tmp/ee-dnsmasq-${ID}.pid" "/tmp/ee-dnsmasq-${ID}.conf"
fi

# NAT rules (best-effort removal)
if [ "$DO_NAT" = 1 ] && command -v iptables >/dev/null 2>&1; then
    UPSTREAM="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    [ -n "$UPSTREAM" ] && iptables -t nat -D POSTROUTING -s "$NET_BASE/$MASK" -o "$UPSTREAM" -j MASQUERADE 2>/dev/null || true
    iptables -D FORWARD -i "$BRIDGE" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -o "$BRIDGE" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
fi

# tap then bridge (delete bridge after its slaves)
ip link del "$TAP" 2>/dev/null || true
ip link del "$BRIDGE" 2>/dev/null || true
echo "== net-down: id=$ID ($BRIDGE / $TAP) removed"
