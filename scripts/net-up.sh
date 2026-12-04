#!/bin/sh
# net-up.sh — bring up the host side of an easyemu guest's network (real TAP).
#
# THE MODEL (qemu `-netdev tap` / easyvm `internal/net`): a Linux bridge owns the host IP and all
# services (DHCP/DNS/NAT); a TAP is attached to it; easyemu opens that TAP (Net.up=true) and passes
# raw Ethernet frames. This script creates the bridge + tap + dnsmasq + NAT and prints the values to
# put in the guest's config. `net-down.sh` undoes it.
#
# ARCHITECTURE NOTE — DENSITY MODE A vs B:
#   A (default, one instance per netns/container): every VM may use the same bridge/tap/subnet names
#     because a netns isolates them. Pick a free instance number and go.
#   B (many VMs sharing ONE host netns): every claim below (bridge, tap, subnet, DHCP range, share
#     port) MUST be unique per instance. Pass distinct values per instance; nothing here is hardcoded
#     except the defaults.
#
# USAGE
#   scripts/net-up.sh <id> [opts...]
#     <id>              small integer/slug identifying this instance (0, 1, "a3", ...)
#   Options (defaults in parens):
#     --bridge NAME     (br-ee<id>)          host bridge name
#     --tap NAME        (ee<id>tap)          TAP name (must match Net.tap in the guest config)
#     --subnet CIDR     (172.30.<id>.0/24)   guest subnet   [B: unique per instance]
#     --host-ip IP      (first host in subnet, e.g. 172.30.<id>.1)
#     --dhcp-start IP   (subnet .100)
#     --dhcp-end IP     (subnet .150)
#     --share-port N    (8080)               HTTP share port [B: unique per instance]
#     --share-dir DIR   ($HOME/shared)       directory served under /shared/
#     --dnsmasq          run dnsmasq for DHCP/DNS (default: yes; --no-dnsmasq to skip)
#     --nat              set up iptables MASQUERADE for outbound (default: no; needs a real uplink)
#     --dry-run          print the commands without running them
#
# After it succeeds it prints a TOML [net]/[share] block to paste into the guest config.
set -eu

die() { echo "net-up: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing '$1' (install $2)"; }
run() { if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi; }

[ $# -ge 1 ] || die "usage: net-up.sh <id> [--bridge ..] [--tap ..] [--subnet ..] ..."
ID="$1"; shift

BRIDGE="br-ee${ID}"
TAP="ee${ID}tap"
# Derive the subnet's third octet from a numeric id (0-254); fall back to a hash for slugs.
if printf '%s' "$ID" | grep -qE '^[0-9]+$'; then
    OCT=$(( ID % 250 + 1 ))
else
    OCT=$(( $(printf '%s' "$ID" | cksum | awk '{print $1}') % 250 + 1 ))
fi
SUBNET="172.30.${OCT}.0/24"
HOST_IP="172.30.${OCT}.1"
DHCP_START=""   # derived from HOST_IP after parsing unless --dhcp-start given
DHCP_END=""     # derived from HOST_IP after parsing unless --dhcp-end given
SHARE_PORT=8080
SHARE_DIR="${HOME:-/root}/shared"
RUN_DNSMASQ=1
DO_NAT=0
DRY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --bridge) BRIDGE="$2"; shift 2;;
        --tap) TAP="$2"; shift 2;;
        --subnet) SUBNET="$2"; shift 2;;
        --host-ip) HOST_IP="$2"; shift 2;;
        --dhcp-start) DHCP_START="$2"; shift 2;;
        --dhcp-end) DHCP_END="$2"; shift 2;;
        --share-port) SHARE_PORT="$2"; shift 2;;
        --share-dir) SHARE_DIR="$2"; shift 2;;
        --dnsmasq) RUN_DNSMASQ=1; shift;;
        --no-dnsmasq) RUN_DNSMASQ=0; shift;;
        --nat) DO_NAT=1; shift;;
        --dry-run) DRY=1; shift;;
        *) die "unknown option $1";;
    esac
done
# Derive the DHCP pool from the (possibly overridden) host IP's /24 base if not set explicitly.
HOST_PREFIX="${HOST_IP%.*}"          # e.g. 172.30.0  or 172.30.8
[ -n "$DHCP_START" ] || DHCP_START="${HOST_PREFIX}.100"
[ -n "$DHCP_END" ]   || DHCP_END="${HOST_PREFIX}.150"

[ "$DRY" = 1 ] || need ip iproute2

# Strip the /NN from the subnet to get the network base for dnsmasq options.
NET_BASE="${SUBNET%/*}"
MASK="${SUBNET#*/}"
# dnsmasq's dhcp-range wants a DOTTED netmask, not a prefix length.
case "$MASK" in
  8) DOTTED_MASK=255.0.0.0;;
  16) DOTTED_MASK=255.255.0.0;;
  24) DOTTED_MASK=255.255.255.0;;
  25) DOTTED_MASK=255.255.255.128;;
  26) DOTTED_MASK=255.255.255.192;;
  27) DOTTED_MASK=255.255.255.224;;
  28) DOTTED_MASK=255.255.255.240;;
  *) DOTTED_MASK=255.255.255.0; echo "net-up: WARNING: prefix /$MASK, assuming 255.255.255.0 for DHCP" >&2;;
esac

# Capability check first (loud, names the missing bit) — same idea as easyvm's Preflight.
if [ "$DRY" != 1 ]; then
    [ -e /dev/net/tun ] || die "/dev/net/tun missing — run the container/dev shell with --device /dev/net/tun"
    # Creating a bridge needs CAP_NET_ADMIN; a probe bridge is the honest test (CapEff lies).
    PROBE="ee-probe-$$"
    if ! ip link add dev "$PROBE" type bridge 2>/dev/null; then
        die "cannot create a bridge — need CAP_NET_ADMIN (--cap-add NET_ADMIN)"
    fi
    ip link del "$PROBE" 2>/dev/null || true
fi

echo "== net-up: id=$ID bridge=$BRIDGE tap=$TAP subnet=$SUBNET host=$HOST_IP share=:$SHARE_PORT"

# 1. Bridge (idempotent): create if missing, bring up, assign host IP.
if [ "$DRY" = 1 ] || ! ip link show "$BRIDGE" >/dev/null 2>&1; then
    run ip link add dev "$BRIDGE" type bridge
fi
run ip link set "$BRIDGE" up
if [ "$DRY" = 1 ] || ! ip addr show dev "$BRIDGE" | grep -q "inet ${HOST_IP}/"; then
    run ip addr add "${HOST_IP}/${MASK}" dev "$BRIDGE"
fi

# 2. TAP (idempotent): create owned by us, attach to the bridge, up. TUNSETIFF in easyemu will just
#    attach to this persistent interface.
if [ "$DRY" = 1 ] || ! ip link show "$TAP" >/dev/null 2>&1; then
    run ip tuntap add dev "$TAP" mode tap user "$(id -u)"
fi
run ip link set "$TAP" master "$BRIDGE"
run ip link set "$TAP" up

# 3. DHCP/DNS for the guest (dnsmasq on the bridge only). Isolated per bridge via bind-dynamic.
if [ "$RUN_DNSMASQ" = 1 ]; then
    if ! command -v dnsmasq >/dev/null 2>&1; then
        echo "net-up: WARNING: dnsmasq not installed; guest will need a static IP (skip with --no-dnsmasq)" >&2
    else
        CONF="/tmp/ee-dnsmasq-${ID}.conf"
        LOG="/tmp/ee-dnsmasq-${ID}.log"
        if [ "$DRY" = 1 ]; then echo "+ write $CONF (dnsmasq for $BRIDGE $DHCP_START-$DHCP_END)"; else
        cat > "$CONF" <<EOF
interface=$BRIDGE
bind-dynamic
port=0
dhcp-range=${DHCP_START},${DHCP_END},${DOTTED_MASK},2h
dhcp-option=3,${HOST_IP}
dhcp-option=6,${HOST_IP}
EOF
        fi
        # Restart our pid if running, else start.
        if [ -f "/tmp/ee-dnsmasq-${ID}.pid" ]; then
            kill "$(cat "/tmp/ee-dnsmasq-${ID}.pid")" 2>/dev/null || true
            sleep 0.3
        fi
        run dnsmasq -C "$CONF" --pid-file="/tmp/ee-dnsmasq-${ID}.pid" --log-facility="$LOG"
    fi
fi

# 4. Optional NAT so the guest can reach the internet through the host's default route.
if [ "$DO_NAT" = 1 ]; then
    UPSTREAM="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    [ -n "$UPSTREAM" ] || die "--nat but no default route"
    run sh -c "echo 1 > /proc/sys/net/ipv4/ip_forward"
    run iptables -t nat -C POSTROUTING -s "$NET_BASE/$MASK" -o "$UPSTREAM" -j MASQUERADE 2>/dev/null || \
        run iptables -t nat -A POSTROUTING -s "$NET_BASE/$MASK" -o "$UPSTREAM" -j MASQUERADE
    run iptables -C FORWARD -i "$BRIDGE" -j ACCEPT 2>/dev/null || run iptables -A FORWARD -i "$BRIDGE" -j ACCEPT
    run iptables -C FORWARD -o "$BRIDGE" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
        run iptables -A FORWARD -o "$BRIDGE" -m state --state RELATED,ESTABLISHED -j ACCEPT
fi

mkdir -p "$SHARE_DIR" 2>/dev/null || true

cat <<EOF

== OK. Paste this into the guest config:

[net]
tap = "${TAP}"
up = true
# mac: leave empty to derive a unique one from the tap name (recommended in density mode B)

[share]
listen = "${HOST_IP}:${SHARE_PORT}"
dir = "${SHARE_DIR}"

Guest reaches the share with:  curl -fsS http://${HOST_IP}:${SHARE_PORT}/shared/<file>
Guest lease (dnsmasq): ${DHCP_START}-${DHCP_END}, gateway ${HOST_IP}
Tear down with: scripts/net-down.sh ${ID} --bridge ${BRIDGE} --tap ${TAP} --share-port ${SHARE_PORT}
EOF
