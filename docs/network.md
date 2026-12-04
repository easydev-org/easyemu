# Network + share: real TAP and host HTTP share

easyemu's `microvm` network is now a **real host TAP** (qemu `-netdev tap`) plus a **host HTTP
file share** — both verified end-to-end (guest fetched a file from the host share over a real tap,
and the host reached a listener inside the guest).

## Model

```
guest virtio-net ──(raw frames)── easyemu TAP fd ── TAP iface ── Linux bridge ── host IP
                                                                     │
                                            dnsmasq (DHCP/DNS) ──────┤
                                            easyemu HTTP share :8080 ┤  /shared/<file>
```

The VMM only moves frames. The **host** owns IP services on the bridge (dnsmasq for DHCP/DNS,
optional iptables NAT for outbound). This is exactly qemu's `-netdev tap` split, and it is why the
VMM does not synthesise DHCP/ARP in tap mode (a real DHCP server is on the bridge).

## Quick start (mode A: one instance per container/netns)

The container needs `/dev/net/tun` and `CAP_NET_ADMIN`:

```sh
docker run --device /dev/net/tun --cap-add NET_ADMIN ...
```

Then provision the host side and start the guest:

```sh
# 1. host side: bridge + tap + dnsmasq. Prints the [net]/[share] block to paste.
scripts/net-up.sh 0 --share-dir /root/shared

# 2. put the printed block into your machine toml, then:
easyemu run --config machine.toml

# 3. inside the guest (any OS with curl):
curl -fsS http://172.30.1.1:8080/shared/<file> -o /tmp/x
```

Teardown: `scripts/net-down.sh 0`.

## Density mode A vs B

- **A — one instance per netns/container (default, recommended).** Every instance may reuse the
  same bridge/tap/subnet names because each netns isolates them. Zero coordination.
- **B — many instances sharing ONE host netns (dozens–hundreds).** Every resource below must be
  unique per instance. `net-up.sh <id>` already derives distinct names/subnets from `<id>`
  (`id=0 → br-ee0, 172.30.1.0/24`; `id=1 → br-ee1, 172.30.2.0/24`; …), and easyemu derives a
  **unique MAC from the tap name** when `net.mac` is empty (so NICs never collide on a shared L2).

| Resource | Where it comes from | B: unique per instance? |
|---|---|---|
| bridge | `net-up.sh --bridge` (default `br-ee<id>`) | yes |
| tap | `net.tap` / `net-up.sh --tap` (default `ee<id>tap`) | yes |
| subnet | `net-up.sh --subnet` (default `172.30.<id+1>.0/24`) | yes |
| MAC | `net.mac` (empty ⇒ derived from tap name) | yes (auto) |
| share port | `share.listen` / `--share-port` | set per instance |
| VNC port | `display.vnc` | set per instance |

Nothing in the VMM is hardcoded to one instance: `tap`, `mac`, `share.listen`, `display.vnc` are all
config values, and the subnet is derived/overridable. Mode B is therefore a **deployment** concern
(pick distinct numbers), not a code change.

## Config reference

```toml
[net]
tap = "ee0tap"        # host tap; MUST be unique per instance on a shared netns
up = true             # attach the real TAP (false/absent = in-process loopback, no connectivity)
mac = ""              # empty => derived uniquely from the tap name (recommended)
bridge = "br-ee0"     # informational only (the deploy script names the bridge)

[share]
listen = "172.30.1.1:8080"   # the bridge host IP; per-instance in mode B
dir = "/root/shared"         # served at /shared/<name>
```

## Verified

- `net-up.sh` / `net-down.sh` create and remove bridge + tap + dnsmasq idempotently (in a
  `CAP_NET_ADMIN` + `/dev/net/tun` pod).
- Guest at `172.30.8.2` fetched `HTTP/1.1 200 OK` + body from the host share at `172.30.8.1:8080`
  over the real tap created by `net-up.sh 7`.
- Host `curl http://172.30.0.2:8080/` reached a listener inside the guest (inbound RX path).
- Share GET/PUT/healthz + path-traversal rejection verified with curl.
