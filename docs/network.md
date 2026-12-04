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

## Guest agent (host-driven exec/files)

With a real TAP the guest has a reachable IP, so the host drives the in-guest
[`easyvm-agent`](https://github.com/easydev-org/easyvm-agent) over plain HTTP (`:47590`) — no reverse
channel needed. `easyemu agent` is the client:

```sh
easyemu agent --host 172.30.0.2 health --wait 30     # wait until the agent answers
easyemu agent --host 172.30.0.2 exec -- uname -a      # run an argv, print stdout, exit with its code
easyemu agent --host 172.30.0.2 exec --sh "curl -fsS http://172.30.1.1:8080/shared/x"
easyemu agent --host 172.30.0.2 get /etc/os-release   # download a guest file to stdout (binary-safe)
easyemu agent --host 172.30.0.2 put /tmp/x ./local    # upload a file into the guest
easyemu agent --host 172.30.0.2 ls /var/log           # list a directory (type/size/name)
easyemu agent --host 172.30.0.2 rm /tmp/x             # delete a file (missing file is not an error)
easyemu agent --host 172.30.0.2 shutdown              # power the guest off
```

The agent is a single static Go binary (`easyvm-agent-linux-amd64` from its releases). Deliver it to a
guest two ways: bake it into the image, or — simpler, and what the verification used — **put it in the
share and fetch it**: the guest's bootstrap does `curl .../shared/easyvm-agent -o /tmp/easyvm-agent &&
chmod +x ... && /tmp/easyvm-agent --addr 0.0.0.0 --port 47590 &`. Then the host reaches it at the
guest's bridge IP.

## Verified

- `net-up.sh` / `net-down.sh` create and remove bridge + tap + dnsmasq idempotently (in a
  `CAP_NET_ADMIN` + `/dev/net/tun` pod).
- Guest at `172.30.8.2` fetched `HTTP/1.1 200 OK` + body from the host share at `172.30.8.1:8080`
  over the real tap created by `net-up.sh 7`.
- Host `curl http://172.30.0.2:8080/` reached a listener inside the guest (inbound RX path).
- Share GET/PUT/healthz + path-traversal rejection verified with curl.
- **Real Arch i3 desktop** (not just a probe init): booted with `net-up.sh 0 --subnet 172.30.0.0/24`
  + a bootstrap script served from the share; the desktop fetched a file from the host share over the
  real tap (`BOOTSTRAP-FETCHED: SHARE-FETCH-...`), fetched the `easyvm-agent` binary from the share,
  and started it. From the host: `easyemu agent --host 172.30.0.2 health` → reachable; and
  `easyemu agent exec --sh "cat /tmp/fetched.txt; uname -r; id -un"` → the share content, `kernel=7.3.7`,
  `root` — i.e. the host drove the real desktop through the agent end to end.
- Full agent API verified against the real guest agent: `health` → `root=true version=v0.1.0`;
  `ls /tmp` lists entries; `put` writes then `get` returns the exact bytes; `rm` deletes (gone from
  the next `ls`); `shutdown` drives the guest to "System Power Off". `get` is binary-safe (raw body).
