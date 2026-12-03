#!/bin/sh
# Build a FreeBSD UFS1 root filesystem that FreeBSD mounts at boot (reaches `login:` under easyemu).
#
# WHY UFS1: Debian's `makefs` only writes UFS1 (superblock magic 0x011954 at SBLOCK_UFS1 0x2000), and
# FreeBSD mounts UFS1 fine. A UFS2 image from this makefs puts the UFS2 magic (0x19540119) at 0x2000
# instead of SBLOCK_UFS2 0x10000 and FreeBSD rejects it ("fs_sblockloc 0x2000 != 0x10000"), which is
# what the earlier hand-made test disk did. This is the CI's documented path (.github/freebsd.py).
#
#   usage: sh build-freebsd-ufs1-rootfs.sh <work-dir> [version]
# Requires: curl, tar with xz, makefs (Debian package `makefs`), ~3 GiB free.
set -eu
WORK="${1:?work dir}"; VER="${2:-15.1-RELEASE}"
BASE="$WORK/base.txz"; ROOT="$WORK/fbroot"; IMG="$WORK/fb-ufs1.raw"
mkdir -p "$ROOT"
[ -f "$BASE" ] || curl -sSL -o "$BASE" "https://download.freebsd.org/releases/amd64/amd64/$VER/base.txz"
tar -xJf "$BASE" -C "$ROOT"
# Boot wiring: root on the virtio-blk device; console getty on the serial port.
cat > "$ROOT/etc/fstab" <<FSTAB
/dev/vtbd0 / ufs rw 1 1
FSTAB
cat > "$ROOT/etc/rc.conf" <<RCCONF
hostname="easyemu-fbsd"
sshd_enable="NO"
sendmail_enable="NONE"
RCCONF
cat > "$ROOT/etc/ttys" <<TTYS
ttyu0	"/usr/libexec/getty std.115200"	vt100	on  secure
TTYS
rm -f "$IMG"
makefs -t ffs -s 3g -f 60000 -o version=1 "$IMG" "$ROOT"
echo "built $IMG (UFS1). Boot with cmdline:"
echo "  console=comconsole vfs.root.mountfrom=ufs:/dev/vtbd0 virtio_mmio.device=512@0xfeb00e00:12"
