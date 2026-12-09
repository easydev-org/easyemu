#!/bin/bash
# Build a UEFI-bootable NetBSD disk from the BIOS/MBR published one (no SeaBIOS needed).
# The existing NetBSD FFS lives at LBA 64.. (partition offset 0). LBA 1..63 are free, so we can
# lay a GPT primary header (LBA1) + entry array (LBA2..33) WITHOUT moving the FFS. We extend the
# disk by 256 MiB at the tail to hold a FAT32 ESP, and point a GPT entry at it.
set -e
SRC=/tmp/nb.raw
OUT=/work/repo-disks/netbsd-uefi.raw
ESP_IMG=/tmp/nb-esp.img
SECT=512
OLD_SECTORS=268435456                 # 128 GiB (FFS at LBA 64..268435455)
ESP_START=$OLD_SECTORS                # ESP appended after the old disk
ESP_SECTORS=$((256*1024*1024/512))    # 256 MiB ESP (FAT32 comfortable)
TOTAL_SECTORS=$((ESP_START+ESP_SECTORS))

pkill -9 easyemu 2>/dev/null || true

# --- ESP image (256 MiB FAT32) ---
rm -f "$ESP_IMG"
dd if=/dev/zero of="$ESP_IMG" bs=1M count=256 status=none
mkfs.vfat -F 32 -n NETBSD_ESP "$ESP_IMG" >/dev/null
mmd -i "$ESP_IMG" ::/EFI ::/EFI/BOOT >/dev/null
mcopy -i "$ESP_IMG" /tmp/bootx64.efi ::/EFI/BOOT/BOOTX64.EFI
printf 'menu=Boot NetBSD:boot\n' > /tmp/boot.cfg
mcopy -i "$ESP_IMG" /tmp/boot.cfg ::/boot.cfg

# --- build OUT as a sparse copy of SRC, then extend by the ESP region ---
rm -f "$OUT"
cp --sparse=always "$SRC" "$OUT"
truncate -s $((TOTAL_SECTORS*SECT)) "$OUT"

# --- GPT: p1 = existing FFS at LBA 64..OLD-1 (NetBSD GUID), p2 = ESP at ESP_START.. ---
sgdisk --clear \
  --set-alignment=1 \
  --new=1:64:$((OLD_SECTORS-1)) --typecode=1:A503 --change-name=1:NetBSD \
  --new=2:${ESP_START}:$((TOTAL_SECTORS-1)) --typecode=2:EF00 --change-name=2:EFI \
  "$OUT" >/dev/null

# --- write the ESP image into p2 ---
dd if="$ESP_IMG" of="$OUT" bs=512 seek=${ESP_START} conv=notrunc,sparse status=none

echo "built $OUT apparent=$(stat -c %s "$OUT") used=$(du -h "$OUT"|cut -f1)"
sgdisk -p "$OUT" 2>/dev/null | tail -6
