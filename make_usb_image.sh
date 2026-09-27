#!/usr/bin/env bash
# Build a GPT + FAT32 EFI System Partition image for HeartOS.
# Usage: ./make_usb_image.sh [output.img] [size_MB]
set -euo pipefail

IMG="${1:-build/heartos-usb.img}"
SIZE_MB="${2:-64}"
EFI="build/esp/EFI/BOOT/BOOTX64.EFI"
KERNEL="build/esp/EFI/HEARTOS/kernel.elf"

for f in "$EFI" "$KERNEL"; do
    [ -f "$f" ] || { echo "Missing $f - run: make uefi"; exit 1; }
done
for t in sgdisk mformat mmd mcopy; do
    command -v "$t" >/dev/null || { echo "Missing tool: $t (sudo apt install gdisk mtools dosfstools)"; exit 1; }
done

TOTAL=$((SIZE_MB * 2048))          # 512-byte sectors
FIRST=2048                          # 1 MiB alignment
LAST=$((TOTAL - 2048))              # leave room for the backup GPT
PART_SECTORS=$((LAST - FIRST + 1))

rm -f "$IMG"
dd if=/dev/zero of="$IMG" bs=1M count="$SIZE_MB" status=none
sgdisk -o -n "1:${FIRST}:${LAST}" -t 1:EF00 -c 1:HEARTOS "$IMG" >/dev/null

P="$IMG@@1M"
mformat -i "$P" -F -T "$PART_SECTORS" -v HEARTOS ::
mmd     -i "$P" ::/EFI ::/EFI/BOOT ::/EFI/HEARTOS
mcopy   -i "$P" "$EFI"    ::/EFI/BOOT/BOOTX64.EFI
mcopy   -i "$P" "$KERNEL" ::/EFI/HEARTOS/kernel.elf

echo "Created $IMG"
mdir -i "$P" -/ ::
sgdisk -p "$IMG" | tail -3
