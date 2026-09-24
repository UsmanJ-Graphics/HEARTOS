#!/usr/bin/env bash
set -euo pipefail
image=${1:-build/heartos-uefi-usb.img}; esp=${2:-build/esp}; size_mib=${3:-128}
command -v sgdisk >/dev/null || { echo 'Missing gdisk/sgdisk'; exit 1; }
for t in mformat mmd mcopy; do command -v "$t" >/dev/null || { echo "Missing $t; install mtools"; exit 1; }; done
[[ -f "$esp/EFI/BOOT/BOOTX64.EFI" && -f "$esp/EFI/HEARTOS/kernel.elf" ]] || { echo "ESP input incomplete; run make uefi first."; exit 1; }
[[ ! -e "$image" ]] || { echo "Refusing to overwrite existing image: $image"; exit 1; }
partition_sectors=$((size_mib*2048-16384)); partition_end=$((2048+partition_sectors-1)); mkdir -p "$(dirname "$image")"; truncate -s "${size_mib}M" "$image"; sgdisk --clear --new="1:2048:${partition_end}" --typecode=1:EF00 --change-name=1:HEARTOS_EFI "$image"; mformat -i "${image}@@1048576" -T "$partition_sectors" -F ::; mmd -i "${image}@@1048576" ::/EFI; mmd -i "${image}@@1048576" ::/EFI/BOOT; mmd -i "${image}@@1048576" ::/EFI/HEARTOS; mcopy -i "${image}@@1048576" "$esp/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/; mcopy -i "${image}@@1048576" "$esp/EFI/HEARTOS/kernel.elf" ::/EFI/HEARTOS/; echo "Created $image"
