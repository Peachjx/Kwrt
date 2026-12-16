#!/bin/sh
# One-click rollback: restore original ath11k modules + reload
LOG=/overlay/log/ath11k_24713_rollback.log
exec >>"$LOG" 2>&1
echo "===== ROLLBACK $(date '+%F %T') ====="
MODDIR=/lib/modules/6.12.121
BAK=/overlay/ath11k-24713-backup
if [ ! -d "$BAK" ]; then
    echo "NO BACKUP DIR - cannot rollback safely"; exit 1
fi
echo "[1/4] wifi down"
wifi down 2>/dev/null
sleep 3
echo "[2/4] rmmod ath11k stack"
rmmod ath11k_ahb 2>/dev/null; rmod=0
rmmod ath11k_pci 2>/dev/null
rmmod ath11k 2>/dev/null
sleep 2
echo "[3/4] restore original modules"
for m in ath11k.ko ath11k_ahb.ko ath11k_pci.ko; do
    cp -f "$BAK/$m" "$MODDIR/$m" && echo "  restored $m"
done
sync
echo "[4/4] compact + reload + wifi up"
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
echo 1 > /proc/sys/vm/compact_memory 2>/dev/null
modprobe ath11k nss_offload=0 frame_mode=2 cold_boot_cal=0 2>/dev/null
sleep 8
wifi up 2>/dev/null
sleep 15
echo "=== result: AP interfaces ==="
iw dev 2>/dev/null | awk '/Interface/{print $2}' | grep -c ap || echo 0
echo "ROLLBACK_DONE $(date '+%F %T')"
